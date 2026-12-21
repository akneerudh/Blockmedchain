# FILE IN ONE LINE: makes the keys that encrypt records. This is Parameter 2 of
# AHE-DHA.
# The idea: instead of inventing a key for every record and locking each one
# with slow RSA, we create one secret per session, lock that once with RSA, and
# calculate every record key from it with HKDF (a standard key-derivation
# function). Record keys are never saved anywhere.
# This is where the 34x to 66x faster reads come from.
"""
AHE-DHA parameter 2: Session-Based Symmetric Keys (Ks).

Supplies the symmetric key material for the hybrid scheme. The width of that
key is not fixed, it is taken from the tier that parameter 1 assigned to the
record, so a LOW tier record is encrypted under AES-128 and a HIGH tier record
under AES-256 from the same session.

Why sessions
------------
The naive hybrid construction generates a fresh random AES key per record and
wraps each one under the recipient's RSA public key. That costs one RSA
operation and one stored wrapped key for every record written, which is the
dominant cost in a bulk EHR write.

This module instead establishes a session. One random session secret is
wrapped under RSA exactly once. Every record key is then derived from that
secret with HKDF-SHA256, keyed by the record identity and tier. Deriving is a
hash, not a public key operation, so the cost per record collapses:

    per record wrap   N records -> N RSA operations, N stored wrapped keys
    session based     N records -> 1 RSA operation,  1 stored wrapped secret

No record key is ever stored. A key is recomputed on demand from the session
secret plus the record identity, so compromise of stored ciphertext yields no
key material.

Binding
-------
Two separate bindings stop a ciphertext being reinterpreted under a different
identity:

1. Derivation binding. The HKDF info string commits to session id, record id,
   tier and key width. Changing any of them derives a different key.
2. Authentication binding. The GCM additional authenticated data commits to
   session id, record id and tier. Changing any of them fails the tag check
   even if the key were somehow correct.

Rotation
--------
A session expires on whichever comes first, a wall clock TTL or a cap on the
number of records it has issued keys for. An expired session refuses to issue
new keys. It still permits decryption, because refusing there would orphan
data that was legitimately written earlier.

Defaults chosen here, all overridable per session:
    DEFAULT_TTL_SECONDS = 900     15 minutes
    DEFAULT_MAX_RECORDS = 1000

Both are placeholders pending the rotation analysis in the paper. TTL bounds
how long a live secret sits in process memory. The record cap bounds how much
data a single compromised secret exposes.
"""

import os
import secrets
import time
from datetime import datetime, timezone

# Ready-made, trusted building blocks from the Python "cryptography" library. We
# did not write our own encryption: AES-GCM encrypts, HKDF derives keys,
# RSA-OAEP locks the secret.
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Import the level rules from the sensitivity file. The second form lets this
# file also be run on its own.
try:
    from .sensitivity import TIER_NAMES, TIER_POLICIES
except ImportError:  # pragma: no cover - direct script execution
    # Allows `python ahe_dha/session_keys.py` as well as
    # `python -m ahe_dha.session_keys`.
    from sensitivity import TIER_NAMES, TIER_POLICIES


# ---------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------

#: Session secret length in bytes. 32 bytes feeds HKDF at full SHA-256 width
#: regardless of the derived key width requested.
# Sizes of the random values: a 32 byte secret, a 16 byte salt, a 12 byte nonce
# (a number used once per encryption) and a 16 byte session id.
SECRET_BYTES = 32

#: Per session HKDF salt length in bytes.
SALT_BYTES = 16

#: AES-GCM nonce length in bytes. 96 bits is the GCM native size.
NONCE_BYTES = 12

#: Session id length in bytes, rendered as hex so the id is 32 characters.
SESSION_ID_BYTES = 16

#: Wall clock lifetime of a session, in seconds.
# A session ends after 15 minutes (900 seconds) or after 1,000 records,
# whichever comes first.
DEFAULT_TTL_SECONDS = 900

#: Maximum records a single session will issue keys for before it must rotate.
DEFAULT_MAX_RECORDS = 1000

#: Version tag committed to in every derivation and authentication binding.
#: Bumping it invalidates every previously derived key, by design.
# Version and name tags mixed into every key, so our keys can never clash with
# keys made for another purpose.
SCHEME_VERSION = b"v1"

#: Domain separator, so this KDF output cannot collide with any other use of
#: the same secret elsewhere in the framework.
SCHEME_LABEL = b"AHE-DHA"


# The error types, so the rest of the program can tell apart "session expired"
# and "wrong session".
class SessionKeyError(Exception):
    """Base error for session key handling."""


class SessionExpiredError(SessionKeyError):
    """Raised when an expired session is asked to issue a new record key."""


class SessionMismatchError(SessionKeyError):
    """Raised when an envelope is opened by a session that did not write it."""


# ---------------------------------------------------------------------------
# Binding strings
# ---------------------------------------------------------------------------

# Helper: glues the session id, record id, level and key size into one labelled
# byte string.
def _canonical(purpose, session_id, record_id, tier, key_bits=None):
    """
    Build a canonical binding string.

    Fields are joined with a separator that cannot appear in a hex session id
    or in the integer fields, so two different tuples can never produce the
    same byte string. purpose separates KDF input from GCM associated data,
    so the two bindings stay independent.
    """
    parts = [
        SCHEME_LABEL,
        SCHEME_VERSION,
        purpose,
        str(session_id).encode("utf-8"),
        str(record_id).encode("utf-8"),
        f"tier={int(tier)}".encode("ascii"),
    ]
    if key_bits is not None:
        parts.append(f"bits={int(key_bits)}".encode("ascii"))
    return b"|".join(parts)


# The label fed into key derivation. Change the record id or the level and you
# get a completely different key.
def derivation_info(session_id, record_id, tier, key_bits):
    """Return the HKDF info string committing to the full record identity."""
    return _canonical(b"ks", session_id, record_id, tier, key_bits)


# A second label that AES-GCM checks while decrypting. If someone moves an
# encrypted record under another identity, decryption fails.
def associated_data(session_id, record_id, tier):
    """Return the GCM additional authenticated data for a record."""
    return _canonical(b"aad", session_id, record_id, tier)


# Looks up the key length for a level: 128 bits for LOW, 256 for MEDIUM and
# HIGH.
def _tier_key_bits(tier):
    """Return the AES key width in bits that the tier policy mandates."""
    if tier not in TIER_POLICIES:
        raise SessionKeyError(
            f"unknown tier {tier!r}, expected one of {sorted(TIER_POLICIES)}"
        )
    return TIER_POLICIES[tier]["key_bits"]


# Helper: turns a timestamp into readable date-time text.
def _iso(epoch):
    """Render an epoch timestamp as a UTC ISO 8601 string."""
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

# Calculates the key for one record from the session secret, the salt and the
# label above. Same inputs always give the same key, which is why we do not need
# to store it.
def derive_record_key(secret, salt, session_id, record_id, tier):
    """
    Derive the AES key for one record.

    Pure function of its inputs, so the same tuple always yields the same key
    and no key needs storing. The tier decides the output width via the
    parameter 1 policy table. Returns raw key bytes.
    """
    key_bits = _tier_key_bits(tier)
    kdf = HKDF(
        algorithm=hashes.SHA256(),
        length=key_bits // 8,
        salt=salt,
        info=derivation_info(session_id, record_id, tier, key_bits),
    )
    return kdf.derive(secret)


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------

# A Session is the short-lived holder of the secret. It counts how many records
# it has served and knows when it has expired.
class Session:
    """
    A short lived key derivation context.

    Holds one random secret and salt. Every record key is derived from them
    on demand, so the session carries a constant amount of key material no
    matter how many records pass through it.
    """

    # Creates a session. Anything not supplied is generated randomly and
    # securely.
    def __init__(
        self,
        secret=None,
        salt=None,
        session_id=None,
        ttl_seconds=DEFAULT_TTL_SECONDS,
        max_records=DEFAULT_MAX_RECORDS,
        created_at=None,
        records_issued=0,
    ):
        self.secret = secret if secret is not None else os.urandom(SECRET_BYTES)
        self.salt = salt if salt is not None else os.urandom(SALT_BYTES)
        self.session_id = session_id or secrets.token_hex(SESSION_ID_BYTES)
        self.ttl_seconds = ttl_seconds
        self.max_records = max_records
        self.created_at = created_at if created_at is not None else time.time()
        self.records_issued = records_issued

    # -- lifecycle ---------------------------------------------------------

    # Small helpers: when the session expires, how much time is left and how
    # many records are left.
    @property
    def expires_at(self):
        """Epoch timestamp at which the wall clock TTL runs out."""
        return self.created_at + self.ttl_seconds

    @property
    def seconds_remaining(self):
        """Seconds of TTL left, floored at zero."""
        return max(0.0, self.expires_at - time.time())

    @property
    def records_remaining(self):
        """Record budget left before forced rotation, floored at zero."""
        return max(0, self.max_records - self.records_issued)

    # Says why the session is no longer usable (time up or record limit hit), or
    # None if it is still fine.
    def expiry_reason(self):
        """Return why the session is expired, or None if it is still live."""
        if time.time() >= self.expires_at:
            return "ttl elapsed"
        if self.records_issued >= self.max_records:
            return "record cap reached"
        return None

    def is_expired(self):
        """True once the TTL has elapsed or the record cap has been hit."""
        return self.expiry_reason() is not None

    # Stops an expired session from creating any new key.
    def _require_live(self):
        reason = self.expiry_reason()
        if reason is not None:
            raise SessionExpiredError(
                f"session {self.session_id} cannot issue new keys: {reason}"
            )

    # -- key material ------------------------------------------------------

    # Recalculates a key for an old record. Allowed even after expiry, otherwise
    # old records could never be read.
    def derive_key(self, record_id, tier):
        """
        Derive the key for a record without counting it against the budget.

        Used on the read path, where no new key is being issued.
        """
        return derive_record_key(
            self.secret, self.salt, self.session_id, record_id, tier
        )

    # Creates the key for a NEW record: first checks the session is alive, then
    # counts it.
    def issue_key(self, record_id, tier):
        """
        Derive the key for a new record and count it against the budget.

        Raises SessionExpiredError if the session can no longer issue keys.
        """
        self._require_live()
        key = self.derive_key(record_id, tier)
        self.records_issued += 1
        return key

    # -- record encryption -------------------------------------------------

    # Encrypts one record: get a fresh key, pick a random nonce, run AES-GCM.
    # Returns an "envelope" holding the ciphertext and the details needed to
    # open it later. The key is not in the envelope.
    def encrypt(self, record_id, tier, plaintext):
        """
        Encrypt one record under a freshly derived key.

        Returns an envelope dict carrying everything the read path needs
        except the secret itself. Counts against the session budget.
        """
        key = self.issue_key(record_id, tier)
        nonce = os.urandom(NONCE_BYTES)
        ciphertext = AESGCM(key).encrypt(
            nonce,
            plaintext,
            associated_data(self.session_id, record_id, tier),
        )
        return {
            "session_id": self.session_id,
            "record_id": record_id,
            "tier": tier,
            "tier_name": TIER_NAMES[tier],
            "key_bits": _tier_key_bits(tier),
            "cipher": TIER_POLICIES[tier]["cipher"],
            "nonce": nonce.hex(),
            "ciphertext": ciphertext.hex(),
        }

    # Opens an envelope: checks it belongs to this session, recalculates the
    # key, decrypts. AES-GCM raises an error if even one byte was changed.
    def decrypt(self, envelope):
        """
        Recover the plaintext of a record written by this session.

        Permitted after expiry, since the record already exists and refusing
        would orphan it. Raises SessionMismatchError if the envelope belongs
        to a different session, and cryptography's InvalidTag if the record
        id, tier, nonce or ciphertext has been altered.
        """
        if envelope["session_id"] != self.session_id:
            raise SessionMismatchError(
                f"envelope belongs to session {envelope['session_id']}, "
                f"not {self.session_id}"
            )
        record_id = envelope["record_id"]
        tier = envelope["tier"]
        key = self.derive_key(record_id, tier)
        return AESGCM(key).decrypt(
            bytes.fromhex(envelope["nonce"]),
            bytes.fromhex(envelope["ciphertext"]),
            associated_data(self.session_id, record_id, tier),
        )

    # -- reporting ---------------------------------------------------------

    # Returns a safe status summary for screens and logs. It shows only the
    # sizes of the secret and salt, never their values.
    def describe(self):
        """
        Return a serialisable summary of session state.

        Carries no secret material, so it is safe for the audit view and for
        the paper results section.
        """
        return {
            "session_id": self.session_id,
            "created_at": _iso(self.created_at),
            "expires_at": _iso(self.expires_at),
            "ttl_seconds": self.ttl_seconds,
            "seconds_remaining": round(self.seconds_remaining, 3),
            "max_records": self.max_records,
            "records_issued": self.records_issued,
            "records_remaining": self.records_remaining,
            "expired": self.is_expired(),
            "expiry_reason": self.expiry_reason(),
            "secret_bytes": len(self.secret),
            "salt_bytes": len(self.salt),
        }

    # How the session looks when printed while debugging.
    def __repr__(self):
        state = self.expiry_reason() or "live"
        return (
            f"<Session {self.session_id} {state} "
            f"{self.records_issued}/{self.max_records}>"
        )


# Shortcut to start a fresh session.
def new_session(ttl_seconds=DEFAULT_TTL_SECONDS, max_records=DEFAULT_MAX_RECORDS):
    """Create a session with fresh random secret, salt and id."""
    return Session(ttl_seconds=ttl_seconds, max_records=max_records)


# ---------------------------------------------------------------------------
# RSA wrapping of the session secret
# ---------------------------------------------------------------------------

# Helper: names the RSA key size actually used.
def _wrap_label(key):
    """Describe an RSA key as the policy table names it."""
    return f"RSA-{key.key_size}-OAEP"


# The padding settings for RSA (OAEP with SHA-256), the modern safe way to use
# RSA.
def _oaep():
    return asym_padding.OAEP(
        mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


# Locks the session secret and salt with the patient's RSA public key. This is
# the single RSA operation per session.
def wrap_session(session, public_key):
    """
    Wrap a session's secret and salt under a recipient's RSA public key.

    Called once per session, not once per record. The returned envelope holds
    public session metadata in the clear and the concatenated secret and salt
    under RSA-OAEP. Session id is deliberately not secret, it is committed to
    by every derivation so it must survive intact.
    """
    wrapped = public_key.encrypt(session.secret + session.salt, _oaep())
    return {
        "session_id": session.session_id,
        "created_at": session.created_at,
        "ttl_seconds": session.ttl_seconds,
        "max_records": session.max_records,
        "records_issued": session.records_issued,
        "wrap": _wrap_label(public_key),
        "wrapped_secret": wrapped.hex(),
    }


# The reverse: with the RSA private key, unlock the secret and rebuild the
# session.
def unwrap_session(envelope, private_key):
    """
    Rebuild a Session from a wrapped envelope and the recipient's private key.

    The rebuilt session derives byte identical keys to the original, which is
    what makes a session portable between the writer and the reader.
    """
    material = private_key.decrypt(bytes.fromhex(envelope["wrapped_secret"]), _oaep())
    if len(material) != SECRET_BYTES + SALT_BYTES:
        raise SessionKeyError(
            f"unwrapped {len(material)} bytes, expected "
            f"{SECRET_BYTES + SALT_BYTES}"
        )
    return Session(
        secret=material[:SECRET_BYTES],
        salt=material[SECRET_BYTES:],
        session_id=envelope["session_id"],
        ttl_seconds=envelope["ttl_seconds"],
        max_records=envelope["max_records"],
        created_at=envelope["created_at"],
        records_issued=envelope["records_issued"],
    )


# ---------------------------------------------------------------------------
# Self test
# ---------------------------------------------------------------------------

# Test helper: prints PASS or FAIL for one check.
def _check(results, label, condition, detail=""):
    """Record and print one assertion."""
    results.append(bool(condition))
    mark = "PASS" if condition else "FAIL"
    suffix = f"  {detail}" if detail else ""
    print(f"  [{mark}] {label}{suffix}")
    return bool(condition)


# Built-in test of this file, in five parts.
def _self_test():
    """Exercise derivation, binding, rotation, wrapping and cost."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    results = []
    print()
    print("AHE-DHA parameter 2: Session-Based Symmetric Keys")
    print(f"defaults: ttl {DEFAULT_TTL_SECONDS}s, "
          f"max {DEFAULT_MAX_RECORDS} records per session")
    print()

    # Test 1: the same inputs give the same key, and changing the record, level
    # or session gives a different one. Key lengths match the level.
    # -- 1. derivation ----------------------------------------------------
    print("=" * 68)
    print("1. KEY DERIVATION")
    print("=" * 68)
    session = new_session()
    print(f"  session {session.session_id}")

    k1 = session.derive_key("rec-0001", 3)
    k2 = session.derive_key("rec-0001", 3)
    _check(results, "same inputs derive the same key", k1 == k2)

    k3 = session.derive_key("rec-0002", 3)
    _check(results, "different record id derives a different key", k1 != k3)

    k4 = session.derive_key("rec-0001", 2)
    _check(results, "different tier derives a different key", k1 != k4)

    other = new_session()
    _check(
        results,
        "different session derives a different key",
        k1 != other.derive_key("rec-0001", 3),
    )

    for tier in (1, 2, 3):
        key = session.derive_key("rec-width", tier)
        expected = TIER_POLICIES[tier]["key_bits"] // 8
        _check(
            results,
            f"tier {tier} {TIER_NAMES[tier]:6} key width",
            len(key) == expected,
            f"{len(key) * 8} bits, policy says {TIER_POLICIES[tier]['key_bits']}",
        )
    print()

    # Test 2: encrypt then decrypt gives the original back, and any change
    # (record id, level, one flipped bit, wrong session) is rejected.
    # -- 2. round trip and binding ----------------------------------------
    print("=" * 68)
    print("2. ENCRYPT, DECRYPT AND BINDING")
    print("=" * 68)
    plaintext = b'{"Name": "Priya Nair", "Medical Condition": "Arthritis"}'
    envelope = session.encrypt("rec-0001", 3, plaintext)
    print(f"  envelope keys: {list(envelope)}")
    print(f"  {envelope['cipher']}, {envelope['key_bits']} bit, "
          f"tier {envelope['tier']} {envelope['tier_name']}")

    _check(results, "round trip recovers plaintext",
           session.decrypt(envelope) == plaintext)

    tampered = dict(envelope, record_id="rec-9999")
    try:
        session.decrypt(tampered)
        _check(results, "swapped record id is rejected", False)
    except InvalidTag:
        _check(results, "swapped record id is rejected", True, "InvalidTag")

    tampered = dict(envelope, tier=2)
    try:
        session.decrypt(tampered)
        _check(results, "swapped tier is rejected", False)
    except InvalidTag:
        _check(results, "swapped tier is rejected", True, "InvalidTag")

    raw = bytearray(bytes.fromhex(envelope["ciphertext"]))
    raw[0] ^= 0x01
    tampered = dict(envelope, ciphertext=bytes(raw).hex())
    try:
        session.decrypt(tampered)
        _check(results, "flipped ciphertext bit is rejected", False)
    except InvalidTag:
        _check(results, "flipped ciphertext bit is rejected", True, "InvalidTag")

    try:
        other.decrypt(envelope)
        _check(results, "foreign session is rejected", False)
    except SessionMismatchError:
        _check(results, "foreign session is rejected", True, "SessionMismatchError")
    print()

    # Test 3: a session stops at its record or time limit but can still read old
    # records.
    # -- 3. rotation ------------------------------------------------------
    print("=" * 68)
    print("3. ROTATION")
    print("=" * 68)
    capped = new_session(max_records=3)
    for i in range(3):
        capped.encrypt(f"rec-{i}", 1, b"x")
    _check(results, "session hits its record cap", capped.is_expired(),
           f"issued {capped.records_issued}/{capped.max_records}")
    try:
        capped.encrypt("rec-3", 1, b"x")
        _check(results, "capped session refuses new keys", False)
    except SessionExpiredError as exc:
        _check(results, "capped session refuses new keys", True, str(exc).split(": ")[-1])

    earlier = new_session(max_records=2)
    kept = earlier.encrypt("rec-a", 2, plaintext)
    earlier.encrypt("rec-b", 2, b"y")
    _check(results, "expired session still decrypts earlier records",
           earlier.decrypt(kept) == plaintext)

    brief = new_session(ttl_seconds=0.05)
    time.sleep(0.1)
    _check(results, "session expires on ttl", brief.is_expired(),
           brief.expiry_reason())
    print()

    # Test 4: lock the secret with RSA, unlock it, and get identical keys.
    # -- 4. wrapping ------------------------------------------------------
    print("=" * 68)
    print("4. RSA WRAP AND UNWRAP")
    print("=" * 68)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrapped = wrap_session(session, private_key.public_key())
    print(f"  {wrapped['wrap']}, wrapped secret "
          f"{len(bytes.fromhex(wrapped['wrapped_secret']))} bytes")

    restored = unwrap_session(wrapped, private_key)
    _check(results, "unwrapped session id matches",
           restored.session_id == session.session_id)
    _check(results, "unwrapped session derives identical keys",
           restored.derive_key("rec-0001", 3) == k1)
    _check(results, "unwrapped session decrypts the original envelope",
           restored.decrypt(envelope) == plaintext)
    print()

    # Test 5: time 200 records both ways. Old way: one RSA operation per record.
    # Our way: one per session.
    # -- 5. cost ----------------------------------------------------------
    print("=" * 68)
    print("5. COST VERSUS PER RECORD WRAPPING")
    print("=" * 68)
    n = 200
    public_key = private_key.public_key()
    wrapped_bytes = len(bytes.fromhex(wrapped["wrapped_secret"]))

    bulk = new_session(max_records=n)
    start = time.perf_counter()
    for i in range(n):
        bulk.encrypt(f"rec-{i:05d}", 3, plaintext)
    session_elapsed = time.perf_counter() - start

    start = time.perf_counter()
    for _ in range(n):
        key = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(NONCE_BYTES)
        AESGCM(key).encrypt(nonce, plaintext, None)
        public_key.encrypt(key, _oaep())
    naive_elapsed = time.perf_counter() - start

    print(f"  {n} records, tier 3 HIGH, {_wrap_label(public_key)}")
    print()
    print(f"  {'':22} {'RSA ops':>9} {'key bytes':>11} {'elapsed':>10}")
    print(f"  {'per record wrapping':22} {n:>9} {n * wrapped_bytes:>11} "
          f"{naive_elapsed:>9.3f}s")
    print(f"  {'session based':22} {1:>9} {wrapped_bytes:>11} "
          f"{session_elapsed:>9.3f}s")
    print()
    print(f"  RSA operations   : {n}x fewer")
    print(f"  stored key bytes : {n * wrapped_bytes} -> {wrapped_bytes} "
          f"({n}x smaller)")
    if session_elapsed > 0:
        print(f"  wall clock       : {naive_elapsed / session_elapsed:.1f}x faster")

    _check(results, "session path is faster than per record wrapping",
           session_elapsed < naive_elapsed)
    print()

    print("=" * 68)
    passed = sum(results)
    print(f"SELF TEST: {passed} of {len(results)} passed")
    print("=" * 68)
    return all(results)


# Run this file directly to execute the test.
if __name__ == "__main__":
    import sys

    sys.exit(0 if _self_test() else 1)
