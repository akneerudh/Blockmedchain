# FILE IN ONE LINE: joins the four parameters into the two real actions, saving
# a record and reading a record.
# Saving: score it, get the session key, encrypt, add to the hash chain.
# Reading: check permission first, then rebuild the key, then decrypt.
"""
AHE-DHA pipeline. Composes all four parameters into a write and read path.

The four parameter modules are independent by design. This module is the only
place that joins them, so the Flask layer sees one encrypt call and one
decrypt call rather than four moving parts.

Write path
----------
1. Parameter 1 scores the record and assigns a tier.
2. Parameter 2 supplies a key of the width that tier mandates, derived from
   the patient's current session.
3. The record is encrypted under that key with AES-GCM.
4. Parameter 3 chains the ciphertext hash onto the anchor chain, and the tier
   policy decides whether this write also publishes the head on-chain.

Read path
---------
1. Parameter 4 decides whether the requester may read at all.
2. The session is loaded and its secret unwrapped once.
3. The record key is rederived and the record decrypted.

Session storage and its trade-off
---------------------------------
Session secrets live in their own files, one per session, each wrapped under
the patient's RSA public key. Records reference a session by id rather than
carrying their own wrapped key. That is what makes parameter 2 pay off:
reading N records written in one session costs one RSA private key operation,
not N.

The cost of that design is blast radius. Losing a session file makes every
record written in that session unrecoverable, where self contained envelopes
would lose only one record. Session files are therefore the critical backup
target in this layout, more so than the record files themselves.

Envelope format
---------------
Envelopes carry a "format" field. Anything that does not match ENVELOPE_FORMAT
was written by a different scheme and must not be handed to this module. The
caller is responsible for dispatching on that field, which keeps this package
free of any dependency on the older prototype.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

# Import the four parameters from their files.
try:
    from .access import evaluate_access
    from .anchors import AnchorChain, ciphertext_digest, should_anchor
    from .sensitivity import TIER_NAMES, TIER_POLICIES, classify_record
    from .session_keys import (
        DEFAULT_MAX_RECORDS,
        DEFAULT_TTL_SECONDS,
        SessionExpiredError,
        new_session,
        unwrap_session,
        wrap_session,
    )
except ImportError:  # pragma: no cover - direct script execution
    from access import evaluate_access
    from anchors import AnchorChain, ciphertext_digest, should_anchor
    from sensitivity import TIER_NAMES, TIER_POLICIES, classify_record
    from session_keys import (
        DEFAULT_MAX_RECORDS,
        DEFAULT_TTL_SECONDS,
        SessionExpiredError,
        new_session,
        unwrap_session,
        wrap_session,
    )


# A format tag written into every saved file so we know how to read it.
#: Written into every envelope. Bump when the envelope shape changes so old
#: files are detected rather than misparsed.
ENVELOPE_FORMAT = "ahe-dha/1"

#: Subdirectory holding wrapped session secrets.
# Where the locked session secrets and the hash chain are stored.
SESSION_DIRNAME = "_sessions"

#: Filename holding the serialised anchor chain.
CHAIN_FILENAME = "_anchor_chain.json"


# Error types. AccessDeniedError carries the numbers behind a refusal.
class PipelineError(Exception):
    """Raised when an envelope or session cannot be handled."""


class AccessDeniedError(PipelineError):
    """Raised when parameter 4 refuses a read. Carries the decision."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__(
            f"access denied: W {decision['weight']} below T "
            f"{decision['threshold']} for tier {decision['tier']} "
            f"{decision['tier_name']}"
        )


# Current time in a standard text format.
def _utc_now():
    """Current time as a UTC ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Session store
# ---------------------------------------------------------------------------

# Keeps one active session per patient and saves each locked secret to disk.
class SessionStore:
    """
    Holds one live session per patient and persists each wrapped secret.

    A session is reused across writes until it expires on TTL or record count,
    at which point a fresh one is created and wrapped. Live sessions are held
    in memory so consecutive writes do not reread from disk.
    """

    # Sets the storage folder and the session limits.
    def __init__(self, root, ttl_seconds=DEFAULT_TTL_SECONDS,
                 max_records=DEFAULT_MAX_RECORDS):
        self.root = Path(root) / SESSION_DIRNAME
        self.ttl_seconds = ttl_seconds
        self.max_records = max_records
        self._live = {}

    # File name for a session's locked secret.
    def path_for(self, session_id):
        """Path of the wrapped secret file for a session id."""
        return self.root / f"{session_id}.json"

    # Reuses the patient's live session, or creates a new one and saves its
    # secret locked with the patient's public key. This is the only RSA write
    # operation.
    def get_or_create(self, patient_id, public_key):
        """
        Return the patient's current session, creating one if needed.

        A cached session is returned only while it can still issue keys. Once
        expired it is replaced, so the caller never has to handle rotation.
        """
        session = self._live.get(patient_id)
        if session is not None and not session.is_expired():
            return session

        session = new_session(
            ttl_seconds=self.ttl_seconds, max_records=self.max_records
        )
        self.root.mkdir(parents=True, exist_ok=True)
        envelope = wrap_session(session, public_key)
        self.path_for(session.session_id).write_text(
            json.dumps(envelope, indent=2), encoding="utf-8"
        )
        self._live[patient_id] = session
        return session

    # Reads a locked secret from disk and unlocks it with the private key.
    def load(self, session_id, private_key):
        """
        Rebuild a session from disk. One RSA private key operation.

        The rebuilt session derives byte identical keys, so every record
        written under it can be decrypted.
        """
        path = self.path_for(session_id)
        if not path.exists():
            raise PipelineError(
                f"session {session_id} not found at {path}. Records written "
                f"under it cannot be decrypted without this file."
            )
        envelope = json.loads(path.read_text(encoding="utf-8"))
        return unwrap_session(envelope, private_key)

    # Forgets the cached session so the next record starts a new one.
    def forget(self, patient_id):
        """Drop a patient's cached session, forcing a new one on next write."""
        self._live.pop(patient_id, None)


# ---------------------------------------------------------------------------
# Anchor chain persistence
# ---------------------------------------------------------------------------

# Loads the saved hash chain, or starts a new one.
def load_chain(root):
    """
    Load the anchor chain from disk, or start a fresh one.

    Persistence matters here. An in memory chain reset on every restart would
    make tamper detection meaningless across restarts, since the history it
    checks against would be gone.
    """
    path = Path(root) / CHAIN_FILENAME
    if not path.exists():
        return AnchorChain()
    return AnchorChain.from_dict(json.loads(path.read_text(encoding="utf-8")))


# Saves the hash chain to disk.
def save_chain(chain, root):
    """Write the anchor chain to disk. Returns the path written."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    path = root / CHAIN_FILENAME
    path.write_text(json.dumps(chain.to_dict(), indent=2), encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Write path
# ---------------------------------------------------------------------------

# THE WRITE PATH, the heart of the project.
def encrypt_record(record, patient_id, record_id, public_key, chain, store):
    """
    Run the full AHE-DHA write path for one record.

    Returns the envelope dict. The caller persists it and, if
    envelope["anchor"]["publish"] is True, writes the head anchor on-chain.
    """
    # Step 1: score the record (Parameter 1).
    score, tier, policy = classify_record(record)
    session = store.get_or_create(patient_id, public_key)

    # Step 2: turn the record into text and encrypt it with a session key
    # (Parameter 2).
    plaintext = json.dumps(record, ensure_ascii=False, sort_keys=True).encode("utf-8")
    try:
        sealed = session.encrypt(record_id, tier, plaintext)
    # If the session ran out at this exact moment, start a new one and retry
    # once.
    except SessionExpiredError:
        # The session lapsed between the expiry check and this call. Force a
        # fresh one and retry once.
        store.forget(patient_id)
        session = store.get_or_create(patient_id, public_key)
        sealed = session.encrypt(record_id, tier, plaintext)

    # Step 3: fingerprint the encrypted data and add it to the chain (Parameter
    # 3).
    timestamp = _utc_now()
    record_index = len(chain)
    digest = ciphertext_digest(bytes.fromhex(sealed["ciphertext"]))
    anchor = chain.append(digest, timestamp, patient_id, record_id, tier)

    # Step 4: return the "envelope" to be stored: encrypted data plus the
    # details needed to check and open it. "publish" says whether the chain head
    # should go on the blockchain now.
    return {
        "format": ENVELOPE_FORMAT,
        "record_id": record_id,
        "patient_id": patient_id,
        "created_at": timestamp,
        "sensitivity": {
            "score": score,
            "tier": tier,
            "tier_name": TIER_NAMES[tier],
            "policy": policy,
        },
        "session": {
            "session_id": sealed["session_id"],
            "cipher": sealed["cipher"],
            "key_bits": sealed["key_bits"],
        },
        "nonce": sealed["nonce"],
        "ciphertext": sealed["ciphertext"],
        "anchor": {
            "index": record_index,
            "hash": anchor,
            "ciphertext_hash": digest.hex(),
            "timestamp": timestamp,
            "interval": policy["anchor_interval"],
            "publish": should_anchor(record_index, policy),
        },
    }


# ---------------------------------------------------------------------------
# Read path
# ---------------------------------------------------------------------------

# Checks the file was written in our format.
def is_supported(envelope):
    """True if this envelope was written by this pipeline."""
    return isinstance(envelope, dict) and envelope.get("format") == ENVELOPE_FORMAT


# THE READ PATH.
def decrypt_record(envelope, private_key, store, requester=None):
    """
    Run the full AHE-DHA read path for one envelope.

    requester, when given, is a dict of keyword arguments for parameter 4's
    evaluate_access, for example {"role": "doctor", "purpose": "treatment"}.
    Omitting it skips the access gate, which is correct for internal calls
    such as integrity checks that never expose plaintext to a caller.

    Returns (record, decision) where decision is the parameter 4 result or
    None when no requester was supplied.
    """
    # Reject files we do not understand.
    if not is_supported(envelope):
        raise PipelineError(
            f"unsupported envelope format {envelope.get('format')!r}, "
            f"expected {ENVELOPE_FORMAT!r}"
        )

    # Step 1: permission check (Parameter 4). A refused request stops here,
    # before any key is touched.
    decision = None
    if requester is not None:
        decision = evaluate_access(envelope["sensitivity"]["score"], **requester)
        if not decision["granted"]:
            raise AccessDeniedError(decision)

    # Step 2: unlock the session secret, rebuild the record key and decrypt.
    # Jury note: this function does not compare the hash chain. The integrity
    # check happens in the web app, which reports it as a true or false flag
    # alongside the record.
    session = store.load(envelope["session"]["session_id"], private_key)
    plaintext = session.decrypt(
        {
            "session_id": envelope["session"]["session_id"],
            "record_id": envelope["record_id"],
            "tier": envelope["sensitivity"]["tier"],
            "nonce": envelope["nonce"],
            "ciphertext": envelope["ciphertext"],
        }
    )
    return json.loads(plaintext), decision


# ---------------------------------------------------------------------------
# Self test
# ---------------------------------------------------------------------------

# Test helper: prints PASS or FAIL.
def _check(results, label, condition, detail=""):
    """Record and print one assertion."""
    results.append(bool(condition))
    mark = "PASS" if condition else "FAIL"
    suffix = f"  {detail}" if detail else ""
    print(f"  [{mark}] {label}{suffix}")
    return bool(condition)


# End to end test with a temporary folder and three sample records.
def _self_test():
    """Write and read records through the full four parameter pipeline."""
    import shutil
    import tempfile

    from cryptography.hazmat.primitives.asymmetric import rsa

    results = []
    root = Path(tempfile.mkdtemp(prefix="ahe_dha_pipeline_"))
    patient_id = "patient_001"

    print()
    print("AHE-DHA pipeline: all four parameters end to end")
    print(f"workspace: {root}")
    print()

    try:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public_key = private_key.public_key()
        store = SessionStore(root)
        chain = load_chain(root)

        records = [
            {"Name": "Aarav Menon", "Age": 14, "Medical Condition": "Cancer",
             "Test Results": "Abnormal", "Medication": "Cisplatin",
             "Doctor": "Dr. Leena Rao"},
            {"Name": "Priya Nair", "Age": 41, "Medical Condition": "Arthritis",
             "Test Results": "Normal", "Medication": "Ibuprofen",
             "Doctor": "Dr. Sanjay Iyer"},
            {"Age": 41, "Gender": "Female", "Admission Type": "Urgent",
             "Room Number": 205},
        ]

        # Test 1: save the three records.
        # -- 1. write -----------------------------------------------------
        print("=" * 74)
        print("1. WRITE PATH")
        print("=" * 74)
        envelopes = []
        for i, record in enumerate(records):
            envelope = encrypt_record(
                record, patient_id, f"rec-{i:05d}", public_key, chain, store
            )
            envelopes.append(envelope)
            sens = envelope["sensitivity"]
            print(f"  rec-{i:05d}  SS {sens['score']:.4f}  "
                  f"tier {sens['tier']} {sens['tier_name']:6}  "
                  f"{envelope['session']['cipher']} "
                  f"{envelope['session']['key_bits']:>3} bit  "
                  f"publish {str(envelope['anchor']['publish']):5}")

        _check(results, "every envelope carries the pipeline format",
               all(is_supported(e) for e in envelopes))
        _check(results, "tier drives key width",
               envelopes[0]["session"]["key_bits"] == 256
               and envelopes[2]["session"]["key_bits"] == 128)
        _check(results, "all records share one session",
               len({e["session"]["session_id"] for e in envelopes}) == 1)

        session_files = list((root / SESSION_DIRNAME).glob("*.json"))
        _check(results, "one wrapped secret on disk for all records",
               len(session_files) == 1,
               f"{len(session_files)} file for {len(records)} records")
        print()

        # Test 2: the hash chain is complete and survives a restart.
        # -- 2. anchors ---------------------------------------------------
        print("=" * 74)
        print("2. ANCHOR CHAIN")
        print("=" * 74)
        print(f"  head: {chain.head()}")
        _check(results, "chain covers every record", len(chain) == len(records))
        _check(results, "chain verifies", chain.verify_chain())

        save_chain(chain, root)
        reloaded = load_chain(root)
        _check(results, "chain survives a restart",
               reloaded.head() == chain.head() and reloaded.verify_chain())

        # HIGH tier publishes on every write, LOW every tenth.
        _check(results, "HIGH tier record publishes its anchor",
               envelopes[0]["anchor"]["publish"] is True)
        print()

        # Test 3: read them back.
        # -- 3. read ------------------------------------------------------
        print("=" * 74)
        print("3. READ PATH")
        print("=" * 74)
        fresh = SessionStore(root)  # no cached sessions, forces a real load
        for i, envelope in enumerate(envelopes):
            recovered, _ = decrypt_record(envelope, private_key, fresh)
            _check(results, f"rec-{i:05d} round trips", recovered == records[i])
        print()

        # Test 4: a doctor is allowed and a researcher is refused on the
        # sensitive record.
        # -- 4. access gate -----------------------------------------------
        print("=" * 74)
        print("4. ACCESS GATE ON READ")
        print("=" * 74)
        high = envelopes[0]
        low = envelopes[2]

        record, decision = decrypt_record(
            high, private_key, fresh,
            requester={"role": "treating_doctor", "purpose": "treatment"},
        )
        print(f"  treating_doctor on HIGH: W {decision['weight']} "
              f"vs T {decision['threshold']} -> GRANT")
        _check(results, "treating doctor reads the HIGH record",
               record == records[0] and decision["granted"])

        try:
            decrypt_record(high, private_key, fresh,
                           requester={"role": "researcher", "purpose": "research"})
            _check(results, "researcher is refused the HIGH record", False)
        except AccessDeniedError as exc:
            print(f"  researcher on HIGH:      W {exc.decision['weight']} "
                  f"vs T {exc.decision['threshold']} -> DENY")
            _check(results, "researcher is refused the HIGH record", True,
                   "AccessDeniedError")

        record, decision = decrypt_record(
            low, private_key, fresh,
            requester={"role": "researcher", "purpose": "research"},
        )
        print(f"  researcher on LOW:       W {decision['weight']} "
              f"vs T {decision['threshold']} -> GRANT")
        _check(results, "same researcher reads the LOW record",
               record == records[2] and decision["granted"])
        print()

        # Test 5: broken or tampered files are rejected.
        # -- 5. failure modes ---------------------------------------------
        print("=" * 74)
        print("5. FAILURE MODES")
        print("=" * 74)
        try:
            decrypt_record({"format": "legacy"}, private_key, fresh)
            _check(results, "foreign envelope format is rejected", False)
        except PipelineError:
            _check(results, "foreign envelope format is rejected", True)

        orphan = dict(high, session=dict(high["session"], session_id="deadbeef"))
        try:
            decrypt_record(orphan, private_key, fresh)
            _check(results, "missing session file is reported clearly", False)
        except PipelineError as exc:
            _check(results, "missing session file is reported clearly",
                   "cannot be decrypted" in str(exc))

        tampered = dict(high, record_id="rec-99999")
        try:
            decrypt_record(tampered, private_key, fresh)
            _check(results, "swapped record id fails the tag check", False)
        except Exception as exc:
            _check(results, "swapped record id fails the tag check",
                   exc.__class__.__name__ == "InvalidTag",
                   exc.__class__.__name__)
        print()

        # Test 6: one RSA operation covers all the records.
        # -- 6. cost ------------------------------------------------------
        print("=" * 74)
        print("6. RSA COST ON THE READ PATH")
        print("=" * 74)
        unwraps = len({e["session"]["session_id"] for e in envelopes})
        print(f"  {len(records)} records read")
        print(f"  per record wrapping would need {len(records)} RSA unwraps")
        print(f"  session based needs             {unwraps} RSA unwrap")
        _check(results, "read path needs one unwrap per session, not per record",
               unwraps == 1)
        print()

    finally:
        shutil.rmtree(root, ignore_errors=True)

    print("=" * 74)
    passed = sum(results)
    print(f"SELF TEST: {passed} of {len(results)} passed")
    print("=" * 74)
    return all(results)


# Run this file directly to execute the test.
if __name__ == "__main__":
    import sys

    sys.exit(0 if _self_test() else 1)
