# FILE IN ONE LINE: sign-in and roles. It decides who you are. access.py then
# decides what you may read.
# The important point: your role comes from your account on the server, never
# from anything the browser sends.
"""
Sandbox identity and session authentication for the BlockMedChain demo.

Why this module exists
----------------------
AHE-DHA parameter 4 decides a read by weighing *who is asking* against how
sensitive the record is. That decision is only meaningful if the framework
controls the answer to "who is asking". The earlier prototype took role,
is_owner and emergency straight from the query string, so any caller could
assert its own identity:

    GET /retrieve/patient_001/rec_abc?is_owner=true

is_owner short-circuits the access rule to an unconditional grant, so that
one request returned plaintext for any record. The policy engine was never
wrong; nothing bound its inputs to an authenticated principal.

This module supplies that binding. A caller logs in once, the server keeps
the identity in a signed session cookie, and the fields that decide access
are derived from that identity rather than read from the request.

What is server-derived and what is not
--------------------------------------
    role        server-derived. Fixed by the account. Never client-supplied.
    is_owner    server-derived. True only when a patient account requests its
                own patient_id.
    emergency   client-declared, but ignored for non-clinical roles, and
                always recorded in the returned requester so the audit view
                can show that break-glass was invoked.
    purpose     client-declared. A stated intent is legitimately the caller's
                to give; an unrecognised purpose scores low in access.py
                rather than defaulting into access.
    regulation  server-derived from the account's regime.

Scope
-----
This is a *sandbox* credential store for a local, single-user demo running on
synthetic Kaggle data. The accounts below are fixed demo logins, documented
in the README and printed at startup. A real deployment must replace this
module with a real identity provider; nothing here is designed to withstand
an attacker who can reach the port.
"""

# Tools for password hashing and random values.
import hashlib
import json
import os
import secrets
from functools import wraps

from flask import session, jsonify

import config
from ahe_dha.access import CLINICAL_ROLES

# All demo accounts share one password.
#: Every sandbox account shares one password so the demo stays easy to drive.
#: Override with BLOCKMEDCHAIN_SANDBOX_PASSWORD before starting the app.
DEFAULT_SANDBOX_PASSWORD = "sandbox"

# The fixed demo accounts: role, which patient they are (if any) and which
# privacy law applies. alice is the demo patient, drsmith a doctor, res_m a
# researcher.
#: username -> (role, patient_id, regulation)
#:
#: patient_id is set only for patient accounts, and is what makes is_owner
#: derivable. Clinical and research accounts carry None, so they can never
#: be the data subject of any record.
SANDBOX_ACCOUNTS = {
    "alice":   ("patient",         "patient_001", "HIPAA"),
    "drjones": ("treating_doctor", None,          "HIPAA"),
    "drsmith": ("doctor",          None,          "HIPAA"),
    "nurse_r": ("nurse",           None,          "HIPAA"),
    "pharm_k": ("pharmacist",      None,          "HIPAA"),
    "res_m":   ("researcher",      None,          "GDPR"),
    "admin_t": ("admin",           None,          "HIPAA"),
}


# Returns the demo password (can be changed with an environment setting).
def sandbox_password() -> str:
    """The password every sandbox account accepts."""
    return os.environ.get(
        "BLOCKMEDCHAIN_SANDBOX_PASSWORD", DEFAULT_SANDBOX_PASSWORD
    )


# ---------------------------------------------------------------------------
# Patient accounts created at registration
# ---------------------------------------------------------------------------
# SANDBOX_ACCOUNTS above is a fixed table, so only patient_001 (via alice) ever
# had a way to sign in. Registering a new patient created their keypair, their
# wallet and their on-chain entry, but no login, which left them unable to
# exercise the one right the framework reserves for them: consent.
#
# Registration now also mints a login account, persisted beside the other
# mutable state so it survives a redeploy. These are real generated passwords
# rather than the shared demo one, hashed with PBKDF2, because unlike the
# sandbox logins they are not meant to be published in a README.

#: PBKDF2-HMAC-SHA256 iterations. High enough to be meaningful, low enough that
#: a login on a shared-cpu Fly machine stays well under a second.
# How many times a patient password is hashed. More rounds make guessing slower.
PBKDF2_ROUNDS = 200_000


# ---------------------------------------------------------------------------
# Mobile numbers as a second sign-in identifier
# ---------------------------------------------------------------------------
# A generated login is named after the patient id, which is an internal
# identifier a patient has no reason to remember. A mobile number is the one
# identifier they already know, so it is accepted as an alternative name for
# the same account.
#
# This is an identifier, not a second factor. Authentication is still the
# account password checked in verify_credentials, so the trust boundary the
# rest of the framework depends on is unchanged: resolving a number only
# decides *which* account the password is checked against. No message is sent
# to the number and possession of it is never proved.

#: Shortest and longest run of digits accepted. The upper bound is E.164's.
# Allowed length of a mobile number.
MOBILE_MIN_DIGITS = 8
MOBILE_MAX_DIGITS = 15

#: Punctuation people type into a phone field, and that carries no meaning.
MOBILE_SEPARATORS = frozenset(" -().")


# Cleans a mobile number into one standard form, or rejects it.
def normalise_mobile(raw):
    """Canonical form of a mobile number, or None when it is unusable.

    Separators are dropped so that "+91 98765-43210" and "+919876543210" are
    one number. A leading "+" is kept, because it is the difference between a
    national and an international number and dropping it would merge two
    numbers that are not the same.

    The consequence, stated plainly because it is a real limitation: a patient
    registered as "+919876543210" cannot sign in as "9876543210". Inferring a
    country code would mean guessing, and guessing wrong here maps one
    patient's number onto another patient's account.
    """
    if not isinstance(raw, str):
        return None

    stripped = raw.strip()
    if not stripped:
        return None

    international = stripped.startswith("+")
    body = stripped[1:] if international else stripped

    # Anything that is neither a digit nor known punctuation means this is not
    # a phone number, and it must not be silently reduced to one.
    if any(not ch.isdigit() and ch not in MOBILE_SEPARATORS for ch in body):
        return None

    digits = "".join(ch for ch in body if ch.isdigit())
    if not MOBILE_MIN_DIGITS <= len(digits) <= MOBILE_MAX_DIGITS:
        return None

    return ("+" if international else "") + digits


# Finds which account has a mobile number.
def account_for_mobile(mobile):
    """The username of the account holding this number, or None.

    Only generated patient accounts carry a number. The fixed sandbox logins
    are a published demo table and are deliberately left without one.
    """
    canonical = normalise_mobile(mobile)
    if canonical is None:
        return None
    for username, record in load_patient_accounts().items():
        if record.get("mobile") == canonical:
            return username
    return None


# File where new patient logins are stored.
def patient_accounts_path():
    """Where generated patient logins are kept."""
    return config.instance_dir() / "patient_accounts.json"


# Reads those logins.
def load_patient_accounts() -> dict:
    """Read the generated accounts, tolerating a missing or corrupt file."""
    path = patient_accounts_path()
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        # A half-written file must not lock everyone out. Treat it as empty;
        # the sandbox accounts still work, so the demo stays drivable.
        return {}


# Saves them.
def save_patient_accounts(accounts: dict) -> None:
    """Write the generated accounts, creating the instance directory."""
    path = patient_accounts_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(accounts, indent=2), encoding="utf-8")


# Scrambles a password with a random salt (PBKDF2). The real password is never
# saved.
def _hash_password(password: str, salt: str) -> str:
    """PBKDF2-HMAC-SHA256 of a password against a hex salt."""
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ROUNDS
    ).hex()


# Finds the login belonging to a patient.
def patient_account_for(patient_id: str):
    """The username of the account that owns patient_id, or None.

    Covers both tables, so a patient already represented by a sandbox login
    (alice owns patient_001) does not get a second, duplicate account.
    """
    for username, (_role, owned, _reg) in SANDBOX_ACCOUNTS.items():
        if owned == patient_id:
            return username
    for username, record in load_patient_accounts().items():
        if record.get("patient_id") == patient_id:
            return username
    return None


# Creates a login for a newly registered patient, with a random 12 character
# password.
def create_patient_account(patient_id: str, regulation: str = "HIPAA",
                           mobile=None):
    """Mint a login for a newly registered patient.

    Returns {"username", "password", "mobile", "created"}. The password is
    returned in clear exactly once, for the registrar to hand over, and only
    its hash is stored. When the patient already has an account, created is
    False and no password is returned, since the stored one cannot be
    recovered.

    The username is the patient id itself. It is already validated as a safe
    identifier by limits.validate_patient_id, and a predictable username means
    the patient does not have to be told two separate things.

    mobile is optional. When given it is stored in canonical form and becomes
    a second name for this account, so the patient can sign in with the
    identifier they already know instead of the internal patient id.

    Raises ValueError when mobile is not a usable number, or when it already
    belongs to a different account. Both are refusals rather than silent
    drops: a number quietly discarded would leave the registrar telling the
    patient about a sign-in that does not work, and a number quietly reused
    would point two patients at one account.
    """
    canonical = None
    if mobile is not None and str(mobile).strip():
        canonical = normalise_mobile(mobile)
        if canonical is None:
            raise ValueError("that mobile number is not usable")
        owner = account_for_mobile(canonical)
        if owner is not None and owner != patient_id:
            raise ValueError("that mobile number is already in use")

    existing = patient_account_for(patient_id)
    if existing is not None:
        return {
            "username": existing,
            "password": None,
            "mobile": None,
            "created": False,
        }

    salt = secrets.token_hex(16)
    # token_urlsafe(9) gives 12 characters: long enough to resist guessing,
    # short enough to read aloud at a reception desk.
    password = secrets.token_urlsafe(9)

    accounts = load_patient_accounts()
    accounts[patient_id] = {
        "role": "patient",
        "patient_id": patient_id,
        "regulation": regulation,
        "salt": salt,
        "password_hash": _hash_password(password, salt),
        # The registrar has seen this password, so it has to be replaced.
        "must_change": True,
    }
    if canonical is not None:
        accounts[patient_id]["mobile"] = canonical
    save_patient_accounts(accounts)

    return {
        "username": patient_id,
        "password": password,
        "mobile": canonical,
        "created": True,
    }


# Changes a patient's password.
def set_patient_password(username: str, new_password: str) -> bool:
    """Replace a generated account's password. False if there is no such account.

    Only generated accounts can be changed here. The fixed demo logins share
    one password that comes from the environment, so rewriting it per account
    would make the sandbox behave inconsistently for no gain.

    A new salt is drawn as well as a new hash, so two accounts that happen to
    choose the same password still store different hashes.
    """
    accounts = load_patient_accounts()
    record = accounts.get(username)
    if record is None:
        return False

    salt = secrets.token_hex(16)
    record["salt"] = salt
    record["password_hash"] = _hash_password(new_password, salt)
    record["must_change"] = False
    accounts[username] = record
    save_patient_accounts(accounts)
    return True


# Is this account still on a password that someone else has seen?
def needs_new_password(username: str) -> bool:
    """True for a generated patient account whose password was never replaced.

    Accounts created before this flag existed count as not yet replaced.
    Fixed demo logins are not generated accounts, so they are never affected.
    """
    record = load_patient_accounts().get(username)
    return record is not None and record.get("must_change", True)


# Does this account exist?
def account_exists(username: str) -> bool:
    """True when the username names a sandbox or a generated account."""
    if username in SANDBOX_ACCOUNTS:
        return True
    return username in load_patient_accounts()


# ---------------------------------------------------------------------------
# Role groups, shared by the routes and the templates
# ---------------------------------------------------------------------------
# The API already refuses the wrong role, so these exist to stop the interface
# offering actions that are going to be refused. Defining them once means a
# form is never shown to someone the endpoint will turn away.

#: May register a new patient. Mirrors the /register decorator.
# Which roles may do what: register, upload, count as staff, view the database.
REGISTRAR_ROLES = frozenset({"admin", "treating_doctor", "doctor"})

#: May upload a record. Mirrors the /upload decorator.
UPLOADER_ROLES = frozenset({"admin", "treating_doctor", "doctor", "nurse"})

#: Everyone who works at the institution rather than being a data subject.
STAFF_ROLES = frozenset({
    "admin", "treating_doctor", "doctor", "nurse", "pharmacist", "researcher",
})

#: May view the storage inventory.
#:
#: Narrower than STAFF_ROLES on purpose. The database view is an operator's
#: index of every patient and every record in the store, so it discloses who
#: exists and how much is held on each of them, independently of any access
#: decision about the records themselves. A nurse, pharmacist or researcher has
#: no need for that, and a patient certainly does not.
DATABASE_ROLES = frozenset({"admin", "treating_doctor", "doctor"})


# Which page a user lands on after signing in.
def home_path(role: str) -> str:
    """The dashboard a role should land on after signing in.

    Patients get their own page, which holds consent and nothing else. Every
    staff role gets the provider page, which holds registration, upload and
    retrieval, each shown only to the roles permitted to use it.
    """
    return "/patient" if (role or "").lower() == "patient" else "/provider"


# CHECK THE PASSWORD. Returns the user's identity, or nothing if wrong.
def verify_credentials(username, password):
    """Check a sandbox login.

    username is either an account name, a patient id, or the mobile number a
    patient gave at registration. All three resolve to one account, and the
    password is what authenticates in every case; a number is an identifier
    only. The identity returned always carries the account username, so
    nothing downstream has to know which form was typed.

    Returns the identity mapping on success, None on failure. The unknown
    user, unknown number and wrong password paths all return None so the
    caller cannot tell which one failed.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        return None

    name = username.strip().lower()

    # Demo accounts compare against the shared password.
    account = SANDBOX_ACCOUNTS.get(name)
    if account is not None:
        if password != sandbox_password():
            return None
        role, patient_id, regulation = account
        return {
            "username": name,
            "role": role,
            "patient_id": patient_id,
            "regulation": regulation,
        }

    # Generated patient accounts carry their own hashed password rather than
    # the shared sandbox one.
    # Patient accounts compare hashes. A mobile number may be used instead of
    # the username.
    accounts = load_patient_accounts()

    # A generated username is the patient id as registered, which may contain
    # capitals. Take an exact match first, then a case-insensitive one only
    # when it is unambiguous.
    typed = username.strip()
    if typed in accounts:
        name = typed
    elif name not in accounts:
        matches = [key for key in accounts if key.lower() == name]
        if len(matches) == 1:
            name = matches[0]
    record = accounts.get(name)

    if record is None:
        # Not an account name, so try it as a mobile number. Resolution only
        # selects the account; the password below still has to match.
        owner = account_for_mobile(username)
        if owner is not None:
            name = owner
            record = accounts.get(owner)

    if record is None:
        return None
    expected = record.get("password_hash", "")
    actual = _hash_password(password, record.get("salt", ""))
    # Constant-time compare, so a wrong password cannot be narrowed down by
    # timing how far the comparison got.
    if not secrets.compare_digest(expected, actual):
        return None

    return {
        "username": name,
        "role": record.get("role", "patient"),
        "patient_id": record.get("patient_id"),
        "regulation": record.get("regulation", "HIPAA"),
    }


# Returns the signed-in user from the session cookie, if the account still
# exists.
def current_identity():
    """The identity in the active session, or None when not signed in."""
    identity = session.get("identity")
    if not isinstance(identity, dict):
        return None
    if not account_exists(identity.get("username", "")):
        # The account is gone since this cookie was issued, either because the
        # sandbox table changed or because the generated account was removed.
        return None
    return identity


# Guard: must be signed in (error 401 otherwise).
def login_required(view):
    """Refuse the request with 401 unless a session identity is present."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_identity() is None:
            return jsonify({
                "error": "authentication required",
                "detail": "POST /login with a sandbox account first",
            }), 401
        return view(*args, **kwargs)

    return wrapper


# Guard: must have one of these roles (error 403 otherwise).
def roles_required(*allowed):
    """Refuse the request with 403 unless the session role is in allowed."""
    allowed_set = {r.lower() for r in allowed}

    def decorator(view):
        @wraps(view)
        @login_required
        def wrapper(*args, **kwargs):
            identity = current_identity()
            if identity["role"].lower() not in allowed_set:
                return jsonify({
                    "error": "role not permitted",
                    "role": identity["role"],
                    "permitted": sorted(allowed_set),
                }), 403
            return view(*args, **kwargs)

        return wrapper

    return decorator


#: The requester keys that AHE-DHA parameter 4 accepts as keyword arguments.
#: requester_for returns more than this, because the audit trail wants to
#: record who asked and whether a declared emergency was stripped, but
#: evaluate_access is called as evaluate_access(score, **requester) and would
#: raise on any extra key. policy_kwargs is the boundary between the two.
# The details the access formula needs.
POLICY_FIELDS = ("role", "purpose", "regulation", "is_owner", "emergency")


# Keeps only those details.
def policy_kwargs(requester):
    """Reduce a requester to just the fields parameter 4 scores."""
    return {k: requester[k] for k in POLICY_FIELDS if k in requester}


# Builds the "who is asking and why" information from the login. "Emergency"
# only counts for clinical roles.
def requester_for(identity, patient_id, purpose="treatment", emergency=False):
    """Build the requester that AHE-DHA parameter 4 will score.

    role, is_owner and regulation come from the authenticated identity.
    purpose is the caller's stated intent. emergency is honoured only for
    clinical roles, so a researcher cannot declare its way past a threshold.
    """
    role = identity["role"]
    declared_emergency = bool(emergency)
    # A patient account is never clinical staff. Without this, one patient could
    # read another's record just by declaring an emergency.
    effective_emergency = (
        declared_emergency
        and role.lower() in CLINICAL_ROLES
        and role.lower() != "patient"
    )

    return {
        "role": role,
        "purpose": purpose if isinstance(purpose, str) and purpose else "unknown",
        "regulation": identity["regulation"],
        "is_owner": (
            identity["patient_id"] is not None
            and identity["patient_id"] == patient_id
        ),
        "emergency": effective_emergency,
        # Kept so the audit trail records an attempt that was stripped.
        "emergency_declared": declared_emergency,
        "username": identity["username"],
    }


# Built-in test of sign-in, roles, accounts and mobile numbers.
if __name__ == "__main__":
    results = []

    def _check(label, condition):
        results.append(bool(condition))
        status = "PASS" if condition else "FAIL"
        print("  [" + status + "] " + label)

    print("auth.py self test")

    good = verify_credentials("alice", sandbox_password())
    _check("valid login returns identity", good is not None)
    _check("role comes from the table", good["role"] == "patient")
    _check("patient account carries its patient_id",
           good["patient_id"] == "patient_001")

    _check("wrong password refused",
           verify_credentials("alice", "not-the-password") is None)
    _check("unknown user refused",
           verify_credentials("nobody", sandbox_password()) is None)
    _check("non-string input refused",
           verify_credentials(None, None) is None)

    alice = verify_credentials("alice", sandbox_password())
    own = requester_for(alice, "patient_001")
    other = requester_for(alice, "patient_002")
    _check("is_owner true on own record", own["is_owner"] is True)
    _check("is_owner false on another patient", other["is_owner"] is False)

    doctor = verify_credentials("drsmith", sandbox_password())
    doc_req = requester_for(doctor, "patient_001")
    _check("clinical account is never owner", doc_req["is_owner"] is False)
    _check("role is not client supplied", doc_req["role"] == "doctor")

    glass = requester_for(doctor, "patient_001", "emergency", emergency=True)
    _check("clinical role keeps break-glass", glass["emergency"] is True)

    researcher = verify_credentials("res_m", sandbox_password())
    fake_glass = requester_for(
        researcher, "patient_001", "research", emergency=True
    )
    _check("non-clinical break-glass stripped",
           fake_glass["emergency"] is False)
    _check("stripped attempt still recorded",
           fake_glass["emergency_declared"] is True)
    _check("researcher carries its own regime",
           fake_glass["regulation"] == "GDPR")

    blank = requester_for(doctor, "patient_001", purpose="")
    _check("empty purpose falls back to unknown",
           blank["purpose"] == "unknown")

    # --- generated patient accounts -------------------------------------
    # Exercised against a throwaway data dir so the real store is untouched.
    import tempfile

    tmp = tempfile.mkdtemp(prefix="auth_selftest_")
    saved_dir = os.environ.get("BLOCKMEDCHAIN_DATA_DIR")
    os.environ["BLOCKMEDCHAIN_DATA_DIR"] = tmp
    try:
        _check("no generated accounts to start", load_patient_accounts() == {})

        made = create_patient_account("patient_042")
        _check("account is created", made["created"] is True)
        _check("username is the patient id", made["username"] == "patient_042")
        _check("a password is returned once", bool(made["password"]))

        stored = load_patient_accounts()["patient_042"]
        _check("password is not stored in clear",
               made["password"] not in json.dumps(stored))
        _check("a salt is stored", len(stored["salt"]) == 32)

        good = verify_credentials("patient_042", made["password"])
        _check("generated account can sign in", good is not None)
        _check("it is a patient", good["role"] == "patient")
        _check("it owns its own record", good["patient_id"] == "patient_042")

        _check("wrong password refused",
               verify_credentials("patient_042", "wrong") is None)
        _check("the shared sandbox password does not work on it",
               verify_credentials("patient_042", sandbox_password()) is None)

        again = create_patient_account("patient_042")
        _check("registering twice does not duplicate",
               again["created"] is False and again["password"] is None)

        _check("a sandbox-owned patient is not given a second account",
               create_patient_account("patient_001")["username"] == "alice")

        _check("account_exists sees generated accounts",
               account_exists("patient_042"))
        _check("account_exists sees sandbox accounts", account_exists("alice"))
        _check("account_exists refuses an unknown name",
               not account_exists("nobody"))

        own = requester_for(good, "patient_042")
        other = requester_for(good, "patient_001")
        _check("generated account owns its record", own["is_owner"] is True)
        _check("and not anyone else's", other["is_owner"] is False)

        # --- capitals in a patient id -----------------------------------
        upper = create_patient_account("PAT_Upper")
        for typed in ("PAT_Upper", "pat_upper"):
            found = verify_credentials(typed, upper["password"])
            _check("patient id with capitals signs in as " + typed,
                   found is not None and found["username"] == "PAT_Upper")

        # --- mobile number as a second identifier -----------------------
        _check("separators are dropped",
               normalise_mobile("+91 98765-43210") == "+919876543210")
        _check("a national number keeps no plus",
               normalise_mobile("9876543210") == "9876543210")
        _check("the plus is significant",
               normalise_mobile("+919876543210")
               != normalise_mobile("919876543210"))
        _check("letters are refused", normalise_mobile("call-me") is None)
        _check("too short is refused", normalise_mobile("12345") is None)
        _check("too long is refused", normalise_mobile("1" * 16) is None)
        _check("blank is refused", normalise_mobile("   ") is None)
        _check("non-string is refused", normalise_mobile(None) is None)

        with_mobile = create_patient_account(
            "patient_043", mobile="+91 98765-43210"
        )
        _check("account with a mobile is created",
               with_mobile["created"] is True)
        _check("the stored number is canonical",
               with_mobile["mobile"] == "+919876543210")

        by_mobile = verify_credentials(
            "+91 98765 43210", with_mobile["password"]
        )
        _check("a patient can sign in by mobile", by_mobile is not None)
        _check("signing in by mobile yields the account username",
               by_mobile["username"] == "patient_043")
        _check("and the same ownership",
               requester_for(by_mobile, "patient_043")["is_owner"] is True)

        _check("the patient id still works",
               verify_credentials("patient_043", with_mobile["password"])
               is not None)
        _check("a mobile is not a password bypass",
               verify_credentials("+919876543210", "wrong") is None)
        _check("an unknown number is refused",
               verify_credentials("+919999999999",
                                  with_mobile["password"]) is None)

        _check("account_for_mobile finds the owner",
               account_for_mobile("098765 43210") is None
               and account_for_mobile("+919876543210") == "patient_043")

        duplicate = None
        try:
            create_patient_account("patient_044", mobile="+919876543210")
        except ValueError as exc:
            duplicate = str(exc)
        _check("a number cannot be shared by two patients",
               duplicate is not None)

        rejected = None
        try:
            create_patient_account("patient_045", mobile="not-a-number")
        except ValueError as exc:
            rejected = str(exc)
        _check("an unusable number is refused, not dropped",
               rejected is not None)
        _check("the refused account was not created",
               "patient_045" not in load_patient_accounts())

        _check("a patient without a mobile still signs in",
               verify_credentials("patient_042", made["password"]) is not None)
    finally:
        if saved_dir is None:
            os.environ.pop("BLOCKMEDCHAIN_DATA_DIR", None)
        else:
            os.environ["BLOCKMEDCHAIN_DATA_DIR"] = saved_dir

    # policy_kwargs must match evaluate_access's signature exactly, or the
    # retrieve path raises TypeError on every read.
    import inspect

    from ahe_dha.access import evaluate_access

    accepted = set(inspect.signature(evaluate_access).parameters) - {"subject"}
    kwargs = policy_kwargs(requester_for(doctor, "patient_001"))
    _check("policy_kwargs drops audit-only fields",
           set(kwargs) <= accepted)
    _check("policy_kwargs keeps every scored field",
           set(kwargs) == set(POLICY_FIELDS))
    _check("evaluate_access accepts the reduced requester",
           evaluate_access(0.5, **kwargs)["granted"] in (True, False))

    print("\n" + str(sum(results)) + " of " + str(len(results)) + " passed")
    raise SystemExit(0 if all(results) else 1)
