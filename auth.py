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

import os
from functools import wraps

from flask import session, jsonify

from ahe_dha.access import CLINICAL_ROLES

#: Every sandbox account shares one password so the demo stays easy to drive.
#: Override with BLOCKMEDCHAIN_SANDBOX_PASSWORD before starting the app.
DEFAULT_SANDBOX_PASSWORD = "sandbox"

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


def sandbox_password() -> str:
    """The password every sandbox account accepts."""
    return os.environ.get(
        "BLOCKMEDCHAIN_SANDBOX_PASSWORD", DEFAULT_SANDBOX_PASSWORD
    )


def verify_credentials(username, password):
    """Check a sandbox login.

    Returns the identity mapping on success, None on failure. Both the
    unknown-user and wrong-password paths return None so the caller cannot
    tell which one failed.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        return None

    account = SANDBOX_ACCOUNTS.get(username.strip().lower())
    if account is None:
        return None
    if password != sandbox_password():
        return None

    role, patient_id, regulation = account
    return {
        "username": username.strip().lower(),
        "role": role,
        "patient_id": patient_id,
        "regulation": regulation,
    }


def current_identity():
    """The identity in the active session, or None when not signed in."""
    identity = session.get("identity")
    if not isinstance(identity, dict):
        return None
    if identity.get("username") not in SANDBOX_ACCOUNTS:
        # The account table changed since this cookie was issued.
        return None
    return identity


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
POLICY_FIELDS = ("role", "purpose", "regulation", "is_owner", "emergency")


def policy_kwargs(requester):
    """Reduce a requester to just the fields parameter 4 scores."""
    return {k: requester[k] for k in POLICY_FIELDS if k in requester}


def requester_for(identity, patient_id, purpose="treatment", emergency=False):
    """Build the requester that AHE-DHA parameter 4 will score.

    role, is_owner and regulation come from the authenticated identity.
    purpose is the caller's stated intent. emergency is honoured only for
    clinical roles, so a researcher cannot declare its way past a threshold.
    """
    role = identity["role"]
    declared_emergency = bool(emergency)
    effective_emergency = declared_emergency and role.lower() in CLINICAL_ROLES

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
