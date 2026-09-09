"""
BlockMedChain -- Flask REST API
================================
Connects the AHE-DHA encryption engine, off-chain storage, and on-chain
smart contracts into a unified backend.

Encryption runs through the ahe_dha package, which composes all four
parameters:
    1. Sensitivity score and tier decide the cipher strength per record
    2. Session keys supply that cipher, one RSA wrap per session not per record
    3. Time-chained anchors give tamper evidence, persisted across restarts
    4. Access weights gate every read against the record's own sensitivity

Endpoints:
    POST   /register            Register a new patient
    POST   /upload              Encrypt record, store off-chain, hash on-chain
    GET    /retrieve/<id>       Verify, gate by parameter 4, decrypt
    POST   /grant-access        Patient grants provider access via contract
    POST   /revoke-access       Patient revokes provider access via contract
    GET    /audit/<id>          Full audit trail for a patient (on-chain)
    GET    /api/chain           Anchor chain head and tamper check
    GET    /api/access-preview  Score an access request without reading
    POST   /api/sensitivity     Score a record without storing it

Start:
    python app.py
"""

import json
import hashlib
import os
import secrets
from pathlib import Path

from functools import wraps

from flask import (
    Flask, jsonify, redirect, render_template, request, session,
)
from web3 import Web3

import config
import deploy_contracts
import limits
from auth import (
    DATABASE_ROLES,
    REGISTRAR_ROLES,
    SANDBOX_ACCOUNTS,
    STAFF_ROLES,
    UPLOADER_ROLES,
    account_for_mobile,
    create_patient_account,
    current_identity,
    home_path,
    login_required,
    normalise_mobile,
    policy_kwargs,
    requester_for,
    roles_required,
    sandbox_password,
    set_patient_password,
    verify_credentials,
)
from ahe_dha import evaluate_access, explain
from ahe_dha.pipeline import (
    AccessDeniedError,
    SessionStore,
    load_chain,
    save_chain,
)

# RSA keypair handling is generic crypto plumbing rather than part of the
# AHE-DHA contribution, so it still comes from the prototype module.
from legacy_ahe_dha import (
    generate_rsa_keypair,
    serialize_public_key,
    serialize_private_key,
    load_public_key,
    load_private_key,
)
from offchain_storage import (
    store_record,
    retrieve_record,
    discard_record,
    verify_integrity,
    list_patient_records,
    generate_record_id,
    sha256_of_bytes,
    patient_dirs,
    STORAGE_ROOT,
)

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

app = Flask(__name__)

PROJECT_ROOT = config.PROJECT_ROOT

# All mutable state lives under one root so a hosted deployment can put it on
# a volume. Unset, this is the project directory. See config.py.
DATA_ROOT = config.data_root()

# ---------------------------------------------------------------------------
# Sandbox hardening
# ---------------------------------------------------------------------------
# This ships as a local sandbox: it binds to the loopback interface, runs on
# synthetic Kaggle data, and is not intended to face a network. The settings
# below are the ones that still matter at that scope, namely keeping session
# cookies unforgeable and bounding what a single request can do.

# Signing key for the session cookie. Generated on first run and kept in
# instance/secret_key so sessions survive a restart. Override in the
# environment to pin it.
_SECRET_PATH = config.instance_dir() / "secret_key"


def _load_secret_key() -> str:
    """Return a stable session signing key, generating one on first run."""
    env_key = os.environ.get("BLOCKMEDCHAIN_SECRET_KEY")
    if env_key:
        return env_key
    if _SECRET_PATH.exists():
        return _SECRET_PATH.read_text(encoding="utf-8").strip()
    generated = secrets.token_hex(32)
    _SECRET_PATH.parent.mkdir(parents=True, exist_ok=True)
    _SECRET_PATH.write_text(generated, encoding="utf-8")
    return generated


HOSTED = config.is_hosted()

app.config.update(
    SECRET_KEY=_load_secret_key(),
    # An EHR payload is a small JSON object. Anything past 2 MB is a mistake
    # or an attempt to exhaust memory, so refuse it before parsing.
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    # Lax stops the cookie riding along on cross-site POSTs, which is the
    # CSRF exposure that matters for a browser-driven demo.
    SESSION_COOKIE_SAMESITE="Lax",
    # Tracks hosted mode, with an override for testing the hosted image over
    # plain HTTP. See config.cookie_secure.
    SESSION_COOKIE_SECURE=config.cookie_secure(),
)

if HOSTED:
    # The platform terminates TLS and forwards over plain HTTP, so without
    # this Flask sees http:// and the wrong peer address. ProxyFix rewrites
    # scheme and remote_addr from the forwarding headers, which is what makes
    # url_for produce https links and what makes the rate limiter key on the
    # real client rather than on the proxy.
    #
    # x_for=1 trusts exactly one hop. Trusting more would let a client forge
    # its own address by sending its own X-Forwarded-For.
    from werkzeug.middleware.proxy_fix import ProxyFix

    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


@app.after_request
def security_headers(response):
    """Set the headers a browser needs to defend the page.

    None of these were present. They matter here because the app renders
    attacker-supplied content: a record is whatever JSON was posted to
    /upload, and a stored XSS in the record view executed in the session of
    every clinician who opened it. Escaping is the fix; these are the layer
    that limits the damage when an escape is missed somewhere else.

    Content-Security-Policy is the important one. 'unsafe-inline' for styles
    is needed because the landing page carries an inline <style> block, and
    for scripts because several templates use inline onclick handlers.
    Removing both is worth doing later; script-src without 'unsafe-inline'
    would have blocked the XSS outright rather than merely limiting it.
    """
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com "
        "https://cdnjs.cloudflare.com; "
        "font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'",
    )

    # Only meaningful over TLS, and only correct when the platform terminates
    # it. Sending it from the local sandbox would pin a browser to HTTPS for a
    # host that does not serve it.
    if HOSTED:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


def asset(filename: str) -> str:
    """A /static URL carrying the file's modification time.

    Markup and script are versioned separately by the browser, so a page can
    end up with fresh HTML and a cached script. That combination is worse than
    either being stale on its own: a control renders, and does nothing when
    clicked, with no error to explain it. It is exactly how the sign-in
    dialog's show-password button came to exist on a page whose app.js had
    never heard of it.

    Stamping the mtime into the URL means new markup asks for a new URL, so
    the two can no longer disagree. Falling back to no stamp keeps a missing
    file from taking the page down with it.
    """
    path = app.static_folder and Path(app.static_folder) / filename
    try:
        return f"/static/{filename}?v={int(path.stat().st_mtime)}"
    except (OSError, TypeError):
        return f"/static/{filename}"


@app.context_processor
def inject_deployment_context():
    """Expose deployment scope and the signed-in identity to every template.

    The synthetic-data banner only renders on a public deployment, so the
    local sandbox stays uncluttered while the hosted one carries the warning
    on every page.

    identity and the role groups let a template omit any control the API
    would refuse. The API is still the thing that enforces; this only stops
    the interface offering an action that is going to come back 403.
    """
    return {
        "hosted": HOSTED,
        "asset": asset,
        "identity": current_identity(),
        "registrar_roles": REGISTRAR_ROLES,
        "database_roles": DATABASE_ROLES,
        "uploader_roles": UPLOADER_ROLES,
        "staff_roles": STAFF_ROLES,
    }


def page_login_required(view):
    """Send a signed-out visitor to the landing page instead of a dashboard.

    The dashboards were reachable signed out, so the forms rendered, were
    filled in, and only then returned 401. Redirecting means the first thing
    an unauthenticated visitor sees is the way in.
    """

    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_identity() is None:
            return redirect("/?signin=1")
        return view(*args, **kwargs)

    return wrapper


def page_roles_required(*allowed):
    """Restrict a dashboard page to particular roles.

    Filtering the sidebar hid the wrong pages but did not close them: typing
    /database as a patient still rendered the operator's inventory of the whole
    store. Nav is a convenience; this is the gate.

    A signed-out visitor is sent to sign in. A signed-in one on the wrong page
    is redirected to their own dashboard rather than shown an error, since
    there is always somewhere correct to send them.
    """
    allowed_set = {r.lower() for r in allowed}

    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            identity = current_identity()
            if identity is None:
                return redirect("/?signin=1")
            if identity["role"].lower() not in allowed_set:
                return redirect(home_path(identity["role"]))
            return view(*args, **kwargs)

        return wrapper

    return decorator


def safe_error(exc, message, status=400, **extra):
    """Log the real exception, return a generic message to the caller.

    Returning str(exc) leaked contract internals, file paths and web3 stack
    detail to whoever made the request. The detail belongs in the server log.
    """
    app.logger.exception(message, exc_info=exc)
    payload = {"error": message}
    payload.update(extra)
    return jsonify(payload), status

# Local chain connection. Anvil listens on 8545 by default. Override with
# BLOCKMEDCHAIN_RPC to point at a different node or port without editing code.
RPC_URL = os.environ.get("BLOCKMEDCHAIN_RPC", "http://127.0.0.1:8545")
w3 = Web3(Web3.HTTPProvider(RPC_URL))

# Time-chained hash anchors (AHE-DHA parameter 3), loaded from disk so tamper
# detection survives a restart. An in-memory chain reset on every boot would
# have nothing to check history against.
anchor_chain = load_chain(STORAGE_ROOT)

# Session key store (AHE-DHA parameter 2). One live session per patient, each
# secret RSA-wrapped once and reused across that patient's writes.
session_store = SessionStore(STORAGE_ROOT)

# Default requester identity for reads that do not state one. The provider
# portal is the main caller, so a clinical read is the sensible default.
DEFAULT_REQUESTER = {
    "role": "doctor",
    "purpose": "treatment",
    "regulation": "HIPAA",
}

# In-memory key store: patient_id -> { "private_key": RSAPrivateKey, "public_key": RSAPublicKey }
# In production, private keys would be held by the patient, not the server.
key_store: dict = {}

# Key files directory
KEYS_DIR = config.keys_dir()
KEYS_DIR.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------------
# Contract loading helpers
# ---------------------------------------------------------------------------

def load_contract(name: str):
    """Load a deployed contract by name.

    Addresses come from two places, checked in that order:

    1. <data_root>/deployed.json, written by deploy_contracts.py. This is the
       hosted path. The artifacts are baked into the image and are therefore
       reset on every deploy, while the chain lives on a mounted volume, so
       the address has to be recorded beside the chain rather than beside the
       code.
    2. The artifact's own networks key, written by `truffle migrate`. This is
       the local path and is unchanged.

    A Truffle artifact accumulates one networks entry per chain the project
    has ever been migrated to, and it never removes stale ones. Switching
    node software leaves the old entries in place pointing at addresses that
    hold nothing, so picking the last key blindly loads a contract that is
    not there and fails later with a confusing decode error.

    Either way, an address is only returned once it is confirmed to hold code
    on the connected chain.
    """
    artifact_path = PROJECT_ROOT / "build" / "contracts" / f"{name}.json"
    with open(artifact_path) as f:
        artifact = json.load(f)

    abi = artifact["abi"]
    networks = dict(artifact.get("networks", {}))

    # The address book wins, since it is the one that tracks the live chain.
    try:
        chain_id = str(w3.eth.chain_id)
        recorded = deploy_contracts.load_deployed().get(chain_id, {})
        if name in recorded:
            networks[f"deployed.json:{chain_id}"] = {"address": recorded[name]}
    except Exception:
        # No chain, or no address book. The artifact path still applies, and
        # the loop below reports unreachability properly.
        pass

    if not networks:
        raise RuntimeError(
            f"Contract {name} has not been deployed yet. "
            f"Run: python deploy_contracts.py"
        )

    checked = []
    for network_id, entry in reversed(list(networks.items())):
        address = Web3.to_checksum_address(entry["address"])
        try:
            has_code = w3.eth.get_code(address) not in (b"", "0x", b"0x")
        except Exception:
            # No reachable chain. Nothing can be verified, so report that
            # rather than handing back a contract that cannot be called.
            raise RuntimeError(
                f"Cannot reach a chain at {RPC_URL} to load {name}. "
                f"Start Anvil, then run: python deploy_contracts.py"
            )
        checked.append(f"{network_id}:{address}")
        if has_code:
            return w3.eth.contract(address=address, abi=abi)

    raise RuntimeError(
        f"{name} has recorded addresses {', '.join(checked)} but none of "
        f"those hold code on the chain at {RPC_URL}. They are from an earlier "
        f"chain. Run: python deploy_contracts.py"
    )


def load_contracts():
    """Load all three contracts. Returns None for each if not yet deployed."""
    try:
        registry = load_contract("PatientRegistry")
        ehr_storage = load_contract("EHRStorage")
        access_ctrl = load_contract("AccessControl")
        return registry, ehr_storage, access_ctrl
    except RuntimeError as e:
        print(f"WARNING: {e}")
        return None, None, None


# Attempt to load contracts at startup (may fail if not yet deployed)
patient_registry, ehr_storage, access_control = load_contracts()


def require_contracts():
    """Ensure contracts are loaded; reload if needed."""
    global patient_registry, ehr_storage, access_control
    if patient_registry is None:
        patient_registry, ehr_storage, access_control = load_contracts()
    if patient_registry is None:
        raise RuntimeError("Contracts not deployed. Run: npx truffle migrate --network development")


@app.errorhandler(RuntimeError)
def handle_chain_unavailable(exc):
    """Return a clean 503 when the chain or contracts are not available.

    require_contracts and load_contract raise RuntimeError with an actionable
    message. Without this the caller gets a 500 and a stack trace, which says
    nothing about needing to start the node.
    """
    return jsonify({
        "error": str(exc),
        "rpc_url": RPC_URL,
        "chain_connected": w3.is_connected(),
    }), 503


def quota_refusal(exc):
    """Render a QuotaError as a 429, with the numbers behind the decision."""
    payload = {"error": exc.message}
    if exc.detail:
        payload.update(exc.detail)
    return jsonify(payload), 429


def rate_limited(bucket):
    """Return a 429 response when the caller has exhausted this bucket.

    Callers are keyed by signed-in username where there is one, falling back
    to the peer address. Behind a proxy, ProxyFix has already rewritten
    remote_addr from X-Forwarded-For, so this is the real client.
    """
    identity = current_identity()
    caller = identity["username"] if identity else (request.remote_addr or "anon")
    wait = limits.limiter.check(bucket, caller)
    if wait:
        response = jsonify({
            "error": "rate limit exceeded",
            "detail": f"too many {bucket} requests, retry in {wait}s",
            "retry_after": wait,
        })
        response.headers["Retry-After"] = str(wait)
        return response, 429
    return None


def corpus_counts():
    """Current patient and record totals, for the hosted quotas."""
    patients = list(patient_dirs(STORAGE_ROOT))
    total = sum(len(list(d.glob("*.json"))) for d in patients)
    return len(patients), total


def get_account(index: int = 0) -> str:
    """Get an unlocked node account by index."""
    return w3.eth.accounts[index]


def provider_wallet_for(username: str):
    """A stable node wallet for a staff account, or None.

    AccessControl records consent against an address, but staff accounts have
    no wallet of their own: only patients are assigned one, and that happens
    at registration because the registry binds one patient per wallet.
    Without an address for the requester there is nothing to check consent
    against, so consent could be recorded but never enforced.

    Staff are therefore given a deterministic address, taken from the far end
    of the node's account list. Patients are assigned from index 0 upward by
    next_unlinked_account, so allocating staff downward from the top keeps the
    two sets from colliding until the chain is nearly exhausted.

    This is a demo-scale stand-in for a real provider directory. It is stable
    across restarts because it depends only on the account ordering and the
    fixed staff table, not on any stored state.
    """
    staff = sorted(SANDBOX_ACCOUNTS)
    if username not in staff:
        return None
    accounts = w3.eth.accounts
    index = len(accounts) - 1 - staff.index(username)
    if index < 0:
        return None
    return accounts[index]


def consent_recorded(patient_id: str, provider_address: str) -> bool:
    """Whether the patient has granted this provider access on-chain."""
    if provider_address is None:
        return False
    return access_control.functions.hasAccess(
        patient_id_to_bytes32(patient_id),
        Web3.to_checksum_address(provider_address),
    ).call()


def registered_wallet(patient_id: str):
    """The wallet PatientRegistry holds for this patient, or None.

    Consent must be signed by exactly this address. AccessControl guards both
    grantAccess and revokeAccess with:

        require(wallet == msg.sender, "Not the patient owner");

    where wallet comes from the registry, not from the caller.

    The consent routes previously took a patient_account_index from the
    request body, defaulting to 0. That worked only while registration also
    defaulted to account 0. Once registration began assigning the first
    unlinked wallet, every patient past the first was registered against one
    address and tried to consent from another, so the contract refused and
    the route returned a bare 400.

    Looking the address up here removes the caller's ability to choose it at
    all, which is also the safer shape: the wallet is a property of the
    patient, never a request parameter.
    """
    pid_bytes32 = patient_id_to_bytes32(patient_id)
    wallet, _metadata_hash, _registered_at, exists = (
        patient_registry.functions.getPatient(pid_bytes32).call()
    )
    return wallet if exists else None


def next_unlinked_account():
    """First node account not yet linked to a patient, or None.

    PatientRegistry enforces one patient per wallet:

        require(walletToPatient[msg.sender] == bytes32(0),
                "Wallet already linked to a patient");

    /register used to default account_index to 0, so the first registration
    linked wallet 0 and every registration after it reverted. The demo could
    therefore hold exactly one patient, and the failure surfaced only as a
    generic 400.

    Scanning for a free wallet keeps the contract unchanged, so the
    registerPatient gas figure the paper reports is unaffected.
    """
    for address in w3.eth.accounts:
        linked = patient_registry.functions.getPatientByWallet(address).call()
        if linked == b"\x00" * 32:
            return address
    return None


def patient_id_to_bytes32(patient_id: str) -> bytes:
    """Convert a string patient ID to bytes32 for the contract."""
    return Web3.solidity_keccak(["string"], [patient_id])


def record_id_to_bytes32(record_id: str) -> bytes:
    return Web3.solidity_keccak(["string"], [record_id])


def hash_to_bytes32(hex_hash: str) -> bytes:
    """Convert a hex SHA-256 hash string to bytes32."""
    return bytes.fromhex(hex_hash[:64])


# ---------------------------------------------------------------------------
# Helpers: key management
# ---------------------------------------------------------------------------

def load_existing_keys(patient_id: str):
    """Return an existing keypair, or None. Never creates one.

    The read path must use this. get_or_create_keys writes two PEM files for
    any id it has not seen, and patient_id arrives in the URL, so calling it
    from /retrieve turned a loop over random ids into unbounded disk growth.
    A read of a patient that does not exist is a 404, not a reason to mint
    key material.
    """
    if patient_id in key_store:
        return key_store[patient_id]

    pub_path = KEYS_DIR / f"{patient_id}_pub.pem"
    priv_path = KEYS_DIR / f"{patient_id}_priv.pem"
    if not (pub_path.exists() and priv_path.exists()):
        return None

    key_store[patient_id] = {
        "private_key": load_private_key(priv_path.read_bytes()),
        "public_key": load_public_key(pub_path.read_bytes()),
    }
    return key_store[patient_id]


def get_or_create_keys(patient_id: str):
    """Get existing or generate new RSA key pair for a patient.

    Only the write paths may call this, and only after the patient id has
    been validated and the patient quota checked.
    """
    if patient_id in key_store:
        return key_store[patient_id]

    # Check on disk
    pub_path = KEYS_DIR / f"{patient_id}_pub.pem"
    priv_path = KEYS_DIR / f"{patient_id}_priv.pem"

    if pub_path.exists() and priv_path.exists():
        public_key = load_public_key(pub_path.read_bytes())
        private_key = load_private_key(priv_path.read_bytes())
    else:
        private_key, public_key = generate_rsa_keypair()
        pub_path.write_bytes(serialize_public_key(public_key))
        priv_path.write_bytes(serialize_private_key(private_key))

    key_store[patient_id] = {"private_key": private_key, "public_key": public_key}
    return key_store[patient_id]


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/login", methods=["POST"])
def login():
    """Start a session for a sandbox account.

    Body JSON:
        { "username": "alice", "password": "sandbox" }

    username accepts an account name, a patient id, or the mobile number a
    patient gave at registration. All three name one account and the password
    is what authenticates in every case. See auth.verify_credentials.

    On success the identity is stored in a signed session cookie. Every
    access decision downstream reads role and ownership from that cookie,
    never from the request, which is what stops a caller asserting its own
    identity. See auth.py.
    """
    refusal = rate_limited("login")
    if refusal is not None:
        return refusal

    data = request.get_json(silent=True) or {}
    identity = verify_credentials(data.get("username"), data.get("password"))

    if identity is None:
        return jsonify({"error": "invalid credentials"}), 401

    session.clear()
    session["identity"] = identity
    session.permanent = False

    return jsonify({
        "status": "signed in",
        "identity": identity,
        "home": home_path(identity["role"]),
    })


@app.route("/logout", methods=["POST"])
def logout():
    """End the current session."""
    session.clear()
    return jsonify({"status": "signed out"})


@app.route("/whoami", methods=["GET"])
def whoami():
    """Report the active identity, so the UI can render the right controls."""
    identity = current_identity()
    return jsonify({
        "authenticated": identity is not None,
        "identity": identity,
        "home": home_path(identity["role"]) if identity else None,
        # Only the fixed demo logins are listed. Generated patient accounts
        # are deliberately absent: enumerating them would hand out a roster
        # of every registered patient.
        "accounts": sorted(SANDBOX_ACCOUNTS),
    })


@app.route("/register", methods=["POST"])
@roles_required("admin", "treating_doctor", "doctor")
def register_patient():
    """Register a new patient.

    Body JSON:
        {
            "patient_id": "patient_001",
            "metadata": { ... optional demographic fields ... },
            "mobile": "+91 98765 43210",  // optional second sign-in name
            "account_index": 0          // optional; omit to auto-assign
        }

    mobile is optional. When given it is stored on the patient's login so they
    can sign in with it instead of the patient id. It is an identifier, not a
    second factor: nothing is sent to the number and possession is not proved.

    account_index is optional and normally should be omitted. The registry
    binds one patient per wallet, so a fixed index can only ever register one
    patient. When omitted, the first unlinked node account is used.
    """
    refusal = rate_limited("write")
    if refusal is not None:
        return refusal

    data = request.get_json(silent=True) or {}
    patient_id = data.get("patient_id")
    metadata = data.get("metadata", {})
    account_index = data.get("account_index")
    mobile = data.get("mobile")

    if not patient_id:
        return jsonify({"error": "patient_id is required"}), 400

    try:
        patient_id = limits.validate_patient_id(patient_id)
    except limits.QuotaError as exc:
        return jsonify({"error": exc.message}), 400

    # The number is checked here, before any key is generated or any
    # transaction is sent. A bad number found after registerPatient has been
    # mined would mean either spending gas on a refusal or keeping a patient
    # whose login does not match what the registrar was told.
    if mobile is not None and str(mobile).strip():
        canonical = normalise_mobile(mobile)
        if canonical is None:
            return jsonify({
                "error": "that mobile number is not usable",
                "detail": (
                    "digits, with optional spaces, dashes, dots or brackets, "
                    "and an optional leading + for an international number"
                ),
            }), 400
        owner = account_for_mobile(canonical)
        if owner is not None and owner != patient_id:
            # The owning patient id is not disclosed. Telling an unauthorised
            # caller which patient holds a number would turn registration into
            # a lookup service over the patient roster.
            return jsonify({
                "error": "that mobile number is already in use",
            }), 409
        mobile = canonical
    else:
        mobile = None

    require_contracts()

    # Registering a patient mints a keypair and a directory, so the corpus
    # quota is checked before anything is written.
    if load_existing_keys(patient_id) is None:
        patient_count, _ = corpus_counts()
        try:
            limits.check_new_patient(patient_count)
        except limits.QuotaError as exc:
            return quota_refusal(exc)

    # Generate RSA keys for this patient
    keys = get_or_create_keys(patient_id)

    # Prepare on-chain data
    pid_bytes32 = patient_id_to_bytes32(patient_id)
    metadata_hash = Web3.solidity_keccak(["string"], [json.dumps(metadata, sort_keys=True)])

    # One patient per wallet is a contract invariant, so the wallet has to be
    # chosen rather than defaulted. An explicit index is still honoured, for
    # the benchmarks and for callers that want a specific account.
    if account_index is None:
        wallet = next_unlinked_account()
        if wallet is None:
            return jsonify({
                "error": "no unlinked wallet available",
                "detail": (
                    "every node account is already bound to a patient. "
                    "Start the chain with more accounts to register more."
                ),
                "accounts": len(w3.eth.accounts),
            }), 409
    else:
        wallet = get_account(account_index)

    try:
        tx_hash = patient_registry.functions.registerPatient(
            pid_bytes32, metadata_hash
        ).transact({"from": wallet})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    except Exception as exc:
        return safe_error(exc, "patient registration failed")

    # Mint the patient's login now that they exist on-chain. Registration
    # previously produced a keypair, a wallet and a registry entry but no way
    # for the patient to sign in, which left them unable to exercise consent,
    # the one right the framework reserves for them.
    #
    # The password is returned exactly once, in clear, for the registrar to
    # hand over. Only its hash is stored, so it cannot be recovered later.
    #
    # The mobile number, when given, becomes a second name for this account so
    # the patient can sign in with an identifier they already know. It was
    # validated above, so create_patient_account cannot raise here.
    account = create_patient_account(patient_id, mobile=mobile)

    return jsonify({
        "status": "registered",
        "patient_id": patient_id,
        "wallet": wallet,
        "tx_hash": receipt.transactionHash.hex(),
        "gas_used": receipt.gasUsed,
        "public_key_pem": serialize_public_key(keys["public_key"]).decode(),
        "login": {
            "username": account["username"],
            "password": account["password"],
            "mobile": account["mobile"],
            "created": account["created"],
            "detail": (
                "give these to the patient, the password is shown only once"
                if account["created"]
                else "this patient already had a login"
            ),
        },
    }), 201


@app.route("/upload", methods=["POST"])
@roles_required("admin", "treating_doctor", "doctor", "nurse")
def upload_record():
    """Encrypt a record, store off-chain, write hash on-chain.

    Body JSON:
        {
            "patient_id": "patient_001",
            "record": { ... EHR fields ... },
            "provider_account_index": 1     // node account index for the provider
        }
    """
    refusal = rate_limited("write")
    if refusal is not None:
        return refusal

    data = request.get_json(silent=True) or {}
    patient_id = data.get("patient_id")
    record = data.get("record")
    provider_index = data.get("provider_account_index", 1)

    if not patient_id or not record:
        return jsonify({"error": "patient_id and record are required"}), 400
    if not isinstance(record, dict):
        return jsonify({"error": "record must be an object"}), 400

    try:
        patient_id = limits.validate_patient_id(patient_id)
    except limits.QuotaError as exc:
        return jsonify({"error": exc.message}), 400

    require_contracts()

    patient_count, total_records = corpus_counts()
    own_records = len(list_patient_records(patient_id))
    try:
        if load_existing_keys(patient_id) is None:
            limits.check_new_patient(patient_count)
        limits.check_new_record(own_records, total_records)
    except limits.QuotaError as exc:
        return quota_refusal(exc)

    keys = get_or_create_keys(patient_id)

    # Store off-chain. This runs the full AHE-DHA write path: score and tier
    # from parameter 1, session derived key of the width that tier mandates
    # from parameter 2, then a time-chained anchor from parameter 3.
    record_id, file_path, data_hash, envelope = store_record(
        record, patient_id, keys["public_key"], anchor_chain, session_store
    )

    # The off-chain write and the anchor append are already done at this
    # point. If anything below fails, both are rolled back, otherwise a
    # failed upload would leave an orphaned record and a chain entry that
    # no on-chain transaction backs. The chain is only persisted once the
    # transaction has actually succeeded.
    def rollback_offchain():
        discard_record(record_id, patient_id)
        anchor_chain.rollback()

    try:
        rid_bytes32 = record_id_to_bytes32(record_id)
        pid_bytes32 = patient_id_to_bytes32(patient_id)
        hash_bytes32 = hash_to_bytes32(data_hash)
        provider_wallet = get_account(provider_index)

        tx_hash = ehr_storage.functions.uploadRecord(
            rid_bytes32, pid_bytes32, hash_bytes32, file_path
        ).transact({"from": provider_wallet})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    except Exception as exc:
        rollback_offchain()
        return safe_error(
            exc,
            "on-chain write failed",
            rolled_back=True,
            detail="off-chain record and anchor were rolled back",
        )

    save_chain(anchor_chain, STORAGE_ROOT)

    sensitivity = envelope["sensitivity"]
    anchor = envelope["anchor"]

    # Publish the anchor head when the tier policy calls for it (parameter 3).
    # HIGH publishes on every record, MEDIUM every fifth, LOW every tenth, so
    # integrity coverage is decoupled from transaction count: the head attests
    # to the whole history behind it, not just the record that triggered it.
    #
    # A failure here is deliberately not fatal. The record is already stored,
    # its digest is already on-chain, and per-record integrity checking works
    # without the head. Rolling back a successful write because a secondary
    # publication failed would lose data to protect an optimisation.
    anchor_publication = {"due": bool(anchor["publish"]), "published": False}
    if anchor["publish"]:
        try:
            head_tx = ehr_storage.functions.publishAnchorHead(
                bytes.fromhex(anchor_chain.head()),
                len(anchor_chain),
            ).transact({"from": provider_wallet})
            head_receipt = w3.eth.wait_for_transaction_receipt(head_tx)
            anchor_publication.update(
                published=True,
                tx_hash=head_receipt.transactionHash.hex(),
                gas_used=head_receipt.gasUsed,
            )
        except Exception as exc:
            app.logger.exception("anchor head publication failed", exc_info=exc)
            anchor_publication["error"] = "publication failed, record is intact"

    return jsonify({
        "status": "uploaded",
        "record_id": record_id,
        "patient_id": patient_id,
        "file_path": file_path,
        "data_hash": data_hash,
        "sensitivity_score": sensitivity["score"],
        "tier": sensitivity["tier"],
        "tier_name": sensitivity["tier_name"],
        "cipher": envelope["session"]["cipher"],
        "key_bits": envelope["session"]["key_bits"],
        "session_id": envelope["session"]["session_id"],
        "anchor": {
            "index": anchor["index"],
            "hash": anchor["hash"],
            "head": anchor_chain.head(),
            "interval": anchor["interval"],
            "publish_due": anchor_publication["due"],
            "published": anchor_publication["published"],
            "publication": anchor_publication,
        },
        "tx_hash": receipt.transactionHash.hex(),
        "gas_used": receipt.gasUsed,
    }), 201


@app.route("/retrieve/<patient_id>/<record_id>", methods=["GET"])
@login_required
def retrieve(patient_id, record_id):
    """Fetch hash from chain, verify integrity, decrypt off-chain file.

    The read is gated by AHE-DHA parameter 4. The requester is built from the
    authenticated session, not from the request:

        role, is_owner and regulation  come from the signed-in account
        purpose                        stated by the caller
        emergency                      declared, honoured for clinical roles

    Taking role and is_owner from query parameters, as the prototype did,
    let any caller grant itself access with ?is_owner=true. auth.py explains
    the binding in full.

    A refused read returns 403 with the full decision, so the caller can see
    both the request weight and the threshold the record demanded.
    """
    refusal = rate_limited("read")
    if refusal is not None:
        return refusal

    try:
        patient_id = limits.validate_patient_id(patient_id)
        # record_id is concatenated into a filesystem path. Traversal is
        # currently blocked only by Flask's route converter refusing slashes,
        # which is not something to rely on.
        record_id = limits.validate_record_id(record_id)
    except limits.QuotaError as exc:
        return jsonify({"error": exc.message}), 400

    require_contracts()

    # A read never creates key material. An unknown patient is a 404.
    keys = load_existing_keys(patient_id)
    if keys is None:
        return jsonify({"error": "Patient not found"}), 404

    requester = requester_for(
        current_identity(),
        patient_id,
        purpose=request.args.get("purpose", DEFAULT_REQUESTER["purpose"]),
        emergency=request.args.get("emergency", "").lower() == "true",
    )

    # Get on-chain record
    rid_bytes32 = record_id_to_bytes32(record_id)
    on_chain = ehr_storage.functions.getRecord(rid_bytes32).call()
    # on_chain = (patientId, dataHash, storageRef, provider, timestamp, exists)

    if not on_chain[5]:  # exists
        return jsonify({"error": "Record not found on-chain"}), 404

    stored_hash = on_chain[1].hex()

    # Verify off-chain integrity against on-chain hash
    integrity_ok = verify_integrity(record_id, patient_id, stored_hash)

    # Decrypt, gated by parameter 4
    try:
        decrypted, actual_hash, decision = retrieve_record(
            record_id, patient_id, keys["private_key"], session_store,
            requester=policy_kwargs(requester),
        )
    except FileNotFoundError:
        return jsonify({"error": "Off-chain file not found"}), 404
    except AccessDeniedError as exc:
        return jsonify({
            "error": "access denied",
            "record_id": record_id,
            "patient_id": patient_id,
            "requester": requester,
            "decision": exc.decision,
        }), 403

    # Parameter 4 has granted. Consent is the second, independent gate.
    #
    # Until now grantAccess and revokeAccess wrote to the chain and produced an
    # audit trail, but nothing read them back: hasAccess was called only by the
    # gas benchmark. Reads were decided entirely by role scoring, so a provider
    # the patient had never granted could read, and revoking changed nothing.
    # That left the framework's central claim, that patients control access
    # rather than the institution, resting on a record nobody consulted.
    #
    # Two cases legitimately bypass consent, and both are recorded:
    #   the data subject, who does not need permission to read their own chart
    #   break-glass, whose whole purpose is access when consent cannot be given
    consent = {
        "required": True,
        "granted": False,
        "provider": None,
        "bypass": None,
    }
    if requester["is_owner"]:
        consent.update(required=False, granted=True, bypass="data subject")
    elif requester["emergency"]:
        # Keyed on the declared emergency, not on decision["override"].
        # override is set only when break-glass had to rescue a weight that
        # fell short, so keying on it inverted the intent: a nurse whose
        # weight already cleared the threshold was blocked by consent, while
        # a lower-scoring clinician in the same emergency was let through.
        # requester["emergency"] is already false for non-clinical roles,
        # so a researcher still cannot declare its way past consent.
        consent.update(required=False, granted=True, bypass="emergency break-glass")
    else:
        provider_address = provider_wallet_for(requester["username"])
        consent["provider"] = provider_address
        try:
            consent["granted"] = consent_recorded(patient_id, provider_address)
        except Exception as exc:
            app.logger.exception("consent lookup failed", exc_info=exc)
            # Fail closed. An unreadable consent record is not consent.
            return safe_error(
                exc, "could not verify consent", status=503,
                record_id=record_id, patient_id=patient_id,
            )

        if not consent["granted"]:
            return jsonify({
                "error": "access denied",
                "detail": (
                    "the patient has not granted this provider access. "
                    "Parameter 4 was satisfied; consent was not."
                ),
                "record_id": record_id,
                "patient_id": patient_id,
                "requester": requester,
                "decision": decision,
                "consent": consent,
            }), 403

    return jsonify({
        "status": "retrieved",
        "record_id": record_id,
        "patient_id": patient_id,
        "integrity_verified": integrity_ok,
        "on_chain_hash": stored_hash,
        "provider": on_chain[3],
        "timestamp": on_chain[4],
        "requester": requester,
        "access_decision": decision,
        "consent": consent,
        "record": decrypted,
    })


def own_patient_or_403(patient_id):
    """Refuse unless the signed-in patient owns patient_id.

    Consent is the patient's to give. Without this, any signed-in account
    could grant a provider access to someone else's records.
    """
    identity = current_identity()
    if identity["patient_id"] != patient_id:
        return jsonify({
            "error": "consent may only be changed by the data subject",
            "signed_in_as": identity["username"],
            "patient_id": patient_id,
        }), 403
    return None


@app.route("/grant-access", methods=["POST"])
@roles_required("patient")
def grant_access():
    """Patient grants a provider access to their records.

    Body JSON:
        {
            "patient_id": "patient_001",
            "provider_address": "0x..."
        }

    patient_account_index is no longer accepted. The signing wallet is read
    from PatientRegistry, since the contract requires that exact address.
    """
    refusal = rate_limited("write")
    if refusal is not None:
        return refusal

    data = request.get_json(silent=True) or {}
    patient_id = data.get("patient_id")
    provider_address = data.get("provider_address")

    # A patient should not have to paste a hex address to name their doctor.
    # provider_username resolves through the same deterministic mapping the
    # read path uses, so what is granted is exactly what will be checked.
    provider_username = data.get("provider_username")
    if provider_username and not provider_address:
        provider_address = provider_wallet_for(provider_username.strip().lower())
        if provider_address is None:
            return jsonify({
                "error": "unknown provider",
                "provider_username": provider_username,
            }), 400

    if not patient_id or not provider_address:
        return jsonify({
            "error": "patient_id and one of provider_username or "
                     "provider_address are required",
        }), 400

    refusal = own_patient_or_403(patient_id)
    if refusal is not None:
        return refusal

    require_contracts()

    pid_bytes32 = patient_id_to_bytes32(patient_id)

    # The wallet is a property of the patient, read from the registry. It is
    # never taken from the request: AccessControl checks msg.sender against
    # exactly this address, so a caller-supplied index can only be wrong.
    patient_wallet = registered_wallet(patient_id)
    if patient_wallet is None:
        return jsonify({
            "error": "patient is not registered on-chain",
            "patient_id": patient_id,
        }), 404

    try:
        tx_hash = access_control.functions.grantAccess(
            pid_bytes32, Web3.to_checksum_address(provider_address)
        ).transact({"from": patient_wallet})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    except Exception as exc:
        return safe_error(exc, "grantAccess transaction failed")

    return jsonify({
        "status": "access_granted",
        "patient_id": patient_id,
        "provider": provider_address,
        "tx_hash": receipt.transactionHash.hex(),
        "gas_used": receipt.gasUsed,
    })


@app.route("/revoke-access", methods=["POST"])
@roles_required("patient")
def revoke_access():
    """Patient revokes a provider's access.

    Body JSON:
        {
            "patient_id": "patient_001",
            "provider_address": "0x..."
        }

    patient_account_index is no longer accepted. The signing wallet is read
    from PatientRegistry, since the contract requires that exact address.
    """
    refusal = rate_limited("write")
    if refusal is not None:
        return refusal

    data = request.get_json(silent=True) or {}
    patient_id = data.get("patient_id")
    provider_address = data.get("provider_address")

    # A patient should not have to paste a hex address to name their doctor.
    # provider_username resolves through the same deterministic mapping the
    # read path uses, so what is granted is exactly what will be checked.
    provider_username = data.get("provider_username")
    if provider_username and not provider_address:
        provider_address = provider_wallet_for(provider_username.strip().lower())
        if provider_address is None:
            return jsonify({
                "error": "unknown provider",
                "provider_username": provider_username,
            }), 400

    if not patient_id or not provider_address:
        return jsonify({
            "error": "patient_id and one of provider_username or "
                     "provider_address are required",
        }), 400

    refusal = own_patient_or_403(patient_id)
    if refusal is not None:
        return refusal

    require_contracts()

    pid_bytes32 = patient_id_to_bytes32(patient_id)

    # The wallet is a property of the patient, read from the registry. It is
    # never taken from the request: AccessControl checks msg.sender against
    # exactly this address, so a caller-supplied index can only be wrong.
    patient_wallet = registered_wallet(patient_id)
    if patient_wallet is None:
        return jsonify({
            "error": "patient is not registered on-chain",
            "patient_id": patient_id,
        }), 404

    try:
        tx_hash = access_control.functions.revokeAccess(
            pid_bytes32, Web3.to_checksum_address(provider_address)
        ).transact({"from": patient_wallet})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    except Exception as exc:
        return safe_error(exc, "revokeAccess transaction failed")

    return jsonify({
        "status": "access_revoked",
        "patient_id": patient_id,
        "provider": provider_address,
        "tx_hash": receipt.transactionHash.hex(),
        "gas_used": receipt.gasUsed,
    })


@app.route("/audit/<patient_id>", methods=["GET"])
@login_required
def audit_trail(patient_id):
    """Return full audit trail for a patient from on-chain events.

    Staff see any patient's trail, which is the point of an audit view. A
    patient sees only their own: the endpoint previously took any patient_id
    from any signed-in account, so one patient could read another's
    registration, upload and consent history.
    """
    identity = current_identity()
    if identity["role"].lower() == "patient" and identity["patient_id"] != patient_id:
        return jsonify({
            "error": "you can only view your own audit trail",
            "patient_id": patient_id,
        }), 403

    require_contracts()

    pid_bytes32 = patient_id_to_bytes32(patient_id)
    trail = []

    # 1. Registration events
    reg_filter = patient_registry.events.PatientRegistered.create_filter(
        from_block=0, argument_filters={"patientId": pid_bytes32}
    )
    for event in reg_filter.get_all_entries():
        trail.append({
            "event": "PatientRegistered",
            "wallet": event.args.wallet,
            "metadataHash": event.args.metadataHash.hex(),
            "timestamp": event.args.timestamp,
            "block": event.blockNumber,
            "tx_hash": event.transactionHash.hex(),
        })

    # 2. Record upload events
    upload_filter = ehr_storage.events.RecordUploaded.create_filter(
        from_block=0, argument_filters={"patientId": pid_bytes32}
    )
    for event in upload_filter.get_all_entries():
        trail.append({
            "event": "RecordUploaded",
            "recordId": event.args.recordId.hex(),
            "provider": event.args.provider,
            "dataHash": event.args.dataHash.hex(),
            "storageRef": event.args.storageRef,
            "timestamp": event.args.timestamp,
            "block": event.blockNumber,
            "tx_hash": event.transactionHash.hex(),
        })

    # 3. Access granted events
    grant_filter = access_control.events.AccessGranted.create_filter(
        from_block=0, argument_filters={"patientId": pid_bytes32}
    )
    for event in grant_filter.get_all_entries():
        trail.append({
            "event": "AccessGranted",
            "provider": event.args.provider,
            "timestamp": event.args.timestamp,
            "block": event.blockNumber,
            "tx_hash": event.transactionHash.hex(),
        })

    # 4. Access revoked events
    revoke_filter = access_control.events.AccessRevoked.create_filter(
        from_block=0, argument_filters={"patientId": pid_bytes32}
    )
    for event in revoke_filter.get_all_entries():
        trail.append({
            "event": "AccessRevoked",
            "provider": event.args.provider,
            "timestamp": event.args.timestamp,
            "block": event.blockNumber,
            "tx_hash": event.transactionHash.hex(),
        })

    # Sort by block number, then by event order
    trail.sort(key=lambda e: (e["block"], e["timestamp"]))

    return jsonify({
        "patient_id": patient_id,
        "total_events": len(trail),
        "audit_trail": trail,
    })


# ---------------------------------------------------------------------------
# Health / status
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def index():
    return render_template("landing.html")


@app.route("/patient", methods=["GET"])
@page_roles_required("patient")
def patient_view():
    return render_template("patient.html")


@app.route("/provider", methods=["GET"])
@page_roles_required(*STAFF_ROLES)
def provider_view():
    return render_template("provider.html")


@app.route("/audit", methods=["GET"])
@page_login_required
def audit_view():
    return render_template("audit.html")


@app.route("/database", methods=["GET"])
@page_roles_required(*DATABASE_ROLES)
def database_view():
    return render_template("database.html")


@app.route("/how-it-works", methods=["GET"])
def how_it_works_view():
    return render_template("how_it_works.html")


@app.route("/api/database", methods=["GET"])
@roles_required(*DATABASE_ROLES)
def api_database():
    """Return a snapshot of the off-chain data store: every patient directory
    and the encrypted record files within it (the closest thing this system
    has to a traditional database, since patient data lives off-chain)."""
    patients = []
    total_records = 0
    total_bytes = 0

    # No per-role filtering here any more. The route is closed to everyone
    # outside DATABASE_ROLES, so the only callers are the operator roles this
    # inventory is for. Scoping rows by caller would be dead code that implied
    # patients can reach this.
    #
    # patient_dirs skips framework state directories such as _sessions, which
    # sit alongside patient directories but are not patients.
    for patient_dir in patient_dirs(STORAGE_ROOT):
        records = []
        for record_file in sorted(
            patient_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True
        ):
            file_bytes = record_file.read_bytes()
            stat = record_file.stat()
            records.append({
                "record_id": record_file.stem,
                "size_bytes": stat.st_size,
                "modified": int(stat.st_mtime),
                "data_hash": sha256_of_bytes(file_bytes),
                "format": json.loads(file_bytes).get("format", "legacy"),
            })

        total_records += len(records)
        total_bytes += sum(r["size_bytes"] for r in records)
        patients.append({
            "patient_id": patient_dir.name,
            "record_count": len(records),
            "records": records,
        })

    return jsonify({
        "storage_root": str(STORAGE_ROOT),
        "total_patients": len(patients),
        "total_records": total_records,
        "total_bytes": total_bytes,
        "anchor_chain_length": len(anchor_chain),
        "patients": patients,
    })


@app.route("/api/chain", methods=["GET"])
@login_required
def api_chain():
    """Anchor chain state, tamper check, and the on-chain head.

    Reports three things that together make the parameter 3 claim checkable:
    whether the local chain is internally consistent, what its head is, and
    whether that head matches the one published on-chain.

    A local chain can be internally consistent and still not match the chain,
    which is exactly the case a truncation attack produces: drop the last N
    records and every remaining link still verifies. Comparing against the
    published head is what detects it.
    """
    broken_at = anchor_chain.detect_tamper()
    local_head = anchor_chain.head()

    published = {"exists": False}
    if ehr_storage is not None:
        try:
            head, index, publisher, timestamp, exists = (
                ehr_storage.functions.getAnchorHead().call()
            )
            published = {
                "exists": exists,
                "head": head.hex() if exists else None,
                "index": index if exists else None,
                "publisher": publisher if exists else None,
                "timestamp": timestamp if exists else None,
            }
            if exists:
                published["matches_local"] = head.hex() == local_head
                # A local chain shorter than the published index means records
                # were removed after the head was anchored.
                published["local_behind_by"] = max(0, index - len(anchor_chain))
        except Exception as exc:
            app.logger.exception("reading anchor head failed", exc_info=exc)
            published = {"exists": False, "error": "could not read the head"}

    # The chain is global, so its length and head are shared facts and stay
    # visible to everyone. The per-entry list is not: each entry names the
    # patient it belongs to, so an unfiltered list hands any signed-in patient
    # a roster of everyone else.
    identity = current_identity()
    entries = anchor_chain.to_dict()["records"]
    if identity["role"] == "patient":
        entries = [
            e for e in entries if e.get("patient_id") == identity["patient_id"]
        ]

    return jsonify({
        "length": len(anchor_chain),
        "head": local_head,
        "intact": broken_at is None,
        "tamper_index": broken_at,
        "on_chain": published,
        "records": entries,
        "records_scoped": identity["role"] == "patient",
    })


@app.route("/api/access-preview", methods=["GET"])
@login_required
def api_access_preview():
    """Score an access request without touching any record.

    Lets the UI show why a read would be granted or refused before making it:

        /api/access-preview?role=researcher&purpose=research&score=0.82
    """
    try:
        score = float(request.args.get("score", 0.0))
    except ValueError:
        return jsonify({"error": "score must be a number"}), 400

    decision = evaluate_access(
        score,
        role=request.args.get("role", DEFAULT_REQUESTER["role"]),
        purpose=request.args.get("purpose", DEFAULT_REQUESTER["purpose"]),
        regulation=request.args.get(
            "regulation", DEFAULT_REQUESTER["regulation"]
        ),
        is_owner=request.args.get("is_owner", "").lower() == "true",
        emergency=request.args.get("emergency", "").lower() == "true",
    )
    return jsonify(decision)


@app.route("/api/sensitivity", methods=["POST"])
@login_required
def api_sensitivity():
    """Score a record without storing it (AHE-DHA parameter 1).

    Returns the full component breakdown, so the UI and the paper can show
    how a score was reached rather than only the number.
    """
    record = (request.get_json(silent=True) or {}).get("record")
    if not isinstance(record, dict):
        return jsonify({"error": "record object is required"}), 400
    return jsonify(explain(record))


@app.route("/api/me", methods=["GET"])
@roles_required("patient")
def api_me():
    """Everything the signed-in patient can be told about themselves.

    Deliberately excludes the password. It is stored as a PBKDF2-HMAC-SHA256
    hash over a per-account salt, so there is nothing to return: recovering it
    would mean storing it reversibly, which would undermine the same
    confidentiality the framework claims for the records themselves. A patient
    who has lost their password sets a new one at /change-password.

    Scoped to the caller. A patient sees their own record inventory, their own
    wallet and their own consent grants, never anyone else's.
    """
    identity = current_identity()
    patient_id = identity["patient_id"]

    profile = {
        "patient_id": patient_id,
        "username": identity["username"],
        "role": identity["role"],
        "regulation": identity["regulation"],
        "password": None,
        "password_note": (
            "Stored only as a salted PBKDF2 hash and cannot be displayed. "
            "Set a new one below if you have lost it."
        ),
        "registered": False,
        "wallet": None,
        "records": [],
        "granted_providers": [],
    }

    if patient_id is None:
        return jsonify(profile)

    # On-chain registry entry.
    if patient_registry is not None:
        try:
            wallet, _meta, registered_at, exists = (
                patient_registry.functions.getPatient(
                    patient_id_to_bytes32(patient_id)
                ).call()
            )
            profile["registered"] = bool(exists)
            if exists:
                profile["wallet"] = wallet
                profile["registered_at"] = registered_at
        except Exception as exc:
            app.logger.exception("registry lookup failed", exc_info=exc)

    # The patient's own records, with the sensitivity that decided how each
    # one was protected. This is the clearest place to show that two records
    # for the same person can be treated differently.
    patient_dir = STORAGE_ROOT / patient_id
    if patient_dir.exists():
        for record_file in sorted(
            patient_dir.glob("*.json"), key=lambda f: f.stat().st_mtime, reverse=True
        ):
            try:
                envelope = json.loads(record_file.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            sensitivity = envelope.get("sensitivity", {})
            session_info = envelope.get("session", {})
            profile["records"].append({
                "record_id": envelope.get("record_id", record_file.stem),
                "created_at": envelope.get("created_at"),
                "sensitivity_score": sensitivity.get("score"),
                "tier": sensitivity.get("tier"),
                "tier_name": sensitivity.get("tier_name"),
                "cipher": session_info.get("cipher"),
                "key_bits": session_info.get("key_bits"),
                "anchor_index": envelope.get("anchor", {}).get("index"),
            })

    # Who this patient has granted access to, resolved back to names.
    if access_control is not None:
        try:
            addresses = access_control.functions.getProviders(
                patient_id_to_bytes32(patient_id)
            ).call()
            by_address = {
                provider_wallet_for(name): name for name in SANDBOX_ACCOUNTS
            }
            for address in addresses:
                if consent_recorded(patient_id, address):
                    profile["granted_providers"].append({
                        "address": address,
                        "username": by_address.get(address),
                    })
        except Exception as exc:
            app.logger.exception("provider lookup failed", exc_info=exc)

    return jsonify(profile)


@app.route("/change-password", methods=["POST"])
@roles_required("patient")
def change_password():
    """Let a patient replace their generated password with one they choose.

    This is the answer to "I cannot see my password". The stored hash is not
    reversible, so the only safe recovery is to set a new secret, and only
    the account holder can do it because the current password is required.

    Body JSON:
        { "current_password": "...", "new_password": "..." }
    """
    refusal = rate_limited("login")
    if refusal is not None:
        return refusal

    identity = current_identity()
    data = request.get_json(silent=True) or {}
    current = data.get("current_password")
    new = data.get("new_password")

    if not isinstance(new, str) or len(new) < 8:
        return jsonify({
            "error": "the new password must be at least 8 characters",
        }), 400

    # Re-authenticate. A live session is not on its own permission to change
    # the credential that session was created with.
    if verify_credentials(identity["username"], current or "") is None:
        return jsonify({"error": "current password is incorrect"}), 403

    if not set_patient_password(identity["username"], new):
        return jsonify({
            "error": "this account's password cannot be changed here",
            "detail": "fixed demo accounts share a password set in the environment",
        }), 400

    return jsonify({
        "status": "password changed",
        "username": identity["username"],
        "detail": "sign in with the new password from now on",
    })


@app.route("/api/providers", methods=["GET"])
@login_required
def api_providers():
    """Staff accounts a patient can grant access to, with their addresses.

    Consent is recorded against an address, but nobody knows a doctor by their
    wallet. This lets the consent form offer names while still sending, and
    checking, the address the contract stores.
    """
    providers = []
    for username in sorted(SANDBOX_ACCOUNTS):
        role, _patient_id, _regulation = SANDBOX_ACCOUNTS[username]
        if role.lower() not in STAFF_ROLES:
            continue
        providers.append({
            "username": username,
            "role": role,
            "address": provider_wallet_for(username),
        })
    return jsonify({"providers": providers})


@app.route("/api/status", methods=["GET"])
def api_status():
    """Health for the landing page, plus operator detail once signed in.

    The landing page polls this before anyone has logged in, so the basic
    health fields stay public. The node RPC endpoint, its wallet addresses
    and the anchor head are operator detail and are withheld until there is
    a session, since together they describe the chain well enough to drive
    transactions against it.
    """
    chain_connected = w3.is_connected()
    # contracts_deployed now means code was verified at the artifact address
    # on the connected chain, not merely that an artifact file exists.
    contracts_loaded = patient_registry is not None

    status = {
        "app": "BlockMedChain",
        "chain_connected": chain_connected,
        "contracts_deployed": contracts_loaded,
        "anchor_chain_length": len(anchor_chain),
        "anchor_chain_intact": anchor_chain.verify_chain(),
    }

    if current_identity() is not None:
        status.update({
            "rpc_url": RPC_URL,
            "chain_id": w3.eth.chain_id if chain_connected else None,
            "accounts": w3.eth.accounts[:5] if chain_connected else [],
            "anchor_chain_head": anchor_chain.head(),
        })

    return jsonify(status)


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

def print_banner():
    """Report chain, storage and sandbox logins at startup.

    Shared by `python app.py` and by serve.py, so the operator sees the same
    thing whichever entry point started the sandbox.
    """
    print("\n=== BlockMedChain (local sandbox) ===")
    print(f"Chain: {RPC_URL} (connected: {w3.is_connected()})")
    print(f"Contracts loaded: {patient_registry is not None}")
    print(f"Off-chain storage: {STORAGE_ROOT}")
    print(f"Anchor chain: {len(anchor_chain)} records, "
          f"intact: {anchor_chain.verify_chain()}")
    print(f"Anchor head: {anchor_chain.head()}")
    print()
    print("Sandbox logins (all share one password):")
    for name in sorted(SANDBOX_ACCOUNTS):
        role, pid, regime = SANDBOX_ACCOUNTS[name]
        owns = f", owns {pid}" if pid else ""
        print(f"  {name:<9} {role:<16} {regime}{owns}")
    print(f"  password: {sandbox_password()}")
    print()


if __name__ == "__main__":
    print_banner()
    print("Werkzeug dev server. For the shipped sandbox use serve.py.\n")

    # debug=True exposes the Werkzeug console, which is remote code execution
    # for anyone who can reach the port. host stays on loopback so the
    # sandbox is not reachable from the network at all. use_reloader=False
    # because the reloader double-loads the anchor chain on Windows.
    app.run(
        host="127.0.0.1",
        port=5555,
        debug=False,
        use_reloader=False,
    )
