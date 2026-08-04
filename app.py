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
from pathlib import Path

from flask import Flask, request, jsonify, render_template
from web3 import Web3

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

PROJECT_ROOT = Path(__file__).parent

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
KEYS_DIR = PROJECT_ROOT / "keys"
KEYS_DIR.mkdir(exist_ok=True)


# ---------------------------------------------------------------------------
# Contract loading helpers
# ---------------------------------------------------------------------------

def load_contract(name: str):
    """Load a deployed Truffle contract by name.

    A Truffle artifact accumulates one networks entry per chain the project
    has ever been migrated to, and it never removes stale ones. Switching
    node software leaves the old entries in place pointing at addresses that
    hold nothing, so picking the last key blindly loads a contract that is
    not there and fails later with a confusing decode error.

    This checks that an address actually holds code on the connected chain,
    newest entry first, and only returns one that does.
    """
    artifact_path = PROJECT_ROOT / "build" / "contracts" / f"{name}.json"
    with open(artifact_path) as f:
        artifact = json.load(f)

    abi = artifact["abi"]
    networks = artifact.get("networks", {})
    if not networks:
        raise RuntimeError(
            f"Contract {name} has not been deployed yet. "
            f"Run: npx truffle migrate --network development"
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
                f"Start Anvil, then run: "
                f"npx truffle migrate --network development"
            )
        checked.append(f"{network_id}:{address}")
        if has_code:
            return w3.eth.contract(address=address, abi=abi)

    raise RuntimeError(
        f"{name} has artifact entries {', '.join(checked)} but none of those "
        f"addresses hold code on the chain at {RPC_URL}. The artifacts are "
        f"from an earlier chain. Run: "
        f"npx truffle migrate --reset --network development"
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


def get_account(index: int = 0) -> str:
    """Get an unlocked node account by index."""
    return w3.eth.accounts[index]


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

def get_or_create_keys(patient_id: str):
    """Get existing or generate new RSA key pair for a patient."""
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

@app.route("/register", methods=["POST"])
def register_patient():
    """Register a new patient.

    Body JSON:
        {
            "patient_id": "patient_001",
            "metadata": { ... optional demographic fields ... },
            "account_index": 0          // node account index to use as wallet
        }
    """
    data = request.get_json()
    patient_id = data.get("patient_id")
    metadata = data.get("metadata", {})
    account_index = data.get("account_index", 0)

    if not patient_id:
        return jsonify({"error": "patient_id is required"}), 400

    require_contracts()

    # Generate RSA keys for this patient
    keys = get_or_create_keys(patient_id)

    # Prepare on-chain data
    pid_bytes32 = patient_id_to_bytes32(patient_id)
    metadata_hash = Web3.solidity_keccak(["string"], [json.dumps(metadata, sort_keys=True)])
    wallet = get_account(account_index)

    try:
        tx_hash = patient_registry.functions.registerPatient(
            pid_bytes32, metadata_hash
        ).transact({"from": wallet})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    return jsonify({
        "status": "registered",
        "patient_id": patient_id,
        "wallet": wallet,
        "tx_hash": receipt.transactionHash.hex(),
        "gas_used": receipt.gasUsed,
        "public_key_pem": serialize_public_key(keys["public_key"]).decode(),
    }), 201


@app.route("/upload", methods=["POST"])
def upload_record():
    """Encrypt a record, store off-chain, write hash on-chain.

    Body JSON:
        {
            "patient_id": "patient_001",
            "record": { ... EHR fields ... },
            "provider_account_index": 1     // node account index for the provider
        }
    """
    data = request.get_json()
    patient_id = data.get("patient_id")
    record = data.get("record")
    provider_index = data.get("provider_account_index", 1)

    if not patient_id or not record:
        return jsonify({"error": "patient_id and record are required"}), 400

    require_contracts()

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
    except Exception as e:
        rollback_offchain()
        return jsonify({
            "error": str(e),
            "rolled_back": True,
            "detail": "on-chain write failed, off-chain record and anchor "
                      "were rolled back",
        }), 400

    save_chain(anchor_chain, STORAGE_ROOT)

    sensitivity = envelope["sensitivity"]
    anchor = envelope["anchor"]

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
            # Whether the tier policy calls for publishing the head on-chain.
            # EHRStorage.sol has no method to accept an anchor head yet, so
            # this is reported rather than acted on.
            "publish_due": anchor["publish"],
            "published": False,
        },
        "tx_hash": receipt.transactionHash.hex(),
        "gas_used": receipt.gasUsed,
    }), 201


@app.route("/retrieve/<patient_id>/<record_id>", methods=["GET"])
def retrieve(patient_id, record_id):
    """Fetch hash from chain, verify integrity, decrypt off-chain file.

    The read is gated by AHE-DHA parameter 4. The requester identity comes
    from query parameters, defaulting to a clinical read:

        /retrieve/<patient_id>/<record_id>?role=researcher&purpose=research

    A refused read returns 403 with the full decision, so the caller can see
    both the request weight and the threshold the record demanded.
    """
    require_contracts()

    keys = get_or_create_keys(patient_id)

    requester = {
        "role": request.args.get("role", DEFAULT_REQUESTER["role"]),
        "purpose": request.args.get("purpose", DEFAULT_REQUESTER["purpose"]),
        "regulation": request.args.get(
            "regulation", DEFAULT_REQUESTER["regulation"]
        ),
        "is_owner": request.args.get("is_owner", "").lower() == "true",
        "emergency": request.args.get("emergency", "").lower() == "true",
    }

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
            requester=requester,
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
        "record": decrypted,
    })


@app.route("/grant-access", methods=["POST"])
def grant_access():
    """Patient grants a provider access to their records.

    Body JSON:
        {
            "patient_id": "patient_001",
            "patient_account_index": 0,
            "provider_address": "0x..."
        }
    """
    data = request.get_json()
    patient_id = data.get("patient_id")
    patient_index = data.get("patient_account_index", 0)
    provider_address = data.get("provider_address")

    if not patient_id or not provider_address:
        return jsonify({"error": "patient_id and provider_address are required"}), 400

    require_contracts()

    pid_bytes32 = patient_id_to_bytes32(patient_id)
    patient_wallet = get_account(patient_index)

    try:
        tx_hash = access_control.functions.grantAccess(
            pid_bytes32, Web3.to_checksum_address(provider_address)
        ).transact({"from": patient_wallet})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    return jsonify({
        "status": "access_granted",
        "patient_id": patient_id,
        "provider": provider_address,
        "tx_hash": receipt.transactionHash.hex(),
        "gas_used": receipt.gasUsed,
    })


@app.route("/revoke-access", methods=["POST"])
def revoke_access():
    """Patient revokes a provider's access.

    Body JSON:
        {
            "patient_id": "patient_001",
            "patient_account_index": 0,
            "provider_address": "0x..."
        }
    """
    data = request.get_json()
    patient_id = data.get("patient_id")
    patient_index = data.get("patient_account_index", 0)
    provider_address = data.get("provider_address")

    if not patient_id or not provider_address:
        return jsonify({"error": "patient_id and provider_address are required"}), 400

    require_contracts()

    pid_bytes32 = patient_id_to_bytes32(patient_id)
    patient_wallet = get_account(patient_index)

    try:
        tx_hash = access_control.functions.revokeAccess(
            pid_bytes32, Web3.to_checksum_address(provider_address)
        ).transact({"from": patient_wallet})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    except Exception as e:
        return jsonify({"error": str(e)}), 400

    return jsonify({
        "status": "access_revoked",
        "patient_id": patient_id,
        "provider": provider_address,
        "tx_hash": receipt.transactionHash.hex(),
        "gas_used": receipt.gasUsed,
    })


@app.route("/audit/<patient_id>", methods=["GET"])
def audit_trail(patient_id):
    """Return full audit trail for a patient from on-chain events."""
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
def patient_view():
    return render_template("patient.html")


@app.route("/provider", methods=["GET"])
def provider_view():
    return render_template("provider.html")


@app.route("/audit", methods=["GET"])
def audit_view():
    return render_template("audit.html")


@app.route("/database", methods=["GET"])
def database_view():
    return render_template("database.html")


@app.route("/how-it-works", methods=["GET"])
def how_it_works_view():
    return render_template("how_it_works.html")


@app.route("/api/database", methods=["GET"])
def api_database():
    """Return a snapshot of the off-chain data store: every patient directory
    and the encrypted record files within it (the closest thing this system
    has to a traditional database, since patient data lives off-chain)."""
    patients = []
    total_records = 0
    total_bytes = 0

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
def api_chain():
    """Anchor chain state and tamper check (AHE-DHA parameter 3).

    head is the value that would be published on-chain. tamper_index is the
    position of the first broken link, or null when the chain is intact.
    """
    broken_at = anchor_chain.detect_tamper()
    return jsonify({
        "length": len(anchor_chain),
        "head": anchor_chain.head(),
        "intact": broken_at is None,
        "tamper_index": broken_at,
        "records": anchor_chain.to_dict()["records"],
    })


@app.route("/api/access-preview", methods=["GET"])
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
def api_sensitivity():
    """Score a record without storing it (AHE-DHA parameter 1).

    Returns the full component breakdown, so the UI and the paper can show
    how a score was reached rather than only the number.
    """
    record = (request.get_json(silent=True) or {}).get("record")
    if not isinstance(record, dict):
        return jsonify({"error": "record object is required"}), 400
    return jsonify(explain(record))


@app.route("/api/status", methods=["GET"])
def api_status():
    chain_connected = w3.is_connected()
    # contracts_deployed now means code was verified at the artifact address
    # on the connected chain, not merely that an artifact file exists.
    contracts_loaded = patient_registry is not None
    return jsonify({
        "app": "BlockMedChain",
        "rpc_url": RPC_URL,
        "chain_connected": chain_connected,
        "chain_id": w3.eth.chain_id if chain_connected else None,
        "contracts_deployed": contracts_loaded,
        "accounts": w3.eth.accounts[:5] if chain_connected else [],
        "anchor_chain_length": len(anchor_chain),
        "anchor_chain_head": anchor_chain.head(),
        "anchor_chain_intact": anchor_chain.verify_chain(),
    })


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("\n=== BlockMedChain API ===")
    print(f"Chain: {RPC_URL} (connected: {w3.is_connected()})")
    print(f"Contracts loaded: {patient_registry is not None}")
    print(f"Off-chain storage: {STORAGE_ROOT}")
    print(f"Anchor chain: {len(anchor_chain)} records, "
          f"intact: {anchor_chain.verify_chain()}")
    print(f"Anchor head: {anchor_chain.head()}")
    print()
    app.run(debug=True, port=5555, use_reloader=False)
