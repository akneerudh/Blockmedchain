# FILE IN ONE LINE: saves encrypted records as files on disk and reads them
# back. "Off-chain" means the real data lives here, not on the blockchain.
"""
Off-chain Storage Module
========================
Handles writing and reading encrypted EHR envelopes to/from local storage.
Each encrypted record is stored as a JSON file. The file's SHA-256 hash
is returned so it can be anchored on-chain via EHRStorage.sol.

Encryption is delegated to the ahe_dha package, which composes all four
AHE-DHA parameters. This module only deals with placement on disk, hashing
and format dispatch.

Directory layout:
    offchain_data/
        _anchor_chain.json          # serialised time-chained hash anchors
        _sessions/
            <session_id>.json       # RSA-wrapped session secret
        <patient_id>/
            <record_id>.json        # encrypted envelope from ahe_dha.pipeline

Session files are the critical backup target. Losing one makes every record
written under that session unrecoverable. Record files alone are not enough.

Format dispatch
---------------
Envelopes written by the current pipeline carry a "format" field. Envelopes
written by the older prototype do not. retrieve_record detects which it is
holding and routes accordingly, so records stored before the cutover remain
readable.
"""

# Standard tools for hashing, JSON, random ids and file paths.
import hashlib
import json
import uuid
from pathlib import Path
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey, RSAPrivateKey

import config
# The AHE-DHA pipeline does the encryption.
from ahe_dha import pipeline
from ahe_dha.pipeline import SessionStore, load_chain, save_chain

# Storage root. Resolved through config so a hosted deployment can point it
# at a mounted volume; unset, it stays beside the source as it always did.
# Folder that holds the records.
STORAGE_ROOT = config.storage_root()

#: Directory names under STORAGE_ROOT that are framework state, not patients.
# Folder names that are system data, not patients.
RESERVED_NAMES = {pipeline.SESSION_DIRNAME}


# Creates a folder if it does not exist.
def _ensure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


# Makes a random id for a new record.
def generate_record_id() -> str:
    """Generate a unique record ID."""
    return uuid.uuid4().hex


# SHA-256 fingerprint of some bytes.
def sha256_of_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


# Lists the patient folders.
def patient_dirs(storage_root: Path = STORAGE_ROOT):
    """Yield patient directories, skipping framework state directories."""
    if not storage_root.exists():
        return
    for path in sorted(storage_root.iterdir()):
        if path.is_dir() and path.name not in RESERVED_NAMES:
            yield path


# ---------------------------------------------------------------------------
# Store
# ---------------------------------------------------------------------------

# SAVE: encrypt through AHE-DHA, write the file, and return its fingerprint for
# the blockchain.
def store_record(
    record: dict,
    patient_id: str,
    recipient_public_key: RSAPublicKey,
    chain,
    session_store: SessionStore,
    record_id: str | None = None,
    storage_root: Path = STORAGE_ROOT,
) -> Tuple[str, str, str, dict]:
    """Encrypt a patient record and persist it off-chain.

    Steps:
        1. Run the AHE-DHA write path: score, tier, session key, encrypt,
           anchor
        2. Serialize the envelope to JSON
        3. Write to  offchain_data/<patient_id>/<record_id>.json
        4. Compute SHA-256 of the stored file bytes

    Returns:
        (record_id, file_path, data_hash, envelope)
        - record_id:  unique identifier for this record
        - file_path:  relative path to the stored file (the "storage ref")
        - data_hash:  SHA-256 hex digest of the file contents (goes on-chain)
        - envelope:   the full AHE-DHA envelope, carrying the sensitivity
                      tier, session details and anchor. The caller uses
                      envelope["anchor"]["publish"] to decide whether this
                      write also pushes the head anchor on-chain.
    """
    if record_id is None:
        record_id = generate_record_id()

    # Step 1: encrypt.
    # 1. Encrypt through the four parameter pipeline
    envelope = pipeline.encrypt_record(
        record, patient_id, record_id, recipient_public_key, chain, session_store
    )

    # Step 2: turn the envelope into file text.
    # 2. Serialize
    envelope_bytes = json.dumps(envelope, ensure_ascii=False, indent=2).encode("utf-8")

    # Step 3: write it in the patient's folder.
    # 3. Write to disk
    patient_dir = storage_root / patient_id
    _ensure_dir(patient_dir)
    file_path = patient_dir / f"{record_id}.json"
    file_path.write_bytes(envelope_bytes)

    # Step 4: fingerprint the whole file. This is what goes on the chain, so any
    # edit to the file is detectable.
    # 4. Hash
    data_hash = sha256_of_bytes(envelope_bytes)

    # Return relative path as the storage reference
    rel_path = str(file_path.relative_to(storage_root.parent))

    return record_id, rel_path, data_hash, envelope


# ---------------------------------------------------------------------------
# Retrieve
# ---------------------------------------------------------------------------

# LOAD: read the file and decrypt it, after the permission check.
def retrieve_record(
    record_id: str,
    patient_id: str,
    recipient_private_key: RSAPrivateKey,
    session_store: SessionStore | None = None,
    requester: dict | None = None,
    storage_root: Path = STORAGE_ROOT,
) -> Tuple[dict, str, dict | None]:
    """Read an encrypted envelope from off-chain storage, verify, and decrypt.

    requester, when given, is passed to AHE-DHA parameter 4 to gate the read.
    Omitting it skips the access check, which is correct for internal calls
    that never hand plaintext to a caller.

    Envelopes written before the pipeline cutover are decrypted through the
    older prototype, so historical records stay readable.

    Returns:
        (decrypted_record, data_hash, decision)
        decision is the parameter 4 result, or None when the access gate was
        skipped or the envelope is a legacy one.

    Raises:
        FileNotFoundError    no such record on disk
        AccessDeniedError    parameter 4 refused the read
    """
    file_path = storage_root / patient_id / f"{record_id}.json"
    if not file_path.exists():
        raise FileNotFoundError(f"No off-chain record at {file_path}")

    envelope_bytes = file_path.read_bytes()
    data_hash = sha256_of_bytes(envelope_bytes)
    envelope = json.loads(envelope_bytes)

    # Files in the current format go through the pipeline.
    if pipeline.is_supported(envelope):
        if session_store is None:
            session_store = SessionStore(storage_root)
        decrypted, decision = pipeline.decrypt_record(
            envelope, recipient_private_key, session_store, requester=requester
        )
        return decrypted, data_hash, decision

    # Files made by the first prototype are still supported, with the same
    # permission check.
    # Pre-cutover envelope. Gate it too, then decrypt through the older
    # prototype. The legacy envelope carries its own sensitivity score. If it
    # is missing, assume maximum sensitivity so the gate fails closed rather
    # than letting an unscored record through.
    from legacy_ahe_dha import decrypt_record as legacy_decrypt

    decision = None
    if requester is not None:
        decision = pipeline.evaluate_access(
            envelope.get("sensitivity_score", 1.0), **requester
        )
        if not decision["granted"]:
            raise pipeline.AccessDeniedError(decision)

    return legacy_decrypt(envelope, recipient_private_key), data_hash, decision


# Deletes a record file. Used to undo a failed upload.
def discard_record(
    record_id: str,
    patient_id: str,
    storage_root: Path = STORAGE_ROOT,
) -> bool:
    """Delete a stored envelope. Returns True if a file was removed.

    Used to roll back a write whose on-chain transaction failed, so a failed
    upload does not leave an orphaned record behind. The caller should also
    roll back the anchor chain entry for the same record.

    The session's issued-record counter is not rolled back. That only spends
    a little of the session budget and has no effect on correctness.
    """
    file_path = storage_root / patient_id / f"{record_id}.json"
    if not file_path.exists():
        return False
    file_path.unlink()

    # Remove the patient directory too if this was their only record, so a
    # failed first upload does not leave an empty directory behind.
    patient_dir = file_path.parent
    if not any(patient_dir.iterdir()):
        patient_dir.rmdir()
    return True


# Tells which format a stored file uses.
def envelope_format(
    record_id: str,
    patient_id: str,
    storage_root: Path = STORAGE_ROOT,
) -> str:
    """Return the format tag of a stored envelope, or "legacy" if untagged."""
    file_path = storage_root / patient_id / f"{record_id}.json"
    if not file_path.exists():
        raise FileNotFoundError(f"No off-chain record at {file_path}")
    envelope = json.loads(file_path.read_bytes())
    return envelope.get("format", "legacy")


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------

# INTEGRITY CHECK: recalculate the file's fingerprint and compare it with the
# one on the blockchain.
def verify_integrity(
    record_id: str,
    patient_id: str,
    expected_hash: str,
    storage_root: Path = STORAGE_ROOT,
) -> bool:
    """Check that the file on disk still matches the hash stored on-chain."""
    file_path = storage_root / patient_id / f"{record_id}.json"
    if not file_path.exists():
        return False
    actual_hash = sha256_of_bytes(file_path.read_bytes())
    return actual_hash == expected_hash


# ---------------------------------------------------------------------------
# List
# ---------------------------------------------------------------------------

# Lists a patient's record ids.
def list_patient_records(patient_id: str, storage_root: Path = STORAGE_ROOT) -> list[str]:
    """Return all record IDs stored for a patient."""
    patient_dir = storage_root / patient_id
    if not patient_dir.exists():
        return []
    return [f.stem for f in patient_dir.glob("*.json")]


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

# Built-in test: save, verify, read, check permissions, then clean up.
if __name__ == "__main__":
    import shutil

    from cryptography.hazmat.primitives.asymmetric import rsa

    from ahe_dha.pipeline import AccessDeniedError

    print("=== Off-chain Storage Self-Test ===\n")

    # Setup
    test_root = Path(__file__).parent / "offchain_data_test"
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    chain = load_chain(test_root)
    store = SessionStore(test_root)
    patient_id = "patient_001"

    sample = {
        "Name": "Bobby Jackson",
        "Age": 30,
        "Gender": "Male",
        "Blood Type": "B-",
        "Medical Condition": "Cancer",
        "Date of Admission": "2024-01-31",
        "Doctor": "Matthew Smith",
        "Hospital": "Sons and Miller",
        "Insurance Provider": "Blue Cross",
        "Billing Amount": 18856.28,
        "Room Number": 328,
        "Admission Type": "Urgent",
        "Discharge Date": "2024-02-02",
        "Medication": "Paracetamol",
        "Test Results": "Normal",
    }

    # Store
    record_id, file_path, data_hash, envelope = store_record(
        sample, patient_id, public_key, chain, store, storage_root=test_root
    )
    sens = envelope["sensitivity"]
    print(f"Stored record:  {record_id}")
    print(f"File path:      {file_path}")
    print(f"Data hash:      {data_hash[:32]}...")
    print(f"Sensitivity:    SS {sens['score']} -> tier {sens['tier']} "
          f"{sens['tier_name']}")
    print(f"Cipher:         {envelope['session']['cipher']} "
          f"({envelope['session']['key_bits']} bit)")
    print(f"Anchor publish: {envelope['anchor']['publish']} "
          f"(interval {envelope['anchor']['interval']})")

    # Format
    fmt = envelope_format(record_id, patient_id, storage_root=test_root)
    assert fmt == pipeline.ENVELOPE_FORMAT, f"unexpected format {fmt}"
    print(f"Envelope format: {fmt}")

    # List
    records = list_patient_records(patient_id, storage_root=test_root)
    print(f"Patient records: {records}")

    # Verify integrity
    ok = verify_integrity(record_id, patient_id, data_hash, storage_root=test_root)
    print(f"Integrity check: {'PASS' if ok else 'FAIL'}")

    # Retrieve and decrypt, no access gate
    decrypted, retrieved_hash, decision = retrieve_record(
        record_id, patient_id, private_key, store, storage_root=test_root
    )
    assert decrypted == sample, "Decrypted record does not match original!"
    assert retrieved_hash == data_hash, "Hash mismatch on retrieval!"
    assert decision is None, "No requester was given, so there should be no decision"
    print(f"Decryption:      OK (matches original)")
    print(f"Hash on retrieve: matches stored hash")

    # Retrieve with the access gate
    decrypted, _, decision = retrieve_record(
        record_id, patient_id, private_key, store,
        requester={"role": "treating_doctor", "purpose": "treatment"},
        storage_root=test_root,
    )
    assert decrypted == sample and decision["granted"], "Doctor should be granted"
    print(f"Access granted:  treating_doctor W {decision['weight']} "
          f"vs T {decision['threshold']}")

    try:
        retrieve_record(
            record_id, patient_id, private_key, store,
            requester={"role": "researcher", "purpose": "research"},
            storage_root=test_root,
        )
        raise AssertionError("Researcher should have been denied")
    except AccessDeniedError as exc:
        print(f"Access denied:   researcher W {exc.decision['weight']} "
              f"vs T {exc.decision['threshold']}")

    # Store a second record
    sample2 = {**sample, "Name": "Leslie Terry", "Medical Condition": "Obesity"}
    rid2, fp2, dh2, env2 = store_record(
        sample2, patient_id, public_key, chain, store, storage_root=test_root
    )
    records = list_patient_records(patient_id, storage_root=test_root)
    print(f"\nStored 2nd record: {rid2}")
    print(f"Patient now has {len(records)} records")

    # Both records share one session, so one wrapped secret covers both
    session_files = list((test_root / pipeline.SESSION_DIRNAME).glob("*.json"))
    assert env2["session"]["session_id"] == envelope["session"]["session_id"]
    assert len(session_files) == 1, f"expected 1 session file, got {len(session_files)}"
    print(f"Session files:   {len(session_files)} covering {len(records)} records")

    # Patient listing must not pick up framework directories
    listed = [p.name for p in patient_dirs(test_root)]
    assert listed == [patient_id], f"unexpected patient dirs: {listed}"
    print(f"Patient dirs:    {listed} (framework state excluded)")

    # Anchor chain integrity and persistence
    assert chain.verify_chain(), "Anchor chain broken!"
    save_chain(chain, test_root)
    reloaded = load_chain(test_root)
    assert reloaded.head() == chain.head(), "Chain head changed across reload"
    assert reloaded.verify_chain(), "Reloaded chain does not verify"
    print(f"Anchor chain:    {len(chain)} records, head {chain.head()[:32]}...")
    print(f"Chain integrity: VALID (survives reload)")

    # Cleanup test directory
    shutil.rmtree(test_root)
    print(f"\nCleaned up test directory")
    print("\n=== All tests passed ===")
