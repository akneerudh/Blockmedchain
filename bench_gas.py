# FILE IN ONE LINE: measures gas, which is the blockchain's unit of cost, for
# every contract function. It needs the local test chain running and writes the
# gas tables used in the paper.
"""
Gas cost benchmark for the BlockMedChain smart contracts.

Measures the gas consumed by every state changing contract function and
writes the raw samples plus a summary to CSV, ready for plotting.

What is measured
----------------
Deployment      One deployment of each contract, from the compiled bytecode.
registerPatient One transaction per patient, each from its own wallet, since
                the contract refuses a wallet that is already linked.
uploadRecord    The main write path. Driven with real AHE-DHA envelopes so
                the data hash and storage reference are the real thing rather
                than filler.
grantAccess     Patient grants a provider. Sent from the patient's wallet,
revokeAccess    since both are guarded by onlyPatientOwner.

View functions cost no gas when called, so they are recorded at zero with an
estimate alongside for reference.

The result the paper wants
--------------------------
Gas for uploadRecord should be flat across sensitivity tiers, because only a
32 byte hash reaches the chain no matter how large or how sensitive the
record is. Encryption strength scales with sensitivity, on-chain cost does
not. The benchmark varies tier and storage reference length so that claim can
be shown rather than asserted.

Usage
-----
    python bench_gas.py              run the full benchmark
    python bench_gas.py --check      verify the chain and contracts only
    python bench_gas.py --samples 10 samples per operation (default 5)

Requires a local chain with the contracts migrated. Defaults to Anvil on
127.0.0.1:8545; override with the BLOCKMEDCHAIN_RPC environment variable. If
the artifacts point at addresses holding no code, the script says so and
tells you to run truffle migrate --reset rather than failing further down.
That case is now the common one, since switching node software leaves the old
chain's addresses behind in the artifacts.
"""

# Standard tools.
import argparse
import csv
import hashlib
import json
import os
import statistics
import sys
from pathlib import Path

# web3 is the library that talks to the blockchain.
from web3 import Web3

# Folders, the chain address and the contract names.
PROJECT_ROOT = Path(__file__).parent
BUILD_DIR = PROJECT_ROOT / "build" / "contracts"
RESULTS_DIR = PROJECT_ROOT / "results"
# Anvil listens on 8545 by default. Override without editing code.
RPC_URL = os.environ.get("BLOCKMEDCHAIN_RPC", "http://127.0.0.1:8545")

CONTRACT_NAMES = ("PatientRegistry", "EHRStorage", "AccessControl")

# Exit codes: success, failure, or setup problem.
#: Exit codes, so a wrapper script can tell a setup problem from a failure.
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_SETUP = 2


# Error meaning the chain or contracts are not ready.
class SetupError(Exception):
    """Raised when the chain or contracts are not ready to benchmark."""


# ---------------------------------------------------------------------------
# Chain and contract loading
# ---------------------------------------------------------------------------

# Connects to the local chain.
def connect():
    """Connect to the local chain, or explain what to start."""
    w3 = Web3(Web3.HTTPProvider(RPC_URL, request_kwargs={"timeout": 10}))
    if not w3.is_connected():
        raise SetupError(
            f"No chain at {RPC_URL}.\n"
            f"  Start the node, then migrate:\n"
            f"    anvil\n"
            f"    npx truffle migrate --network development\n"
            f"  Set BLOCKMEDCHAIN_RPC to use a different endpoint."
        )
    return w3


# Reads one compiled contract.
def load_artifact(name):
    """Read a compiled Truffle artifact."""
    path = BUILD_DIR / f"{name}.json"
    if not path.exists():
        raise SetupError(
            f"No artifact at {path}.\n"
            f"  Run: npx truffle compile"
        )
    return json.loads(path.read_text(encoding="utf-8"))


# Finds an already deployed contract and checks it really exists.
def deployed_contract(w3, name):
    """
    Load a migrated contract and confirm code actually lives at its address.

    Artifacts keep the address from the last migration. Start a fresh chain
    and that address holds nothing, which otherwise shows up much later as a
    confusing decode error.
    """
    artifact = load_artifact(name)
    networks = dict(artifact.get("networks", {}))

    # Prefer the address book written by deploy_contracts.py, matching what
    # app.py does. Truffle's migrate step no longer runs on Node 24, since its
    # bundled uws native module has no build for that ABI, so the artifacts'
    # own networks key can be stale or absent while the contracts are in fact
    # deployed. Reading the book keeps the benchmark independent of Node.
    try:
        import deploy_contracts

        chain_id = str(w3.eth.chain_id)
        recorded = deploy_contracts.load_deployed().get(chain_id, {})
        if name in recorded:
            networks[f"deployed.json:{chain_id}"] = {"address": recorded[name]}
    except Exception:
        pass

    if not networks:
        raise SetupError(
            f"{name} has never been deployed.\n"
            f"  Run: python deploy_contracts.py"
        )

    network_id = list(networks.keys())[-1]
    address = Web3.to_checksum_address(networks[network_id]["address"])

    if w3.eth.get_code(address) in (b"", "0x", b"0x"):
        raise SetupError(
            f"{name} artifact points at {address} on network {network_id}, "
            f"but that address holds no code on the running chain.\n"
            f"  The artifacts are from an earlier chain, which is expected "
            f"after switching node software.\n"
            f"  Run: python deploy_contracts.py"
        )

    return w3.eth.contract(address=address, abi=artifact["abi"])


# Deploys a new copy and reports the gas used.
def deploy_fresh(w3, name, sender, args=()):
    """
    Deploy a new copy from bytecode and return (contract, gas_used).

    Deploying a throwaway copy keeps the migrated instances untouched while
    still giving a real deployment gas figure.
    """
    artifact = load_artifact(name)
    factory = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])
    tx_hash = factory.constructor(*args).transact({"from": sender})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    contract = w3.eth.contract(address=receipt.contractAddress, abi=artifact["abi"])
    return contract, receipt.gasUsed


# ---------------------------------------------------------------------------
# Sample collection
# ---------------------------------------------------------------------------

# Collects the gas readings.
class GasLog:
    """Collects gas samples and writes them out."""

    def __init__(self):
        self.rows = []

    def add(self, contract, function, gas_used, note="", **extra):
        self.rows.append({
            "contract": contract,
            "function": function,
            "sample": sum(
                1 for r in self.rows
                if r["contract"] == contract and r["function"] == function
            ),
            "gas_used": gas_used,
            "note": note,
            "tier": extra.get("tier", ""),
            "tier_name": extra.get("tier_name", ""),
            "storage_ref_len": extra.get("storage_ref_len", ""),
            "record_bytes": extra.get("record_bytes", ""),
        })

    def record_tx(self, w3, contract_name, function_name, tx_hash, note="", **extra):
        """Wait for a receipt and log its gas."""
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
        self.add(contract_name, function_name, receipt.gasUsed, note, **extra)
        return receipt

    # -- output ------------------------------------------------------------

    def write_raw(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        fields = ["contract", "function", "sample", "gas_used", "tier",
                  "tier_name", "storage_ref_len", "record_bytes", "note"]
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(self.rows)
        return path

    # Calculates minimum, average, median and maximum for each function.
    def summarise(self):
        """Aggregate per contract and function."""
        grouped = {}
        for row in self.rows:
            grouped.setdefault((row["contract"], row["function"]), []).append(
                row["gas_used"]
            )

        summary = []
        for (contract, function), values in grouped.items():
            summary.append({
                "contract": contract,
                "function": function,
                "samples": len(values),
                "gas_min": min(values),
                "gas_mean": round(statistics.fmean(values), 1),
                "gas_median": round(statistics.median(values), 1),
                "gas_max": max(values),
                "gas_stdev": round(
                    statistics.stdev(values) if len(values) > 1 else 0.0, 2
                ),
            })
        summary.sort(key=lambda r: -r["gas_mean"])
        return summary

    def write_summary(self, path):
        summary = self.summarise()
        path.parent.mkdir(parents=True, exist_ok=True)
        fields = ["contract", "function", "samples", "gas_min", "gas_mean",
                  "gas_median", "gas_max", "gas_stdev"]
        with open(path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(summary)
        return path


# ---------------------------------------------------------------------------
# Benchmark
# ---------------------------------------------------------------------------

# Turns text into the 32 byte id the contracts expect.
def _b32(text):
    """Hash a string to bytes32 the same way app.py does."""
    return Web3.solidity_keccak(["string"], [text])


# Calls every contract function several times and records the gas.
def run_benchmark(w3, samples):
    """Drive every state changing function and collect gas."""
    from ahe_dha import classify_record
    from ahe_dha.anchors import AnchorChain
    from ahe_dha.pipeline import SessionStore, encrypt_record
    from cryptography.hazmat.primitives.asymmetric import rsa

    import tempfile

    log = GasLog()
    accounts = w3.eth.accounts
    if len(accounts) < 4:
        raise SetupError(
            f"Need at least 4 accounts, the chain has {len(accounts)}."
        )

    deployer = accounts[0]
    print(f"  chain id     : {w3.eth.chain_id}")
    print(f"  accounts     : {len(accounts)}")
    print(f"  samples/op   : {samples}")
    print()

    # Deployment cost of the three contracts.
    # -- deployment ------------------------------------------------------
    print("  measuring deployment gas")
    registry, gas = deploy_fresh(w3, "PatientRegistry", deployer)
    log.add("PatientRegistry", "deploy", gas, "fresh deployment")

    storage, gas = deploy_fresh(w3, "EHRStorage", deployer)
    log.add("EHRStorage", "deploy", gas, "fresh deployment")

    access, gas = deploy_fresh(
        w3, "AccessControl", deployer, args=(registry.address,)
    )
    log.add("AccessControl", "deploy", gas, "fresh deployment")

    # Cost of registering a patient.
    # -- registerPatient -------------------------------------------------
    # Each patient needs its own wallet, so the sample count is capped by the
    # number of accounts the chain offers.
    print("  measuring registerPatient")
    patient_count = min(samples, len(accounts) - 1)
    if patient_count < samples:
        print(f"    only {patient_count} accounts free, capping samples")

    patients = []
    for i in range(patient_count):
        wallet = accounts[i]
        patient_id = f"bench_patient_{i:03d}"
        tx = registry.functions.registerPatient(
            _b32(patient_id), _b32(json.dumps({"i": i}))
        ).transact({"from": wallet})
        log.record_tx(w3, "PatientRegistry", "registerPatient", tx)
        patients.append((patient_id, wallet))

    # Cost of updating patient details.
    # -- updateMetadata --------------------------------------------------
    print("  measuring updateMetadata")
    for i, (patient_id, wallet) in enumerate(patients):
        tx = registry.functions.updateMetadata(
            _b32(patient_id), _b32(f"updated_{i}")
        ).transact({"from": wallet})
        log.record_tx(w3, "PatientRegistry", "updateMetadata", tx)

    # Cost of uploading a record in each tier. Key finding: it is about the same
    # for all tiers, because only a 32 byte fingerprint goes on the chain.
    # -- uploadRecord across tiers ---------------------------------------
    # Driven with real AHE-DHA envelopes, so the hash and storage reference
    # match what the app would actually write.
    print("  measuring uploadRecord across sensitivity tiers")
    workspace = Path(tempfile.mkdtemp(prefix="bench_gas_"))
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    store = SessionStore(workspace)
    chain = AnchorChain()

    tier_records = {
        3: {"Name": "Aarav Menon", "Age": 14, "Medical Condition": "Cancer",
            "Test Results": "Abnormal", "Medication": "Cisplatin",
            "Doctor": "Dr. Leena Rao", "Hospital": "Fortis Bangalore"},
        2: {"Name": "Priya Nair", "Age": 41, "Medical Condition": "Arthritis",
            "Test Results": "Normal", "Medication": "Ibuprofen"},
        1: {"Age": 41, "Gender": "Female", "Admission Type": "Urgent",
            "Room Number": 205},
    }

    patient_id, wallet = patients[0]
    upload_index = 0

    def _upload(record, record_id):
        """Encrypt and upload one record. Returns (receipt gas, envelope)."""
        envelope = encrypt_record(
            record, patient_id, record_id, public_key, chain, store
        )
        envelope_bytes = json.dumps(envelope).encode("utf-8")
        storage_ref = f"offchain_data/{patient_id}/{record_id}.json"
        tx = storage.functions.uploadRecord(
            _b32(record_id), _b32(patient_id), Web3.keccak(envelope_bytes),
            storage_ref
        ).transact({"from": wallet})
        return tx, envelope, envelope_bytes, storage_ref

    # One practice upload first, because the very first write costs extra and
    # would distort the comparison.
    # One unrecorded warm-up write. The first upload for a patient pays a
    # cold storage premium for growing their record array from empty, worth
    # roughly 34,000 gas. Left in, it lands entirely on whichever tier
    # happens to go first and reads as a tier effect, which is exactly the
    # claim this section is meant to test.
    _upload(tier_records[1], f"bench_warmup_{upload_index:05d}")
    upload_index += 1

    # Interleave tiers rather than running each as a block, so any remaining
    # positional drift spreads evenly instead of biasing one tier.
    for sample in range(samples):
        for tier, record in tier_records.items():
            score, actual_tier, _ = classify_record(record)
            record_id = f"bench_rec_{upload_index:05d}"
            tx, envelope, envelope_bytes, storage_ref = _upload(
                record, record_id
            )
            log.record_tx(
                w3, "EHRStorage", "uploadRecord", tx,
                note=f"tier {actual_tier}",
                tier=actual_tier,
                tier_name=envelope["sensitivity"]["tier_name"],
                storage_ref_len=len(storage_ref),
                record_bytes=len(envelope_bytes),
            )
            upload_index += 1

    # Does a longer file path cost more?
    # -- uploadRecord across storage reference lengths -------------------
    print("  measuring uploadRecord across storage reference lengths")
    for ref_len in (32, 64, 128, 256):
        for sample in range(max(1, samples // 2)):
            record_id = f"bench_ref_{upload_index:05d}"
            storage_ref = ("x" * ref_len)[:ref_len]
            tx = storage.functions.uploadRecord(
                _b32(record_id), _b32(patient_id), Web3.keccak(text=record_id),
                storage_ref
            ).transact({"from": wallet})
            log.record_tx(
                w3, "EHRStorage", "uploadRecord_by_ref_len", tx,
                note=f"storage_ref {ref_len} chars",
                storage_ref_len=ref_len,
            )
            upload_index += 1

    # Cost of giving and removing access.
    # -- grantAccess and revokeAccess ------------------------------------
    # Both are onlyPatientOwner, so they must come from the patient's wallet.
    print("  measuring grantAccess and revokeAccess")
    provider_pool = [a for a in accounts if a != wallet]
    for i in range(min(samples, len(provider_pool))):
        provider = provider_pool[i]
        tx = access.functions.grantAccess(
            _b32(patient_id), provider
        ).transact({"from": wallet})
        log.record_tx(w3, "AccessControl", "grantAccess", tx)

        tx = access.functions.revokeAccess(
            _b32(patient_id), provider
        ).transact({"from": wallet})
        log.record_tx(w3, "AccessControl", "revokeAccess", tx)

    # Cost of publishing the anchor chain's latest value.
    # -- publishAnchorHead -------------------------------------------------
    # AHE-DHA parameter 3. The head attests to the whole chain behind it, so
    # this runs once per anchor interval rather than once per record. The
    # first publication writes a cold storage slot and costs several times
    # what later ones do, so both are measured and reported separately.
    print("  measuring publishAnchorHead")
    for i in range(min(samples, 6)):
        head = hashlib.sha256(f"bench_anchor_head_{i}".encode()).digest()
        tx = storage.functions.publishAnchorHead(head, i + 1).transact(
            {"from": accounts[0]}
        )
        log.record_tx(
            w3, "EHRStorage", "publishAnchorHead", tx,
            note=(
                f"anchor index {i + 1}, "
                + ("first publication, cold slot" if i == 0 else "warm slot")
            ),
        )

    # Read-only calls are free.
    # -- view functions ---------------------------------------------------
    # Calls cost nothing. Recorded at zero, with the estimate as the note so
    # the comparison against write cost is visible.
    print("  measuring view functions")
    views = [
        ("PatientRegistry", "getPatient", registry.functions.getPatient(
            _b32(patients[0][0]))),
        ("EHRStorage", "getRecord", storage.functions.getRecord(
            _b32("bench_rec_00000"))),
        ("AccessControl", "hasAccess", access.functions.hasAccess(
            _b32(patient_id), provider_pool[0])),
        ("EHRStorage", "getAnchorHead", storage.functions.getAnchorHead()),
    ]
    for contract_name, function_name, call in views:
        try:
            estimate = call.estimate_gas({"from": wallet})
        except Exception:
            estimate = 0
        log.add(contract_name, function_name, 0,
                note=f"view call, free; estimate {estimate}")

    import shutil
    shutil.rmtree(workspace, ignore_errors=True)

    return log


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

# Prints the results.
def print_summary(log):
    """Print the aggregate table and the tier comparison."""
    print()
    print("=" * 78)
    print("GAS SUMMARY")
    print("=" * 78)
    print(f"  {'contract':18} {'function':26} {'n':>3} {'mean':>9} "
          f"{'min':>9} {'max':>9}")
    print("  " + "-" * 74)
    for row in log.summarise():
        print(f"  {row['contract']:18} {row['function']:26} "
              f"{row['samples']:>3} {row['gas_mean']:>9,.0f} "
              f"{row['gas_min']:>9,} {row['gas_max']:>9,}")

    # The headline claim: on-chain cost is flat across sensitivity tiers.
    by_tier = {}
    for row in log.rows:
        if row["function"] == "uploadRecord" and row["tier"]:
            by_tier.setdefault(row["tier"], []).append(row["gas_used"])

    if by_tier:
        print()
        print("=" * 78)
        print("uploadRecord GAS BY SENSITIVITY TIER")
        print("=" * 78)
        print(f"  {'tier':6} {'n':>3} {'mean gas':>10} {'spread':>9}")
        print("  " + "-" * 32)
        means = []
        for tier in sorted(by_tier):
            values = by_tier[tier]
            mean = statistics.fmean(values)
            means.append(mean)
            print(f"  {tier:<6} {len(values):>3} {mean:>10,.0f} "
                  f"{max(values) - min(values):>9,}")
        spread = max(means) - min(means)
        print()
        print(f"  spread across tiers: {spread:,.0f} gas")
        print(f"  Encryption strength scales with sensitivity. On-chain cost "
              f"does not,")
        print(f"  because only a 32 byte hash reaches the chain.")


# Checks the setup, runs the measurements and saves the files.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="verify chain and contracts, then exit")
    parser.add_argument("--samples", type=int, default=5,
                        help="samples per operation (default 5)")
    args = parser.parse_args()

    print()
    print("BlockMedChain gas benchmark")
    print(f"chain: {RPC_URL}")
    print()

    try:
        w3 = connect()
        print(f"  [OK] connected, block {w3.eth.block_number}")
        for name in CONTRACT_NAMES:
            contract = deployed_contract(w3, name)
            print(f"  [OK] {name:18} {contract.address}")
    except SetupError as exc:
        print(f"  [SETUP] {exc}")
        print()
        return EXIT_SETUP

    if args.check:
        print()
        print("  check passed, chain and contracts are ready")
        return EXIT_OK

    print()
    try:
        log = run_benchmark(w3, args.samples)
    except SetupError as exc:
        print(f"  [SETUP] {exc}")
        return EXIT_SETUP

    print_summary(log)

    raw_path = log.write_raw(RESULTS_DIR / "gas_costs.csv")
    summary_path = log.write_summary(RESULTS_DIR / "gas_summary.csv")

    print()
    print("=" * 78)
    print(f"  {len(log.rows)} samples written")
    print(f"  raw     : {raw_path.relative_to(PROJECT_ROOT)}")
    print(f"  summary : {summary_path.relative_to(PROJECT_ROOT)}")
    print("=" * 78)
    print()
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
