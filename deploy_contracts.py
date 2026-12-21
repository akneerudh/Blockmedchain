# FILE IN ONE LINE: puts the three smart contracts on the blockchain and
# remembers their addresses.
"""
Deploy the three BlockMedChain contracts without Truffle.

Why this exists
---------------
Truffle needs Node, and Node is the single largest thing the hosted image
would otherwise carry purely to run one migration at boot. The compiled
artifacts in build/contracts/*.json already hold both the ABI and the
deployable bytecode, so web3.py can do the deployment on its own. That drops
Node and the whole npm tree out of the runtime image.

The local workflow is unaffected. `truffle migrate` still works and still
writes its addresses into the artifacts; this is an alternative path, not a
replacement.

Where addresses are recorded
----------------------------
Truffle writes the deployed address back into the artifact's `networks` key.
That is wrong for a container: the artifacts are baked into the image, so an
address written at runtime is lost on the next deploy, while the chain state
on the mounted volume survives. The two would drift apart and the app would
load a contract from an address holding no code.

So addresses go next to the chain state instead:

    <data_root>/deployed.json    { "<chain_id>": { "PatientRegistry": "0x..." } }

Keyed by chain id, so pointing at a different chain does not silently reuse
addresses from the old one.

Idempotent
----------
Deployment is skipped when the recorded address still holds code on the
connected chain. Restarting the container against a persisted chain is
therefore free, and a wiped chain redeploys automatically.

    python deploy_contracts.py
"""

import json
import os
import sys
from pathlib import Path

from web3 import Web3

import config

#: Deployment order. AccessControl takes the registry address, so the
#: registry has to exist first.
# Order matters: AccessControl needs the registry's address.
CONTRACTS = ("PatientRegistry", "EHRStorage", "AccessControl")

# Folder with the compiled contracts.
ARTIFACT_DIR = config.PROJECT_ROOT / "build" / "contracts"


# The file that records the deployed addresses.
def deployed_file() -> Path:
    """Where deployed addresses are recorded, beside the chain state."""
    return config.data_root() / "deployed.json"


# Reads that file.
def load_deployed() -> dict:
    """Read the address book, tolerating a missing or corrupt file."""
    path = deployed_file()
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        # A half-written file should not wedge startup. Redeploying is cheap.
        return {}


# Saves that file.
def save_deployed(book: dict) -> None:
    """Write the address book, creating the data root if needed."""
    path = deployed_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(book, indent=2), encoding="utf-8")


# Loads one compiled contract.
def load_artifact(name: str) -> dict:
    """Read one compiled contract artifact."""
    path = ARTIFACT_DIR / f"{name}.json"
    if not path.exists():
        raise RuntimeError(
            f"No artifact for {name} at {path}. "
            f"Compile first: npx truffle compile"
        )
    return json.loads(path.read_text(encoding="utf-8"))


# Is there any contract at this address?
def has_code(w3: Web3, address: str) -> bool:
    """True when an address actually holds contract code on this chain."""
    try:
        return w3.eth.get_code(Web3.to_checksum_address(address)) not in (b"", b"0x")
    except Exception:
        return False


# Is the contract at this address the same code we have now?
def code_matches(w3: Web3, address: str, artifact: dict) -> bool:
    """True when the deployed code is the code we would deploy now.

    Checking only that *some* code exists is not enough once a contract
    changes. Adding publishAnchorHead to EHRStorage left every persisted chain
    holding the previous bytecode at the recorded address, so a restart would
    silently keep serving a contract without the new function, and the failure
    would surface much later as an unexplained revert.

    Compares against deployedBytecode, the runtime code, not bytecode, which
    is the constructor-carrying creation code and never appears on-chain.
    Metadata differences make this conservative rather than exact: a false
    mismatch costs one redeployment, a false match costs a confusing bug.
    """
    expected = artifact.get("deployedBytecode") or ""
    if not expected or expected == "0x":
        # Nothing to compare against, so fall back to presence.
        return has_code(w3, address)
    try:
        actual = w3.eth.get_code(Web3.to_checksum_address(address)).hex()
    except Exception:
        return False
    return actual.lower().lstrip("0x") == expected.lower().lstrip("0x")


# Deploys one contract and waits for confirmation.
def deploy_one(w3: Web3, name: str, deployer: str, args=()) -> str:
    """Deploy one contract and return its address."""
    artifact = load_artifact(name)
    contract = w3.eth.contract(abi=artifact["abi"], bytecode=artifact["bytecode"])

    tx_hash = contract.constructor(*args).transact({"from": deployer})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

    if not receipt.contractAddress:
        raise RuntimeError(f"{name} deployment produced no address")

    print(f"  {name:<16} {receipt.contractAddress}  gas {receipt.gasUsed}")
    return receipt.contractAddress


# Deploys only what is missing or out of date.
def ensure_deployed(rpc_url=None) -> dict:
    """Deploy any contract this chain is missing. Returns name -> address."""
    rpc_url = rpc_url or os.environ.get(
        "BLOCKMEDCHAIN_RPC", "http://127.0.0.1:8545"
    )
    w3 = Web3(Web3.HTTPProvider(rpc_url))

    if not w3.is_connected():
        raise RuntimeError(f"No chain reachable at {rpc_url}")

    chain_id = str(w3.eth.chain_id)
    book = load_deployed()
    current = dict(book.get(chain_id, {}))

    def is_current(name):
        return name in current and code_matches(
            w3, current[name], load_artifact(name)
        )

    # Everything present and matching the compiled code? Nothing to do.
    if all(is_current(name) for name in CONTRACTS):
        print(f"Contracts already deployed on chain {chain_id}. Nothing to do.")
        return current

    stale = [
        name for name in CONTRACTS
        if name in current and has_code(w3, current[name])
        and not is_current(name)
    ]
    if stale:
        print(
            "WARNING: "
            + ", ".join(stale)
            + " changed since the recorded deployment. Redeploying."
        )
        print(
            "         On-chain state held by the previous instance is not "
            "carried over."
        )

    accounts = w3.eth.accounts
    if not accounts:
        raise RuntimeError(
            "The chain exposes no unlocked accounts to deploy from."
        )
    deployer = accounts[0]
    print(f"Deploying to chain {chain_id} from {deployer}")

    for name in CONTRACTS:
        if is_current(name):
            print(f"  {name:<16} already at {current[name]}")
            continue

        # AccessControl is constructed with the registry address.
        args = ()
        if name == "AccessControl":
            registry = current.get("PatientRegistry")
            if not registry:
                raise RuntimeError(
                    "PatientRegistry must be deployed before AccessControl"
                )
            args = (Web3.to_checksum_address(registry),)

        current[name] = deploy_one(w3, name, deployer, args)

    book[chain_id] = current
    save_deployed(book)
    print(f"Recorded in {deployed_file()}")
    return current


# Command line entry point.
def main() -> int:
    try:
        ensure_deployed()
    except Exception as exc:
        print(f"Deployment failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
