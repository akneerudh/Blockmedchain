# BlockMedChain

Blockchain framework for secure distributed EHR management. Academic research
project with two deliverables: a working implementation and a conference paper.

## Stack
- Python 3.11, Flask, web3.py, py-solc-x
- Solidity smart contracts, Anvil local blockchain, Truffle, MetaMask
- cryptography library for AES and RSA
- Windows, PowerShell, VS Code

## Paths
- Venv: D:\BlockMedChain\venv (activate with .\venv\Scripts\activate)
- Off-chain storage: D:\BlockMedChain\offchain_data
- Encryption package: D:\BlockMedChain\ahe_dha

## Dataset
Kaggle healthcare dataset (prasad22/healthcare-dataset), already prepared by
data_prep.py. Columns: Name, Age, Gender, Blood Type, Medical Condition,
Date of Admission, Doctor, Hospital, Insurance Provider, Billing Amount,
Room Number, Admission Type, Discharge Date, Medication, Test Results.

## Core contribution
Adaptive Hybrid Encryption with Dynamic Hash Anchoring (AHE-DHA), built from
four parameters:
1. Data Sensitivity Score (SS)
2. Session-Based Symmetric Keys (Ks)
3. Time-Chained Hash Anchors (THA)
4. Access Sensitivity Weights (alpha, beta, gamma)

## Working style
- Make edits in the files directly, do not describe them
- One module at a time, confirm it runs before moving to the next
- Every module needs a runnable self test under if __name__ == "__main__"
- Every module needs docstrings, since they feed the paper methodology
- Windows notes: use venv\Scripts\activate not source, use use_reloader=False
  with Flask, check ports with netstat before starting
- Chain: Anvil on 127.0.0.1:8545, chain id 31337. Override the endpoint with
  the BLOCKMEDCHAIN_RPC environment variable, do not hardcode it. After
  starting a fresh chain run truffle migrate --reset, since the artifacts
  keep stale addresses from every earlier chain

## Output preferences
No em dashes. No emojis. Concise. Point form. Simple vocabulary.

## Deployment

Live at https://blockmedchain-cit.fly.dev

- Fly.io app `blockmedchain-cit`, region `sin` (Singapore). `bom` is deprecated
  and refuses new resources.
- Volume `blockmedchain_data`, 1 GB, mounted at `/data`. Everything mutable
  lives there: encrypted records, RSA keys, patient logins, contract addresses
  and the chain itself. Without it, data dies with the container.
- Cold by design: suspends when idle, wakes on request, roughly $0.30/month.
  Before a demo run `fly machine start` and load the URL once, or the first
  visitor waits for a cold boot.
- Deploy with `flyctl deploy --remote-only`. The remote build means Docker
  Desktop does not need to be running locally.
- Never run `fly launch`. It rewrites fly.toml and would discard the volume
  mount, the cold-start settings and the health check grace period.

## Things that will bite you

- **`truffle migrate` is broken on Node 24** (`uws_win32_x64_137.node` has no
  build for that ABI). Use `python deploy_contracts.py`, which deploys from the
  compiled bytecode with web3.py. `truffle compile` still works and is still
  what produces the artifacts, deliberately: its solc settings produced the gas
  figures verify_paper.py asserts.
- **Chain resets wipe on-chain state.** The entrypoint sets aside a corrupt
  anvil state file and starts fresh rather than crash-looping. Off-chain
  records, RSA keys and patient logins survive on the volume, but registry
  entries do not, so affected patients need re-registering.
- **A patient wallet is assigned at registration** and consent must be signed
  by exactly that address. Never take it from a request parameter.
- **UI role gating is convenience, not enforcement.** Every endpoint checks the
  role server-side and the contracts check `msg.sender`.
- Browser-pane screenshots are unreliable in this environment. Verify pages by
  reading the DOM instead.

## Verification before any commit

    python verify_paper.py          # 49 assertions, must stay at 49/49
    python <module>.py              # every module has a self test

## Open work

1. Convert `paper/draft_v2.md` into the IEEE template, insert the nine figures
   from `results/figures/`, compress the abstract to about 200 words.
2. Update Limitations and Security Analysis. Consent is now enforced and the
   anchor head is now published, so both sections understate the system.
3. Private key custody. The server generates and holds every patient key, so it
   can decrypt anything. This contradicts the paper's own threat model and is
   the largest remaining gap. A design change, probably Future Work.
4. Remove inline `onclick` handlers so CSP can drop `'unsafe-inline'` for
   scripts. Highest-value hardening left.
5. Consent is per provider, not per record. Granting one clinician exposes every
   record. Needs a contract change; Future Work.
