# BlockMedChain

A blockchain-based secure health records management system that combines **AHE-DHA encryption** (Adaptive Hybrid Encryption with Dynamic Hash Anchoring) with **Ethereum smart contracts** to give patients full control over their electronic health records.

---

## Problem

Traditional EHR systems store sensitive medical data in centralized databases controlled by hospitals and insurers. Patients have little visibility into who accesses their records, data breaches expose millions of records annually, and interoperability between providers remains poor.

## Solution

BlockMedChain decentralizes health record management by:

- **Encrypting** records off-chain using a multi-layered AHE-DHA scheme (AES-256-GCM + RSA-2048 + SHA-256 hash chains)
- **Anchoring** tamper-proof hashes on an Ethereum blockchain
- **Granting patients** direct control over who can access their data
- **Providing** a full audit trail of every access and modification event

---

## Architecture

```
Patient / Provider (Browser)
        |
   Flask REST API (port 5555)
        |
   +---------+-----------+
   |                     |
AHE-DHA Encryption   Web3.py
   |                     |
Off-chain Storage    Ethereum (Anvil)
(encrypted JSON)     Smart Contracts
```

### Core Components

| Component | Description |
|---|---|
| **AHE-DHA Encryption** (`ahe_dha/`) | Adaptive hybrid encryption with sensitivity-based key sizing, AES-256-GCM session keys, RSA-2048 key wrapping, and time-chained SHA-256 hash anchors |
| **Smart Contracts** (`contracts/`) | Three Solidity contracts — PatientRegistry, EHRStorage, and AccessControl — deployed via Truffle |
| **Off-chain Storage** (`offchain_storage.py`) | Encrypted health records stored as JSON files; only the SHA-256 hash lives on-chain |
| **Flask API** (`app.py`) | REST endpoints for registration, upload, retrieval, access control, and audit |
| **Frontend Dashboard** (`templates/`, `static/`) | Multi-page Jinja2 app with patient, provider, and audit views |

---

## Features

### Patient Registration
Register patients on the blockchain with a wallet address. RSA key pairs are automatically generated for encryption/decryption.

### Encrypt and Upload Records
Health records are encrypted using AHE-DHA before being stored off-chain. The encryption adapts based on data sensitivity scoring (alpha=0.4, beta=0.35, gamma=0.25 weighting). A SHA-256 hash of the encrypted data is anchored on-chain for integrity verification.

### Retrieve and Decrypt Records
Providers with granted access can retrieve records. The system verifies the on-chain hash against the off-chain data before decrypting, ensuring tamper detection.

### Access Control
Patients grant or revoke access to specific providers directly through the smart contract. No intermediary or admin can override patient decisions.

### Audit Trail
Every registration, upload, access grant, and revocation is logged as an on-chain event. The audit view presents a complete, immutable timeline for any patient.

---

## AHE-DHA Encryption Details

**Adaptive Hybrid Encryption with Dynamic Hash Anchoring** is a multi-layered scheme:

1. **Sensitivity Scoring** — Each record is scored based on data type, content, and context to determine encryption parameters
2. **AES-256-GCM** — Symmetric session key encrypts the record payload (fast, authenticated encryption)
3. **RSA-2048 Key Wrapping** — The AES session key is encrypted with the patient's RSA public key (only the patient's private key can unwrap it)
4. **SHA-256 Hash Chains** — Each record's hash is chained to the previous, creating a time-ordered integrity chain that detects tampering or reordering
5. **Access Sensitivity Weights** — Access decisions factor in requester role, data sensitivity, and context using configurable weights

---

## Tech Stack

| Layer | Technology |
|---|---|
| Blockchain | Ethereum (Anvil local), Solidity 0.8.21 |
| Smart Contract Framework | Truffle |
| Backend | Python, Flask, Web3.py |
| Encryption | PyCryptodome (AES-256-GCM, RSA-2048, SHA-256) |
| Frontend | HTML/CSS/JS, Jinja2 templates |
| Fonts | Fraunces (headings), DM Sans (body), Azeret Mono (data) |

---

## Project Structure

```
BlockMedChain/
├── ahe_dha/                # AHE-DHA encryption package (4 parameters)
├── auth.py                 # Sandbox identity, session, role gating
├── serve.py                # Shipped entry point (waitress)
├── run_sandbox.ps1         # Chain + contracts + app launcher
├── offchain_storage.py     # Off-chain encrypted file storage
├── app.py                  # Flask REST API
├── contracts/
│   ├── PatientRegistry.sol # Patient registration contract
│   ├── EHRStorage.sol      # EHR hash storage contract
│   └── AccessControl.sol   # Patient-controlled access contract
├── migrations/
│   └── 1_deploy_contracts.js
├── templates/
│   ├── base.html           # Shared layout with sidebar
│   ├── patient.html        # Registration, upload, access control
│   ├── provider.html       # Record retrieval and decryption
│   └── audit.html          # Audit trail timeline
├── static/
│   ├── style.css           # Full stylesheet with responsive design
│   └── app.js              # Frontend logic and API calls
├── truffle-config.js       # Truffle/Solidity config (EVM: london)
├── keys/                   # Generated RSA key pairs (per patient)
└── offchain_data/          # Encrypted record JSON files
```

---

## Prerequisites

- Python 3.9+
- Node.js 16+
- [Foundry](https://getfoundry.sh/) for `anvil`, the local chain
- Truffle (`npm install -g truffle`) for compiling and migrating

## Setup

Install the Python dependencies once:

```bash
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
```

Then start everything with the launcher:

```bash
.\run_sandbox.ps1
```

It locates `anvil.exe`, starts the chain with a persistent state file,
deploys the contracts only if this chain does not already carry them, and
serves the app on `http://127.0.0.1:5555`.

| Flag | Effect |
|---|---|
| *(none)* | Start the chain and the app, migrating only on first run |
| `-Reset` | Delete `anvil_state.json` and redeploy from a clean chain |
| `-ChainOnly` | Start Anvil and migrate, skip the web app |

### Why the state file matters

Anvil is an in-memory chain. Without `--state`, every restart produces a
fresh chain while `build/contracts/*.json` still holds addresses from the
previous one, so the app loads a contract from an address that holds no
code and fails later with an opaque decode error. `anvil_state.json` keeps
the deployment valid across restarts, which turns `truffle migrate` from a
daily ritual into a first-run step.

If `anvil` is not found, the launcher checks `%USERPROFILE%\.foundry\bin`
first. The persisted user PATH on this machine points at `D:\foundry\bin`,
which holds only `foundryup`, not the binaries. Set `BLOCKMEDCHAIN_ANVIL`
to override the location.

### Manual start

```bash
anvil --host 127.0.0.1 --port 8545 --chain-id 31337 --state anvil_state.json --state-interval 5
```

```bash
npx truffle migrate --reset --network development
```

```bash
python serve.py
```

`serve.py` runs waitress and is the shipped entry point. `python app.py`
still works but starts Werkzeug's development server, which is single
threaded and not meant to be left running.

---

## Hosting it

The demo ships as one Docker container carrying the compiled contracts, the
Anvil binary and the app. A visitor needs a browser. An operator needs Docker.
Nobody installs Foundry, Node or Python.

```bash
docker build -t blockmedchain .
```

```bash
docker run -p 8080:8080 -v blockmedchain_data:/data blockmedchain
```

The volume is not optional. Everything mutable lives at `/data`: the records
entered, the RSA keypairs, the anchor chain, the deployed contract addresses
and the chain itself. Without the mount the container runs and then loses the
lot when it stops. The entrypoint warns when `/data` is not a mount.

### On Fly.io

`fly.toml` is included. Edit `app` and `primary_region`, then:

```bash
fly launch --no-deploy
```

```bash
fly volumes create blockmedchain_data --size 1 --region bom
```

```bash
fly deploy
```

Any Docker host works the same way. Render, Railway and a plain VPS need no
changes to the image, only their own volume and port wiring.

### Do not run more than one instance

The chain runs inside the container and writes to the volume, so two
instances would each run their own Anvil against the same files and corrupt
them. Keep the machine count at one. `fly.toml` is configured that way.

### What changes in hosted mode

`BLOCKMEDCHAIN_HOSTED=1` is set in the image and switches on the behaviour a
public deployment needs:

| Behaviour | Local | Hosted |
|---|---|---|
| Session cookie `Secure` | off | on |
| Proxy headers trusted | no | one hop |
| Synthetic-data banner | hidden | on every page |
| Patient limit | none | 200 |
| Records per patient | none | 50 |
| Total records | none | 2000 |
| Write rate | none | 30/min per caller |
| Read rate | none | 120/min per caller |
| Login rate | none | 10 per 5 min per caller |

Quotas are off locally so the benchmarks are not distorted by them.

### Environment

| Variable | Default | Purpose |
|---|---|---|
| `BLOCKMEDCHAIN_DATA_DIR` | project dir | Root for all mutable state |
| `BLOCKMEDCHAIN_HOSTED` | unset | Enables the hosted behaviour above |
| `BLOCKMEDCHAIN_RPC` | `http://127.0.0.1:8545` | Chain endpoint |
| `BLOCKMEDCHAIN_SECRET_KEY` | generated | Session signing key |
| `BLOCKMEDCHAIN_SANDBOX_PASSWORD` | `sandbox` | Shared demo password |
| `PORT` | 8080 hosted, 5555 local | Listen port |

### Contracts without Node

`deploy_contracts.py` deploys from the compiled bytecode with web3.py and
records the addresses in `<data_dir>/deployed.json`, keyed by chain id. It is
idempotent: a restart against a persisted chain deploys nothing.

Truffle is still what compiles the contracts, deliberately. Its exact solc
settings produced the gas figures the paper reports and `verify_paper.py`
asserts, so switching to a Python solc binding could change the bytecode and
therefore those numbers. Node appears in the Docker build stage and nowhere
in the running image.

---

## Signing in

Every API call is gated by a session, and the role on that session is what
AHE-DHA parameter 4 scores. Sign in from the topbar. All accounts share one
password, `sandbox`, overridable with `BLOCKMEDCHAIN_SANDBOX_PASSWORD`.

| Account | Role | Notes |
|---|---|---|
| `alice` | patient | Owns `patient_001`, so reads of it are granted by data subject right |
| `drjones` | treating_doctor | Clears the threshold on HIGH tier records |
| `drsmith` | doctor | Clears MEDIUM, refused on HIGH without break-glass |
| `nurse_r` | nurse | Refused on HIGH unless a clinical emergency is declared |
| `pharm_k` | pharmacist | Refused on HIGH |
| `res_m` | researcher | Refused on HIGH and MEDIUM, and is under GDPR |
| `admin_t` | admin | Can register patients, cannot read records |

Switching accounts and re-reading the same record is the quickest way to
see parameter 4 working: the decision reports both the request weight and
the threshold the record demanded.

---

## Security scope

This is a **local sandbox** for a research prototype, running on the public
synthetic Kaggle dataset. It contains no real patient data.

What it does enforce:

- Every endpoint requires a session. Role and record ownership are derived
  from that session, never from the request, so a caller cannot assert its
  own identity.
- Consent changes are refused unless the signed-in patient owns the record.
- Writes are role-gated; a researcher cannot upload, a doctor cannot grant
  consent on a patient's behalf.
- Bodies over 2 MB are refused, and internal exceptions are logged rather
  than returned to the caller.
- It binds to loopback and runs with the debugger off.

What it deliberately does not do:

- The server holds every patient RSA private key in `keys/`, so it can
  decrypt anything. A real deployment gives the patient custody.
- Authentication is a shared demo password, not an identity provider.
- Transactions are signed by Anvil's unlocked accounts.
- There is no TLS, because there is no network.

Do not expose this to a network. `serve.py` warns if you change the bind
address, and the warning is meant literally.

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/patient` | Patient dashboard |
| `GET` | `/provider` | Provider dashboard |
| `GET` | `/audit` | Audit trail viewer |
| `POST` | `/login` | Start a session for a sandbox account |
| `POST` | `/logout` | End the session |
| `GET` | `/whoami` | Active identity and available accounts |
| `GET` | `/api/status` | Health check; node detail only once signed in |
| `POST` | `/register` | Register a patient on-chain |
| `POST` | `/upload` | Encrypt and upload a health record |
| `GET` | `/retrieve/<patient_id>/<record_id>` | Retrieve and decrypt a record |
| `POST` | `/grant-access` | Grant a provider access to patient records |
| `POST` | `/revoke-access` | Revoke provider access |
| `GET` | `/audit/<patient_id>` | Get full audit trail for a patient |

---

## Team

Department of Information Science and Engineering, Cambridge Institute of
Technology, Bengaluru.

| Contributor | USN | Contact |
|---|---|---|
| D. Sharan Tej | 1CD23IS150 | Sharantej77@gmail.com |
| Anirudh Kottakota | 1CD23IS012 | kkanirudh05@gmail.com |
| S. Shreyas | 1CD23IS132 | shreyass093@gmail.com |

Under the guidance of Prof. M. Shivakumar.

New to the repository? See [CONTRIBUTING.md](CONTRIBUTING.md) for how to get
your first change merged and have it counted against your name.

---

## License

This project was built for academic and research purposes.
