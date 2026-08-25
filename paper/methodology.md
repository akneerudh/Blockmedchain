# Methodology

## 1. Overview

BlockMedChain stores electronic health records off-chain in encrypted form and
anchors their integrity on-chain. The contribution is the encryption scheme
that sits between the two: **Adaptive Hybrid Encryption with Dynamic Hash
Anchoring (AHE-DHA)**.

Conventional hybrid encryption applies one cipher suite to every record. That
is simultaneously wasteful and unsafe: an administrative stub carrying only a
room number receives the same protection as an oncology record, and the cost
of protecting the oncology record is paid on every write regardless.

AHE-DHA makes four things adaptive rather than fixed:

| Parameter | Name | What it adapts |
|---|---|---|
| 1 | Data Sensitivity Score (SS) | Cipher strength per record |
| 2 | Session-Based Symmetric Keys (Ks) | Key derivation and RSA cost |
| 3 | Time-Chained Hash Anchors (THA) | On-chain anchoring frequency |
| 4 | Access Sensitivity Weights | Read authorisation threshold |

Parameter 1 produces a scalar that the other three consume. Parameters 2 and 3
use it to choose cipher strength and anchoring frequency on the write path;
parameter 4 uses it to set the authorisation bar on the read path.

## 2. Parameter 1: Data Sensitivity Score

Each record receives a score in [0, 1] from four weighted components:

```
SS = 0.40·F + 0.30·C + 0.20·R + 0.10·V
```

**F, field score.** The sum of the weights of the fields actually present,
normalised by the sum of all field weights. Fifteen dataset columns carry
weights from 1.00 (Name) down to 0.15 (Room Number), totalling 8.10. F
therefore measures re-identifiability: a sparse record scores low regardless of
what it contains.

**C, condition score.** Disclosure harm of the diagnosis. Cancer 1.00, diabetes
0.70, obesity 0.65, hypertension 0.60, asthma 0.45, arthritis 0.40. A condition
present but unrecognised scores 0.60 rather than 0, so an unseen diagnosis is
never treated as harmless. A missing condition scores 0.

**R, result score.** Abnormal 1.00, inconclusive 0.60, normal 0.20. An abnormal
finding implies an active condition and is therefore more sensitive than a
normal one. Unrecognised results score 0.50; missing scores 0.

**V, vulnerability score.** Derived from age. Under 18 scores 1.00, 75 and over
0.80, 60 to 74 0.60, otherwise 0.30. A missing or unparseable age scores 0.50,
between the adult and elderly bands, so an unknown age is neither penalised nor
waved through.

The component weights place field content highest because re-identifiability is
the primary disclosure risk in an EHR corpus; condition and result refine
clinical harm; vulnerability modifies rather than drives.

**Missing data.** A field counts as present only if it is not null and, after
stripping and lowercasing, is not one of `""`, `nan`, `none`, `null`, `na`.
This single rule absorbs pandas NaN, empty CSV cells and string placeholders.

### Tier assignment

| Tier | Score | Cipher | Key wrap | Anchor interval |
|---|---|---|---|---|
| LOW (1) | SS < 0.35 | AES-128-GCM | RSA-2048-OAEP | every 10 records |
| MEDIUM (2) | 0.35 ≤ SS < 0.65 | AES-256-GCM | RSA-2048-OAEP | every 5 records |
| HIGH (3) | SS ≥ 0.65 | AES-256-GCM | RSA-4096-OAEP | every record |

## 3. Parameter 2: Session-Based Symmetric Keys

The naive hybrid construction generates a random AES key per record and wraps
each under the recipient's RSA public key. For N records this costs N RSA
operations on write, N stored wrapped keys, and — critically — N RSA *private
key* operations on read, which are roughly two orders of magnitude more
expensive than public-key operations.

AHE-DHA instead establishes a session. One 32-byte secret and 16-byte salt are
RSA-wrapped exactly once. Every record key is then derived with HKDF-SHA256:

```
K_record = HKDF-SHA256(secret, salt, info = AHE-DHA|v1|ks|sid|rid|tier|bits)
```

The derived key width is taken from the tier: LOW yields 128 bits, MEDIUM and
HIGH yield 256. No record key is stored; keys are recomputed on demand.

**Binding.** Two independent mechanisms prevent a ciphertext being
reinterpreted under a different identity. The HKDF `info` string commits to
session id, record id, tier and key width, so changing any of them derives a
different key. Separately, the AES-GCM additional authenticated data commits to
session id, record id and tier, so the tag check fails even if the key were
somehow correct.

**Rotation.** A session expires on a wall-clock TTL (default 900 s) or a record
cap (default 1000), whichever comes first. An expired session refuses to issue
new keys but still permits decryption, since refusing there would orphan
legitimately written data.

## 4. Parameter 3: Time-Chained Hash Anchors

Each write produces an anchor committing to the anchor before it:

```
H(i) = SHA256( H(i-1) ‖ ciphertext_hash ‖ timestamp ‖ patient_id )
H(-1) = 32 zero bytes
```

Inputs concatenate as raw bytes; timestamp and patient id are UTF-8 encoded;
`ciphertext_hash` is the SHA-256 digest of the stored ciphertext.

Because each anchor commits to the entire history behind it, altering one
stored record invalidates every anchor after it. A single on-chain head value
therefore attests to the integrity of the whole sequence, so anchoring costs one
transaction per interval rather than one per record. How often the head is
published is set by the tier policy: HIGH every record, MEDIUM every fifth, LOW
every tenth.

Verification recomputes the chain from genesis and reports the index of the
first broken link rather than a bare boolean, localising the damage. It detects
an altered ciphertext hash, timestamp, patient id, stored anchor, stored
previous anchor, or an out-of-sequence index.

## 5. Parameter 4: Access Sensitivity Weights

A read request is scored independently of the record:

```
W = α·R + β·P + γ·C          α = 0.50, β = 0.30, γ = 0.20
```

where R is role trust (treating doctor 0.90, doctor 0.75, nurse 0.60,
pharmacist 0.50, researcher 0.30, admin 0.25, patient 0.20, unknown 0.10), P is purpose
fit (treatment 1.00, emergency 0.95, diagnosis 0.90, billing 0.50, audit 0.45,
research 0.35, unstated 0.20), and C is regulation allowance (HIPAA 0.55, DPDP
0.50, GDPR 0.45, none 0.70). The weights sum to 1, so W lies in [0, 1].

The record sets the bar it demands:

```
T(SS) = 0.30 + 0.45·SS
```

Access is granted when W ≥ T(SS), so T ranges from 0.30 at SS = 0 to 0.75 at
SS = 1.

**Why the threshold moves rather than the weight.** An earlier prototype folded
(1 − SS) into W itself. Separating them means W is independent of any record and
can be computed once per requester and reused across a decision matrix, and a
denial reports two interpretable numbers rather than one blended score.

**Two rules sit outside the arithmetic.** A patient reading their own record is
always granted, since data subject access is a right under both HIPAA and GDPR
rather than a score to clear. A clinical role in a declared emergency receives
break-glass access even when W falls short, and the grant is flagged in the
decision so the audit trail records that an override was used. Non-clinical
roles receive no override.

**Role trust scores the role alone, with no ownership implied.** Because the
data subject right above is absolute and separate, a patient reading their own
chart never consults the role table. The table value for *patient* therefore
describes only a patient requesting a record that is not theirs, which is why
it sits at 0.20, below admin and above an unrecognised role. An earlier
revision set it to 1.00 on the reading that a patient is the most trusted
reader of their own data; because ownership was already handled elsewhere, that
value applied solely to third-party requests and let any patient clear every
threshold in the range (W = 0.91 against a maximum T of 0.75). No result in
Section 7 of the results is affected, as no patient profile appears in the
decision matrix.

## 6. Experimental setup

### Dataset

The Kaggle healthcare dataset (`prasad22/healthcare-dataset`), 55,500 records
across 15 columns: Name, Age, Gender, Blood Type, Medical Condition, Date of
Admission, Doctor, Hospital, Insurance Provider, Billing Amount, Room Number,
Admission Type, Discharge Date, Medication, Test Results.

**A property of this corpus that materially affects the results: every record
has all 15 fields populated.** Section 2 of the results quantifies the
consequence.

### Platform

| | |
|---|---|
| CPU | Intel Core i5-1240P, 12 cores / 16 threads, 1.70 GHz base |
| Memory | 15.7 GB |
| OS | Windows 11 Home 10.0.26200 |
| Python | 3.14.4 |
| cryptography | 46.0.7 |
| web3.py | 7.15.0 |
| Chain | Anvil 1.7.1, chain id 31337, 127.0.0.1:8545 |
| Contracts | Solidity 0.8.21, deployed with Truffle 5.11.5 |

RSA-2048 is used throughout the cost benchmarks so that the session and
per-record paths are compared on identical key sizes.

### Measurement procedure

Scoring covers the full corpus. Timing runs use a 3,000-record sample by
default. Encryption throughput is measured with a session configured for an
effectively unbounded record cap, so that rotation cost is excluded and measured
separately.

Gas is measured against a live Anvil instance by driving each state-changing
contract function, with `uploadRecord` driven by real AHE-DHA envelopes rather
than synthetic payloads.

**Two controls applied to the gas measurements.** The first upload for a patient
pays roughly 34,000 gas extra to grow their record array from an empty state.
Uploading each tier as a contiguous block would place that entire premium on
whichever tier ran first and present it as a tier effect. The benchmark
therefore performs one unrecorded warm-up write and interleaves tiers round
robin, so that any residual positional drift distributes evenly rather than
biasing a single tier.

### Reproduction

```
python bench_crypto.py          # offline, no chain required
python bench_gas.py             # requires anvil + truffle migrate
python plot_results.py          # renders figures from the CSVs
```

All figures derive from CSVs in `results/`; no figure is drawn from a number
typed by hand.
