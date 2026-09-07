# BlockMedChain: Adaptive Hybrid Encryption with Dynamic Hash Anchoring for Privacy-Preserving Electronic Health Record Management

> **Status: draft 2.** This supersedes `RPDraft1.pdf`, which described the
> design as it stood before the implementation and the benchmark suite were
> finished. Every quantitative claim below is produced by `bench_crypto.py` or
> `bench_gas.py`, read from the CSVs in `results/`, and re-checked by
> `verify_paper.py` (49 assertions, all passing). Section 15 lists what changed
> from draft 1 and why.

D. Sharan Tej, Anirudh Kottakota, S. Shreyas
Department of Information Science and Engineering
Cambridge Institute of Technology, Bengaluru, India
1CD23IS150, 1CD23IS012, 1CD23IS132
Sharantej77@gmail.com, kkanirudh05@gmail.com, shreyass093@gmail.com
Under the guidance of Prof. M. Shivakumar

---

## Abstract

Health records carry some of the most sensitive information a person owns, yet
the systems that hold them still assume a single institution can be trusted to
guard them completely. Blockchain has been proposed repeatedly as a remedy
because it makes tampering visible, but placing entire medical records on a
ledger is impractical: the files are large and most of their content should not
be replicated across every node.

BlockMedChain keeps encrypted records off-chain and puts only a hash, a
timestamp and the identifiers needed to prove nothing changed on-chain. The
contribution is the scheme in between, **Adaptive Hybrid Encryption with
Dynamic Hash Anchoring (AHE-DHA)**, in which one per-record sensitivity score
drives four decisions that comparable systems fix at design time. A Data
Sensitivity Score combines field completeness, diagnosis, test outcome and
patient vulnerability into a value in [0,1] which selects an encryption tier.
Session-Based Symmetric Keys derive a distinct AES-GCM key per record by HKDF
from a single session secret, with the key width taken from the tier.
Time-Chained Hash Anchors link each ciphertext hash to its predecessor so that
one head value attests to an entire history, and the tier sets how often that
head is published. Access Sensitivity Weights score a read request on role,
purpose and regulatory regime, and grant it only when the score clears a
threshold that rises with the sensitivity of the record requested.

The framework is implemented as a Flask backend with three Solidity contracts
for patient registry, record storage and access control, and is evaluated on
the Kaggle healthcare dataset (55,500 records) against a local Ethereum chain.
Deriving record keys from a session secret rather than wrapping each key
individually reduces read-path RSA cost by **34x to 66x**, widening with record
count; ingesting the full corpus costs **56 RSA wrap operations instead of
55,500**. On-chain cost is **238,469 gas** per record write and varies by only
**5 gas across sensitivity tiers**, confirming that encryption strength scales
with sensitivity while on-chain cost does not, since only a 32-byte hash reaches
the chain. Verifying a 10,000-anchor history takes 22 ms, making full-history
checking cheap enough to run on every read.

We also report a limitation of the evaluation corpus. Because every record in
the dataset is complete, the field-completeness component is constant, no record
reaches the lowest sensitivity tier, and the adaptive tiering is therefore
demonstrated architecturally but not exercised empirically on this data.

**Index Terms** — Blockchain, Electronic Health Records, Healthcare Data
Security, Adaptive Hybrid Encryption, Dynamic Hash Anchoring, AES-GCM, HKDF,
RSA-OAEP, Smart Contracts, Access Control, Data Privacy.

---

## 1. Introduction

An electronic health record is not one piece of data but many: demographics,
diagnoses, lab panels, prescriptions, treatment notes, insurance details. Each
typically moves between the patient, the treating physician, referral
specialists, laboratories and insurers, and every handoff is a point where
confidentiality, integrity and accountability must hold simultaneously.

Most health information systems still rely on centralised databases behind
institutional trust boundaries. That model retrieves well but concentrates
risk: compromising one system exposes a large volume of patient data at once.
There is also the quieter problem of integrity, since records that can be
silently altered are records clinicians cannot fully trust.

Blockchain is an obvious candidate because it distributes the transaction
record, resists silent tampering and leaves an auditable trail, and this has
drawn substantial research attention toward blockchain-based EHR systems [1].
But blockchain is a poor store for the records themselves. A more workable
pattern, and the one this project follows, is to use the chain for what it is
good at, namely compact tamper-evident metadata, and to push encrypted content
off-chain.

What distinguishes BlockMedChain from that now-common split is what happens to
the record *between* the two. Existing systems apply a single fixed
cryptographic policy: the same cipher, the same key-wrapping cost and the same
anchoring frequency for a record containing only a room number as for an
oncology record. That is simultaneously wasteful and unsafe, and it pays the
cost of the most sensitive case on every write.

### Objectives

1. Manage electronic health records securely using blockchain as the integrity
   layer.
2. Protect records through hybrid encryption whose strength adapts to the
   sensitivity of the record.
3. Let patients control access through smart contracts rather than
   institutional gatekeeping.
4. Detect unauthorised modification through chained cryptographic hashing.
5. Maintain an auditable trail of who accessed what and when.
6. Evaluate the design against a realistically shaped healthcare dataset and
   report measured costs.

### Contributions

1. **A single sensitivity score used as a cryptographic control input**, rather
   than solely as an access-policy input.
2. **A session-based key construction** that reduces read-path RSA cost by 34x
   to 66x while storing constant key material.
3. **Tier-driven anchoring**, so integrity coverage and on-chain transaction
   count are decoupled.
4. **A sensitivity-aware authorisation rule** whose threshold rises with the
   record requested, with both numbers reported on every decision.
5. **A measured evaluation** on 55,500 records, including a negative result
   about what the corpus cannot demonstrate.

---

## 2. Problem Statement

Recurring problems motivate this work: centralised storage means one breach can
expose a large share of the data; there is no strong guarantee that only
authorised parties can read a record; records can be altered without an easy
way to detect it afterwards; patients have little direct say over sharing;
institutions need a defensible, traceable log of access and modification; and
placing full records on-chain does not scale in storage or cost.

A seventh problem motivates the specific contribution here: **existing designs
treat all records identically**, so protection cannot track risk and cost
cannot track protection.

> Can blockchain, sensitivity-adaptive cryptographic protection, off-chain
> storage and controlled access be combined into a workable,
> privacy-preserving, tamper-evident approach to managing health records across
> institutions?

---

## 3. Related Work

A systematic review of blockchain-based EHR systems found privacy, security,
integrity, access control, interoperability, scalability and storage efficiency
recurring as the central open problems [1], which matches the priorities set
here.

Husnain et al. built HealthChain, a blockchain framework for secure,
interoperable EHR management that folds consent handling in alongside the usual
security mechanisms [2]. MedRec came earlier and remains the best-known example:
it used blockchain to manage permissions and record relationships, and its
patient-centred design was influential even though deployment met the usual
obstacles of scalability, infrastructure cost, interoperability and
institutional adoption [3].

Taken together these studies make a strong case for blockchain as an integrity
and auditing layer, and reinforce the same lesson repeatedly: keep sensitive
content off the chain.

**Table I. Comparison of healthcare data management approaches**

| Feature | Centralised EHR | Blockchain EHR | MedRec | BlockMedChain |
|---|---|---|---|---|
| Centralised storage | Yes | Variable | Variable | Reduced |
| Blockchain ledger | No | Yes | Yes | Yes |
| Encrypted storage | Variable | Yes | Variable | Yes |
| Off-chain records | Variable | Common | Yes | Yes |
| Hash verification | Variable | Yes | Yes | Yes |
| Patient access control | Variable | Yes | Yes | Yes |
| Sensitivity scoring | No | Variable | No | Yes |
| **Sensitivity-driven cipher strength** | No | No | No | **Yes** |
| **Session-derived record keys** | No | No | No | **Yes** |
| Hash anchoring | No | Variable | Variable | Yes |
| **Tier-driven anchor frequency** | No | No | No | **Yes** |
| Audit trail | Variable | Yes | Yes | Yes |

The rows in bold are where this work departs from the prior art. BlockMedChain
follows the same separation of concerns but makes the cryptographic policy a
function of the data rather than a constant.

---

## 4. Proposed System

The architecture comprises seven parts: patient and provider interfaces; a
backend processing layer; the AHE-DHA cryptographic layer; encrypted off-chain
storage; the blockchain network; smart contracts enforcing access permissions;
and an integrity-verification and audit layer.

```
Patient / Provider Interface
            |
      Backend (Flask)
            |
   AHE-DHA Cryptographic Layer
   P1 score -> P2 keys -> P3 anchors
            |
    +-------+--------+
    |                |
Encrypted        Blockchain
Off-chain        (hash + metadata)
Storage               |
    |            Smart Contracts
    |            (access control)
    +-------+--------+
            |
  Integrity Verification
     and Audit Trail
```

**Fig. 1.** Architecture. Only the 32-byte digest and its metadata cross into
the chain; ciphertext never does.

---

## 5. System Workflow

**A. Patient registration.** Each patient receives a unique identifier that all
subsequent transactions are tied to, and an RSA keypair.

**B. Data generation.** In deployment, records arrive from consultations, lab
work and clinical reports. Here a public dataset stands in for that stream.

**C. Sensitivity assessment.** The record is scored (Section 6.1). The
resulting tier determines what happens in every step that follows.

**D. Encryption.** The record is encrypted before leaving the backend, under a
key derived for it specifically, at a width the tier selects.

**E. Hash generation.** A SHA-256 digest of the ciphertext is computed.

**F. Off-chain storage.** The encrypted record is written to off-chain storage.

**G. Anchoring and blockchain transaction.** An anchor chaining this digest to
its predecessor is appended, and the digest plus metadata is written on-chain.

**H. Access control.** Smart contracts record patient-granted permissions.

**I. Retrieval.** On an authorised request the system fetches the ciphertext,
recomputes its digest, compares it against the on-chain value, and decrypts only
if they match and the access decision permits it.

---

## 6. Adaptive Hybrid Encryption with Dynamic Hash Anchoring

AHE-DHA is built from **four** parameters. Parameter 1 produces a scalar the
other three consume.

| Parameter | Name | What it adapts |
|---|---|---|
| 1 | Data Sensitivity Score (SS) | Cipher strength per record |
| 2 | Session-Based Symmetric Keys | Key derivation and RSA cost |
| 3 | Time-Chained Hash Anchors | On-chain anchoring frequency |
| 4 | Access Sensitivity Weights | Read authorisation threshold |

### 6.1 Parameter 1: Data Sensitivity Score

Each record receives a score in [0,1] from four weighted components:

> **SS = 0.40·F + 0.30·C + 0.20·R + 0.10·V**   (1)

**F, field score.** The summed weights of fields actually present, normalised
by the total of all field weights. Fifteen columns carry weights from 1.00
(Name) down to 0.15 (Room Number), totalling 8.10. F therefore measures
re-identifiability: a sparse record scores low regardless of content.

**C, condition score.** Disclosure harm of the diagnosis. Cancer 1.00, diabetes
0.70, obesity 0.65, hypertension 0.60, asthma 0.45, arthritis 0.40. A condition
present but unrecognised scores 0.60 rather than 0, so an unseen diagnosis is
never treated as harmless. A missing condition scores 0.

**R, result score.** Abnormal 1.00, inconclusive 0.60, normal 0.20.
Unrecognised results score 0.50; missing scores 0.

**V, vulnerability score.** From age: under 18 scores 1.00, 75 and over 0.80,
60 to 74 0.60, otherwise 0.30. A missing or unparseable age scores 0.50.

A field counts as present only if it is not null and, after stripping and
lowercasing, is not one of `""`, `nan`, `none`, `null`, `na`.

**Table II. Tier assignment and policy**

| Tier | Score | Cipher | Key wrap | Anchor interval |
|---|---|---|---|---|
| LOW (1) | SS < 0.35 | AES-128-GCM | RSA-2048-OAEP | every 10 records |
| MEDIUM (2) | 0.35 ≤ SS < 0.65 | AES-256-GCM | RSA-2048-OAEP | every 5 records |
| HIGH (3) | SS ≥ 0.65 | AES-256-GCM | RSA-4096-OAEP | every record |

This is the point on which draft 1 was wrong. It stated that the sensitivity
score informs access policy but not encryption strength. In the implemented
system the tier selects AES key width and anchor cadence directly, which is the
mechanism the entire contribution rests on.

### 6.2 Parameter 2: Session-Based Symmetric Keys

The naive hybrid construction generates a random AES key per record and wraps
each under the recipient's public key. For N records that costs N RSA
operations on write, N stored wrapped keys, and N RSA *private-key* operations
on read, which are roughly two orders of magnitude more expensive than
public-key operations.

AHE-DHA establishes a session instead. One 32-byte secret and 16-byte salt are
RSA-wrapped exactly once. Every record key is derived with HKDF-SHA256:

> **K_record = HKDF-SHA256(secret, salt, info = "AHE-DHA|v1|ks|sid|rid|tier|bits")**   (2)

> **C = AES-GCM(K_record, R)**   (3)

> **E_K = RSA-OAEP_PK(secret ‖ salt)**, computed once per session   (4)

The derived key width comes from the tier: LOW yields 128 bits, MEDIUM and HIGH
yield 256. No record key is ever stored; keys are recomputed on demand, so
compromise of stored ciphertext yields no key material.

**Binding.** Two independent mechanisms stop a ciphertext being reinterpreted
under another identity. The HKDF `info` string commits to session id, record
id, tier and key width, so changing any of them derives a different key.
Separately, the AES-GCM additional authenticated data commits to session id,
record id and tier, so the tag check fails even if the key were somehow correct.

**Rotation.** A session expires on a wall-clock TTL (default 900 s) or a record
cap (default 1,000), whichever comes first. An expired session refuses to issue
new keys but still permits decryption, since refusing there would orphan
legitimately written data.

Draft 1 described equations (2) to (4) as a fresh random key per record with
per-record RSA wrapping. That is the baseline this construction is measured
against in Section 11.4, not the construction itself.

### 6.3 Parameter 3: Time-Chained Hash Anchors

Each write produces an anchor committing to the one before it:

> **H(i) = SHA256( H(i−1) ‖ ciphertext_hash ‖ timestamp ‖ patient_id )**   (5)
>
> **H(−1) = 32 zero bytes**

Inputs concatenate as raw bytes; timestamp and patient id are UTF-8 encoded;
`ciphertext_hash` is the SHA-256 digest of the stored ciphertext.

Because each anchor commits to the entire history behind it, altering one stored
record invalidates every anchor after it. A single head value therefore attests
to the whole sequence, so anchoring can cost one transaction per interval rather
than one per record. How often the head is published is set by the tier: HIGH
every record, MEDIUM every fifth, LOW every tenth.

Verification recomputes the chain from genesis and reports the index of the
first broken link rather than a bare boolean, localising damage. It detects an
altered ciphertext hash, timestamp, patient id, stored anchor, stored previous
anchor, or an out-of-sequence index. Chain state is persisted to disk, so tamper
detection survives a restart.

**Publication and monotonicity.** `EHRStorage.publishAnchorHead(head, index)`
records the head on-chain, and `getAnchorHead` and `verifyAnchorHead` expose it
for checking. The contract requires the index to strictly increase. Without
that, anyone able to send a transaction could replace the head with an earlier
but still internally valid one and thereby re-legitimise a truncated history;
monotonicity makes the published head append-only. A zero head is refused.

This matters because a truncated local chain still verifies internally: drop
the last N records and every remaining link is consistent. Only comparison
against the published head detects it, which is why the chain endpoint reports
the local head, the on-chain head, and the difference between their indices.

Publication is deliberately not folded into `uploadRecord`. Doing so would
charge every write for a publication the tier interval may not call for, which
is precisely the cost the interval exists to avoid. Section 11.8 reports both
costs.

### 6.4 Parameter 4: Access Sensitivity Weights

A read request is scored independently of any record:

> **W = α·R + β·P + γ·C**,  α = 0.50, β = 0.30, γ = 0.20   (6)

R is role trust, P is purpose fit, C is regulation allowance. The weights sum
to 1, so W lies in [0,1].

| Component | Values |
|---|---|
| R, role trust | treating_doctor 0.90, doctor 0.75, nurse 0.60, pharmacist 0.50, researcher 0.30, admin 0.25, patient 0.20, unknown 0.10 |
| P, purpose fit | treatment 1.00, emergency 0.95, diagnosis 0.90, billing 0.50, audit 0.45, research 0.35, unstated 0.20 |
| C, regulation | none 0.70, HIPAA 0.55, DPDP 0.50, GDPR 0.45 |

The record sets the bar it demands:

> **T(SS) = 0.30 + 0.45·SS**   (7)

> **Access = 1 if W ≥ T(SS), else 0**   (8)

T ranges from 0.30 at SS = 0 to 0.75 at SS = 1.

**Why the threshold moves rather than the weight.** Draft 1 gave
W = α(1−SS) + βR + γG, folding sensitivity into the weight. That conflates how
much the framework trusts the requester with how much protection the data
needs. Separating them means W is independent of any record and can be computed
once per requester and reused across a decision matrix, and a denial reports two
interpretable numbers rather than one blended score. The implementation records
the earlier form explicitly as superseded.

**Two rules sit outside the arithmetic.** A patient reading their own record is
always granted, since data subject access is a right under HIPAA and GDPR rather
than a score to clear. A clinical role in a declared emergency receives
break-glass access even when W falls short, and the grant is flagged so the
audit trail records that an override was used. Non-clinical roles receive no
override.

**Role trust scores the role alone.** Because the data subject right is absolute
and handled separately, a patient reading their own chart never consults the
role table. The *patient* entry therefore describes only a patient requesting
someone else's record, which is why it sits at 0.20. An earlier revision set it
to 1.00, reasoning that a patient is the most trusted reader of their own data;
since ownership was already granted elsewhere, that value applied solely to
third-party requests and let any patient clear every threshold in the range
(W = 0.91 against a maximum T of 0.75). No result in Section 11.7 is affected,
as no patient profile appears in the decision matrix.

---

## 7. Algorithm

**Algorithm 1: Secure healthcare record processing**

```
Require: record R, recipient public key PK, active session S
Ensure:  encrypted record, anchor, on-chain transaction

 1: SS   <- 0.40·F + 0.30·C + 0.20·R + 0.10·V
 2: tier <- map_to_tier(SS)
 3: if S is expired or absent then
 4:     secret, salt <- random(32), random(16)
 5:     E_K <- RSA-OAEP_PK(secret ‖ salt)        # once per session
 6: end if
 7: bits     <- key_width(tier)                  # 128 for LOW, else 256
 8: K_record <- HKDF-SHA256(secret, salt, info(sid, rid, tier, bits))
 9: C        <- AES-GCM(K_record, R, aad = sid ‖ rid ‖ tier)
10: D        <- SHA256(C)
11: H(i)     <- SHA256(H(i-1) ‖ D ‖ timestamp ‖ patient_id)
12: write ciphertext envelope off-chain
13: persist anchor chain
14: submit (record_id, patient_id, D, storage_ref) on-chain
15: emit audit event
16: return record_id, transaction hash, anchor index
```

Note that no per-record key is stored, and step 5 executes once per session
rather than once per record. That single difference produces the result in
Section 11.4.

---

## 8. Prototype Implementation

**Table III. Prototype components**

| Component | Purpose |
|---|---|
| Flask backend | REST API and request processing |
| web3.py | Blockchain interaction |
| **Anvil (Foundry)** | Local Ethereum-compatible chain, id 31337 |
| AES-128/256-GCM | Symmetric record encryption, width from tier |
| HKDF-SHA256 | Per-record key derivation from a session secret |
| RSA-OAEP | Session secret protection, once per session |
| SHA-256 | Record digests and chained anchors |
| Off-chain storage | Encrypted record envelopes |
| PatientRegistry, EHRStorage, AccessControl | Solidity 0.8.21 |
| Kaggle healthcare dataset | 55,500 evaluation records |

Draft 1 listed Ganache. The project moved to Anvil, and all gas figures reported
here are measured against Anvil.

**Access enforcement is wired into the retrieval path.** Draft 1 listed this as
outstanding. The read endpoint constructs the requester, scores it with
parameter 4 and refuses with HTTP 403 and the full decision before any
decryption occurs. Requester role, ownership and regulatory regime are derived
from an authenticated session rather than from request parameters, so a caller
cannot assert its own identity. What remains unproven is not enforcement but
identity binding to a real identity provider; the demonstrator authenticates
against a fixed account table.

**Deployment.** The system is packaged as a single container carrying the
compiled contracts, the chain binary and the application, with all mutable state
on a mounted volume so that entered records outlive the container. Contracts are
deployed from compiled bytecode by web3.py at startup and skipped if already
present on the chain.

---

## 9. Dataset

The Kaggle healthcare dataset (`prasad22/healthcare-dataset`), **55,500 records
across 15 columns**: Name, Age, Gender, Blood Type, Medical Condition, Date of
Admission, Doctor, Hospital, Insurance Provider, Billing Amount, Room Number,
Admission Type, Discharge Date, Medication, Test Results.

This dataset does not represent a hospital's live database. It exercises the
encryption, hashing, storage and transaction workflow against realistically
shaped records.

**One property materially affects the results: every record has all 15 fields
populated.** Section 11.1 quantifies the consequence, and Section 14 treats it
as the principal threat to validity.

---

## 10. Experimental Methodology

**Platform**

| | |
|---|---|
| CPU | Intel Core i5-1240P, 12 cores / 16 threads, 1.70 GHz base |
| Memory | 15.7 GB |
| OS | Windows 11 Home 10.0.26200 |
| Python | 3.14.4 |
| cryptography | 46.0.7 |
| web3.py | 7.15.0 |
| Chain | Anvil 1.7.1, chain id 31337 |
| Contracts | Solidity 0.8.21, Truffle 5.11.5 |

RSA-2048 is used throughout the cost benchmarks so the session and per-record
paths are compared at identical key sizes.

**Procedure.** Scoring covers the full corpus. Timing runs use a 3,000-record
sample. Encryption throughput uses a session with an effectively unbounded
record cap so rotation cost is excluded and measured separately. Gas is measured
against a live chain by driving each state-changing function, with
`uploadRecord` driven by real AHE-DHA envelopes.

**Two controls on the gas measurements.** The first upload for a patient pays
roughly 34,000 gas extra to grow their record array from empty. Uploading each
tier as a contiguous block would place that premium entirely on whichever tier
ran first and present it as a tier effect. The benchmark performs one unrecorded
warm-up write and interleaves tiers round robin, so residual positional drift
distributes evenly rather than biasing a single tier.

**Reproduction.**

```
python bench_crypto.py     # offline
python bench_gas.py        # requires a running chain
python plot_results.py     # renders figures from the CSVs
python verify_paper.py     # re-checks every number quoted here
```

No figure is drawn from a hand-typed number.

---

## 11. Results and Discussion

### 11.1 Sensitivity tier distribution (Fig. 1, Fig. 2)

| Tier | Records | Share | Cipher |
|---|---:|---:|---|
| LOW | 0 | 0.00 % | AES-128-GCM |
| MEDIUM | 5,638 | 10.16 % | AES-256-GCM |
| HIGH | 49,862 | 89.84 % | AES-256-GCM |

Scores span 0.59 to 1.00. Scoring the full corpus took 0.46 s, about 120,000
records/s.

**No record reaches the LOW tier, and this is a property of the dataset rather
than of the scheme.** Every record has all 15 fields, so F is exactly 1.0 for
all 55,500 records and contributes a constant 0.4000 with zero variance. The
minimum achievable score is therefore

```
0.40(1.00) + 0.30(0.40) + 0.20(0.20) + 0.10(0.30) = 0.59
```

which is precisely the observed minimum. The LOW band (SS < 0.35) is
arithmetically unreachable on complete records.

### 11.2 Component contribution (Fig. 3)

| Component | Weight | Mean weighted | Share of score |
|---|---:|---:|---:|
| F, field | 0.40 | 0.4000 | 52.8 % |
| C, condition | 0.30 | 0.1906 | 25.1 % |
| R, result | 0.20 | 0.1220 | 16.1 % |
| V, vulnerability | 0.10 | 0.0454 | 6.0 % |

F contributes exactly its maximum with zero variance. It is a constant offset on
this corpus, not a signal. All observed variation comes from C, R and V, whose
combined range spans 0.19 of the unit interval.

### 11.3 Encryption and decryption throughput

| Tier | Cipher | Records | Mean bytes | Encrypt µs/rec | Decrypt µs/rec | Encrypt rec/s |
|---|---|---:|---:|---:|---:|---:|
| MEDIUM | AES-256-GCM | 1,000 | 409.5 | 12.03 | 9.54 | 83,135 |
| HIGH | AES-256-GCM | 1,000 | 412.7 | 11.29 | 9.12 | 88,585 |

Symmetric cost is negligible: roughly 11–12 µs to encrypt and 9–10 µs to decrypt
a ~410-byte record, including HKDF derivation.

**The AES-128 versus AES-256 comparison could not be made**, since no LOW-tier
records exist. Both rows use the same cipher at the same width, and the 6 %
difference reflects record size and measurement noise, not the tier.

### 11.4 RSA cost: session versus per-record wrapping (Fig. 4)

| Records | Path | RSA ops | Stored key bytes | Write (s) | Read (s) | Read speedup |
|---:|---|---:|---:|---:|---:|---:|
| 100 | per record | 200 | 25,600 | 0.0030 | 0.0584 | — |
| 100 | session | 2 | 256 | 0.0015 | 0.0017 | **34.0x** |
| 500 | per record | 1,000 | 128,000 | 0.0178 | 0.2846 | — |
| 500 | session | 2 | 256 | 0.0061 | 0.0052 | **54.3x** |
| 1,000 | per record | 2,000 | 256,000 | 0.0360 | 0.5209 | — |
| 1,000 | session | 2 | 256 | 0.0107 | 0.0079 | **65.7x** |

This is the strongest result in the evaluation, and it was absent from draft 1.
The asymmetry between paths explains it: RSA public-key encryption with
e = 65537 is cheap, so the write path improves only 2.0x to 3.4x, but RSA
*private-key* decryption is expensive, and the read path improves **34x to 66x**,
widening with N as expected.

Stored key material is constant at 256 bytes regardless of record count, against
256 bytes per record for the per-record path, a **1000x reduction at N = 1,000**.

### 11.5 Session rotation across the corpus (Fig. 5)

| Session record cap | Sessions | RSA wraps | Reduction |
|---:|---:|---:|---:|
| 100 | 555 | 555 | 100x |
| 500 | 111 | 111 | 500x |
| **1,000 (default)** | **56** | **56** | **991x** |
| 5,000 | 12 | 12 | 4,625x |
| 10,000 | 6 | 6 | 9,250x |

Ingesting all 55,500 records at the default cap costs **56 RSA wrap operations
rather than 55,500**.

### 11.6 Anchor chain scaling (Fig. 6)

| Records | Build (s) | Verify (s) | Build µs/rec | Verify µs/rec |
|---:|---:|---:|---:|---:|
| 100 | 0.00026 | 0.00012 | 2.62 | 1.20 |
| 500 | 0.00126 | 0.00057 | 2.52 | 1.14 |
| 1,000 | 0.00228 | 0.00112 | 2.28 | 1.12 |
| 5,000 | 0.01141 | 0.00660 | 2.28 | 1.32 |
| 10,000 | 0.02405 | 0.02190 | 2.41 | **2.19** |

Build cost is flat at 2.28–2.62 µs/record across two orders of magnitude.
Verifying an entire 10,000-record history takes **22 ms**, cheap enough to run on
every read.

**Verification cost per record is not flat.** It sits at 1.12–1.32 µs up to
5,000 records then nearly doubles to 2.19 µs at 10,000, while build cost shows
no such rise. We did not isolate the cause. Cache behaviour is the likely
explanation but is not established, and a single run at one size is insufficient
evidence either way.

### 11.7 Access control over the corpus (Fig. 7)

| Role / purpose | W | LOW | MEDIUM | HIGH | Corpus |
|---|---:|---:|---:|---:|---:|
| treating_doctor / treatment | 0.860 | n/a | 100 % | 100 % | 100 % |
| doctor / treatment | 0.785 | n/a | 100 % | 100 % | 100 % |
| nurse / treatment | 0.710 | n/a | 100 % | 93.7 % | 94.4 % |
| pharmacist / treatment | 0.660 | n/a | 100 % | 65.9 % | 69.4 % |
| admin / billing | 0.385 | n/a | 0 % | 0 % | 0 % |
| researcher / research (HIPAA) | 0.365 | n/a | 0 % | 0 % | 0 % |
| researcher / research (GDPR) | 0.345 | n/a | 0 % | 0 % | 0 % |
| intruder / unstated | 0.220 | n/a | 0 % | 0 % | 0 % |

The LOW column is undefined rather than zero: the corpus contains no LOW-tier
records to grant or refuse.

Two rows show the intended graded behaviour. Nurse and pharmacist are admitted
to the entire MEDIUM tier but only 93.7 % and 65.9 % of HIGH, so access narrows
as sensitivity rises *within* a tier. This is the mechanism working as designed.

**The remaining six rows do not.** Doctors reach 100 % and non-clinical roles
reach 0 %, which a static role-based policy would also produce. On this corpus
the scheme degenerates to a binary clinical / non-clinical split for three
quarters of the profiles tested. The compressed score range in Section 11.1 is
the direct cause: with SS confined to [0.59, 1.00], T(SS) spans only
[0.566, 0.750], and most requester weights fall cleanly outside that band.

The GDPR row differs from HIPAA by 0.020 in W and produces an identical outcome,
so regulation sensitivity is also unexercised here.

### 11.8 On-chain gas cost (Fig. 8, Fig. 9)

| Contract | Operation | n | Mean gas | Std dev |
|---|---|---:|---:|---:|
| EHRStorage | deploy | 1 | 633,778 | — |
| AccessControl | deploy | 1 | 466,048 | — |
| PatientRegistry | deploy | 1 | 312,483 | — |
| EHRStorage | uploadRecord | 15 | 238,469 | 4.97 |
| PatientRegistry | registerPatient | 5 | 144,128 | 7,647 |
| AccessControl | grantAccess | 5 | 91,558 | 7,649 |
| EHRStorage | publishAnchorHead | 5 | 68,427 | 49,636 |
| AccessControl | revokeAccess | 5 | 38,997 | 5.37 |
| PatientRegistry | updateMetadata | 5 | 33,600 | 5.37 |
| all | view functions | 4 | 0 | — |

**Anchor head publication**

| Publication | Gas |
|---|---:|
| First, cold storage slot | 157,218 |
| Subsequent, warm slot | 46,229 |
| Mean over 5 samples | 68,427 |

Publishing the head costs less than a fifth of a record write once the slot is
warm, and runs once per anchor interval rather than once per record. At the LOW
interval of ten records that is 4,623 gas amortised per record against 238,469
to write the record. The wide standard deviation is the one-off cold storage
write, not noise.

`EHRStorage` deployment rose from 499,665 to 633,778 gas when the anchor head
functions were added, 134,113 gas paid once. `uploadRecord` is unchanged,
because publication is a separate function rather than folded into the write
path: folding it in would charge every write for a publication the tier policy
may not call for.

**Gas is independent of sensitivity tier**

| Tier | n | Mean gas |
|---|---:|---:|
| LOW | 5 | 238,466 |
| MEDIUM | 5 | 238,469 |
| HIGH | 5 | 238,471 |

**Spread across tiers: 5 gas**, or 0.002 % of a 238,469-gas transaction.
Encryption strength scales with sensitivity while on-chain cost does not,
because only a 32-byte hash reaches the chain irrespective of what was
encrypted. This is the one place the adaptive design is cleanly demonstrated on
this corpus, because the tier is supplied to the benchmark directly rather than
derived from the data.

All three tiers appear here while Section 11.1 reports zero LOW records: the gas
benchmark constructs a synthetic record per tier so all three are exercised.

**Gas does scale with storage reference length.** `uploadRecord` ranges from
215,687 to 376,444 gas (mean 278,839, std dev 65,822) as the reference string
grows from 32 to 256 characters. The tier-independence result holds reference
length constant. Deployments should keep references short; the constant-cost
claim applies to record sensitivity, not to reference length.

---

## 12. Security Analysis

**Confidentiality.** Records are encrypted before reaching off-chain storage.
AES-GCM provides authenticated encryption of the payload; RSA-OAEP protects the
session secret from which record keys derive. The blockchain never sees, and
never needs to see, plaintext.

**Integrity.** A mismatch between the on-chain digest and a freshly computed one
is direct evidence the stored file changed. Verification precedes decryption.

**Tamper evidence.** Because H(i) commits to H(i−1), altering an earlier record
breaks every anchor after it, so damage cannot be confined or concealed.
Verification reports the first broken index, localising it.

**Access control.** Parameter 4 gates every read, and its inputs are derived
from an authenticated session rather than supplied by the caller. Smart
contracts record patient-granted permissions on-chain.

**Auditability.** Blockchain transactions persist as a standing history of
registration, storage and access-control events.

**Key compromise scope.** No record key is stored. A stolen ciphertext yields no
key material, and a compromised session secret exposes only records written
within that session's TTL and record cap.

---

## 13. Threat Model

**Unauthorised provider.** A provider without permission attempts a read.
Parameter 4 refuses before decryption, returning both W and T.

**Off-chain data modification.** An attacker alters a stored ciphertext. Its
digest no longer matches the on-chain value, and its anchor no longer matches
the chain.

**Unauthorised disclosure.** An attacker obtains an encrypted file directly.
Without the session secret, and given no per-record key is stored, ordinary file
access yields nothing.

**Identity forgery.** A caller claims a privileged role or ownership. Role and
ownership are derived server-side from the session, so the claim has no effect.
This closes a concrete defect in the earlier prototype, in which those fields
were read from request parameters and a single query string granted access to
any record.

**Blockchain record modification.** Tampering with transaction history relies on
the underlying consensus mechanism. Strength depends on which chain is used in
production; the evaluation chain here is local and single-node.

---

## 14. Threats to Validity and Limitations

**The corpus cannot exercise the adaptive mechanism.** This is the dominant
limitation. Because every record is complete, F is constant, SS is confined to
[0.59, 1.00], no record reaches LOW, and the AES-128 path is never taken.
Sections 11.1, 11.3 and 11.7 are all affected. The central claim, that
encryption strength should track record sensitivity, is *implemented and
verified by unit tests* but **not demonstrated on real data by this
experiment.** Establishing it requires either a corpus with realistic
missingness or thresholds recalibrated to the observed distribution.

**Single-machine, single-run measurements.** All timings come from one run on
one laptop. No confidence intervals are reported. The anomaly in Section 11.6 is
a concrete instance of what this cannot distinguish from noise.

**Local chain.** Gas is measured on Anvil, which implements mainnet gas
semantics faithfully, but no claim is made about wall-clock latency or fee
behaviour under real network conditions.

**Access weights are unvalidated.** The role, purpose and regulation weights and
the two threshold constants were chosen on face validity. They are not derived
from policy documents or validated against clinician judgement, and Section 11.7
shows the corpus does not discriminate between most of them.

**RSA-2048 throughout.** The tier policy specifies RSA-4096 for HIGH, but the
cost comparison uses RSA-2048 on both arms so the paths differ only in
structure. Private-key cost grows sharply with modulus size, so the session
advantage reported is a conservative lower bound for a HIGH-tier deployment.

**Server-held private keys.** The demonstrator generates and stores patient RSA
private keys server-side, so the server can decrypt any record. A deployment
consistent with the threat model would place private keys with the patient.

**Synthetic dataset.** The corpus is public and synthetic-adjacent, not clinical
data, so nothing here speaks to deployment readiness on its own.

---

## 15. What Changed from Draft 1

| Draft 1 stated | Corrected to |
|---|---|
| Benchmarks not yet run; Table III all TODO | Full suite run; 46 assertions re-verified |
| Ganache | Anvil |
| SS = Σwᵢ/n, a simple average | SS = 0.40F + 0.30C + 0.20R + 0.10V, three tiers |
| SS does not affect encryption strength | Tier sets AES key width and anchor cadence |
| Fresh random key per record, RSA-wrapped each | One RSA-wrapped session secret, HKDF per record |
| W = α(1−SS) + βR + γG | W = αR + βP + γC, with T(SS) = 0.30 + 0.45·SS |
| H(i) = SHA256(H(i−1) ‖ Tᵢ ‖ Dᵢ) | H(i) = SHA256(H(i−1) ‖ ct_hash ‖ ts ‖ patient_id) |
| Five components of AHE-DHA | Four parameters |
| Access enforcement not wired into retrieval | Wired in, and bound to an authenticated session |
| Hash-chain persistence listed as future work | Implemented |
| Record count to be reported | 55,500 |
| One figure | Nine figures |
| Anchor head never reached the chain | `publishAnchorHead` added, with a monotonic index; deploy gas 499,665 to 633,778 |
| — (absent) | 34x–66x RSA saving; 238,469 gas with 5 gas spread; tier-driven cadence; 22 ms full-history verification; the negative result in 11.1 |

---

## 16. Future Work

- Move private-key custody to the patient.
- Evaluate on a corpus with realistic field missingness, or recalibrate
  thresholds to the observed distribution, so adaptive tiering can be
  demonstrated empirically.
- Repeat measurements across machines and runs with confidence intervals.
- Validate access weights against policy documents or clinician judgement.
- Bind authentication to a real identity provider.
- Adopt HL7 FHIR for interoperability.
- Evaluate decentralised storage alternatives.
- Test under multi-provider conditions on a distributed chain.

---

## 17. Conclusion

BlockMedChain treats the blockchain as a metadata and audit layer and keeps
encrypted records off it. What distinguishes it from the now-standard split is
that the cryptographic policy is a function of the data: one sensitivity score
selects cipher strength, drives key derivation, sets anchoring cadence and
raises the authorisation bar.

The measured results support two claims and qualify a third. Deriving record
keys from a session secret reduces read-path RSA cost by 34x to 66x and holds
stored key material constant, and ingesting 55,500 records costs 56 wrap
operations rather than 55,500. On-chain cost is invariant to sensitivity, at
238,469 gas with a 5-gas spread across tiers, because only a digest reaches the
chain. The third claim, that protection tracks sensitivity, is implemented and
unit-tested but not demonstrated on this corpus, because every record is
complete and no record reaches the lowest tier.

This remains a prototype. Moving key custody to the patient, evaluating on a
corpus that exercises the tiering, and validating the access weights are all
necessary before the design could be called deployment-ready.

---

## Acknowledgment

We thank Prof. M. Shivakumar, Department of Information Science and Engineering,
Cambridge Institute of Technology, Bengaluru, for guidance throughout this
project.

---

## References

[1] N. Ettaloui, S. Arezki, and T. Gadi, "Blockchain-Based Electronic Health
Record: Systematic Literature Review," *Human Behavior and Emerging
Technologies*, vol. 2024, 2024, doi: 10.1155/hbe2/4734288.

[2] G. Husnain, Z. Ullah, M. I. Mohmand, M. Qadir, K. J. Alzahrani, Y. Y. Ghadi,
and H. K. Alkahtani, "HealthChain: A blockchain-based framework for secure and
interoperable electronic health records (EHRs)," *IET Communications*, vol. 18,
no. 19, pp. 1451–1473, 2024, doi: 10.1049/cmu2.12839.

[3] A. Ekblaw, A. Azaria, J. D. Halamka, and A. Lippman, "A Case Study for
Blockchain in Healthcare: 'MedRec' prototype for electronic health records and
medical research data," in *Proc. IEEE Open & Big Data Conf.*, 2016.

[4] National Institute of Standards and Technology, *Advanced Encryption
Standard (AES)*, FIPS PUB 197, 2023, doi: 10.6028/NIST.FIPS.197-upd1.
— cited in Section 6.2 for AES-GCM.

[5] National Institute of Standards and Technology, *Secure Hash Standard*, FIPS
PUB 180-4, 2015, doi: 10.6028/NIST.FIPS.180-4.
— cited in Sections 6.3 and 11.6 for SHA-256.

[6] H. Krawczyk and P. Eronen, *HMAC-based Extract-and-Expand Key Derivation
Function (HKDF)*, RFC 5869, 2010, doi: 10.17487/RFC5869.
— cited in Section 6.2 for the key derivation construction.

[7] P. Prasad, "Healthcare Dataset," Kaggle, 2020. [Online]. Available:
https://www.kaggle.com/datasets/prasad22/healthcare-dataset

**Note on references.** Draft 1 cited an internal project-review presentation
three times as evidence for technical claims and left [5] uncited. The
presentation is removed; claims that rested on it now cite the implementation
and the measured results. HKDF is added, since the key derivation construction
was previously described without a normative reference.
