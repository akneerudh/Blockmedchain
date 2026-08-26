# Abstract and Contributions

> **Status: proposed revision.** This rewrites `BlockMedChain Abstract.docx` to
> match what the implementation does and what the benchmarks measured. Every
> claim below is traceable to `paper/results.md` and the CSVs in `results/`.
> Changes from the original are listed at the end.

## Title

Blockchain Framework for Secure Distributed Healthcare Systems

## Abstract

Secure management and sharing of electronic health records (EHRs) in
distributed healthcare systems remains challenging: records must stay private,
tamper-evident, and available only to legitimate requesters. Existing
blockchain-based EHR systems address this with a single, fixed cryptographic
policy, applying identical protection to a record containing only a room number
and to an oncology record, and paying the cost of the latter on every write.

This paper presents a blockchain framework for distributed EHR management built
on **Adaptive Hybrid Encryption with Dynamic Hash Anchoring (AHE-DHA)**, in
which one per-record sensitivity score drives four decisions that prior systems
fix at design time. A Data Sensitivity Score combines field completeness,
diagnosis, test outcome and patient vulnerability into a value in [0,1], which
selects an encryption tier. Session-Based Symmetric Keys derive a distinct
AES-GCM key per record by HKDF from a single session secret, with the key width
taken from the tier. Time-Chained Hash Anchors link each ciphertext hash to its
predecessor, so a single on-chain head attests to the whole history, and the
tier sets how often that head is published. Access Sensitivity Weights score a
read request on role, purpose and regulatory regime, and grant it only when the
score clears a threshold that rises with the sensitivity of the record
requested.

The framework is implemented as a Flask backend with three Solidity contracts
for patient registry, record storage and access control, with encrypted records
held off-chain and only hashes on-chain. It is evaluated on the Kaggle
healthcare dataset (55,500 records) and a local Ethereum chain.

Deriving record keys from a session secret rather than wrapping each key
individually reduces read-path RSA cost by **34× to 66×**, widening with record
count, because per-record wrapping requires one RSA private-key operation per
record where the session construction requires one per session; ingesting the
full corpus costs **56 RSA wrap operations instead of 55,500**. On-chain cost is
**238,469 gas** per record write and varies by only **5 gas across sensitivity
tiers**, confirming that encryption strength scales with sensitivity while
on-chain cost does not, since only a 32-byte hash reaches the chain. Verifying
the integrity of a 10,000-anchor history takes 22 ms, making full-history
checking cheap enough to run on every read.

We further report a limitation of the evaluation corpus: because every record in
the dataset is complete, the field-completeness component is constant, no record
reaches the lowest sensitivity tier, and the adaptive tiering is therefore
demonstrated architecturally but not exercised empirically on this data.

**Dataset:** https://www.kaggle.com/datasets/prasad22/healthcare-dataset

## Key contributions

1. **A single sensitivity score as cryptographic control input.** Sensitivity
   classification of health data is established practice for governance and
   auditing. This work uses the score instead as the direct control input to the
   cryptographic stack, selecting cipher, key width, anchoring cadence and
   authorisation threshold from one computed value.

2. **Data Sensitivity Score (SS).** A weighted combination of field
   completeness, diagnosis disclosure harm, test result and age-derived
   vulnerability, producing a value in [0,1] that maps to a three-tier
   encryption policy.

3. **Session-Based Symmetric Keys (Ks).** One RSA-wrapped session secret from
   which a distinct AES-GCM key is derived per record by HKDF-SHA256, with the
   width set by the record's tier. Derivation binds session id, record id, tier
   and key width, and the GCM associated data binds the same identity
   independently, so a ciphertext cannot be reinterpreted under another record.
   No record key is stored.

4. **Time-Chained Hash Anchors (THA).** Each anchor commits to its predecessor,
   so altering one stored record invalidates every anchor after it and a single
   on-chain head attests to the entire history. Verification reports the index of
   the first broken link rather than a boolean. Anchoring frequency is set by the
   record's tier.

5. **Access Sensitivity Weights (α, β, γ).** A read request scores
   `W = α·role + β·purpose + γ·regulation`, evaluated against a threshold
   `T(SS)` that rises with record sensitivity. Separating the request weight from
   the record threshold makes the weight reusable across records and makes a
   denial report two interpretable numbers. Data subject access and emergency
   break-glass are handled as explicit rules outside the arithmetic, with
   overrides flagged for audit.

6. **An implementation and a measured evaluation**, including the negative
   result that the evaluation corpus does not exercise the adaptive mechanism.

## Problem statement and novelty

Secure sharing of EHRs in distributed healthcare systems faces privacy
breaches, unauthorised access, and the absence of tamper-evident storage.
Blockchain-based systems address the last of these, but treat encryption as a
fixed architectural parameter: one cipher, one key length, one anchoring
cadence for every record regardless of what it contains.

The novelty of this work is not any individual cryptographic primitive — all
are standard — but the *coupling*: a single per-record sensitivity score
computed from the record's own contents, used as the control input that selects
encryption strength, key derivation width, on-chain anchoring frequency and read
authorisation threshold. We show this coupling is achievable at negligible
on-chain cost, and identify the dataset property that prevents the present
evaluation from demonstrating its practical benefit.

---

## Changes from `BlockMedChain Abstract.docx`

| # | Original | Why changed |
|---|---|---|
| 1 | "and wearable devices" | The dataset has no wearable-derived columns and the system ingests none. Removed. |
| 2 | "Consensus algorithms validate transactions" | Evaluation runs on a local dev chain with instant auto-mining. No consensus mechanism was designed or measured. Removed as a claimed contribution. |
| 3 | "secure, scalable, and patient-centric" | Scalability is not established by one single-run laptop benchmark. Replaced with the specific measurements taken. |
| 4 | "fine-grained encryption" as a demonstrated result | This is the claim the corpus cannot support. Retained as an architectural claim and explicitly scoped. |
| 5 | α, β, γ over "data type, regulation, user role" | The implementation weights role, **purpose** and regulation. Data type enters through the threshold, not the weights. Corrected to match the code. |
| 6 | "Session-Based Symmetric Keys (): Unique encryption key per transaction" | The `Ks` symbol was lost from the parentheses. "Per transaction" describes the per-record wrapping model this work moves away from, and understates the result. Corrected. |
| 7 | Parameter order SS → THA → Ks → weights | Reordered to SS → Ks → THA → weights to match the implementation and the rest of the paper. |
| 8 | No quantitative results | Added the four headline measurements. |
| 9 | No limitations | Added the corpus limitation, consistent with Results §9. |
