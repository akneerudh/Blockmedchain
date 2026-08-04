# Related Work

> **Citation status.** The four numbered references below were verified against
> indexed sources (publisher pages, Semantic Scholar, Google Scholar) while
> writing this section. Systems discussed without a numbered citation are
> described from secondary literature and are marked; **do not submit those
> until you have the primary paper in hand.** Reformat all entries to the target
> venue's style.

## 1. Blockchain architectures for health records

Blockchain-based EHR management begins with **MedRec** [1], which places record
pointers and integrity hashes on an Ethereum chain while leaving the records
themselves with the providers who hold them. Patients gain a single view of
their history across providers, and access permissions become auditable
on-chain. MedRec establishes the pattern this work also follows: the chain
carries proof, not payload.

**FHIRChain** [2] pursues interoperability rather than storage, encapsulating
the HL7 FHIR standard so that structured clinical data can be exchanged by
reference, with digital health identities authenticating participants. It
demonstrates that a chain can coordinate exchange without records ever
transiting it, but is confined to FHIR-conformant structured records.

**Ancile** [3] adds cryptographic access delegation, using smart contracts to
mediate between patients, providers and third parties and proxy re-encryption to
transfer read capability without re-encrypting under each recipient. It is the
closest of the early systems to treating access control as a cryptographic
rather than purely administrative problem.

**Healthchain** [4] is the most directly comparable prior system. It stores
encrypted records off-chain in IPFS with hashes on a Hyperledger Fabric chain,
and — significantly for this work — already uses **session keys** scoped to a
temporary access period rather than a permanent per-record key.

A further system, **MedBlock**, combines access-control protocols with symmetric
encryption for clinical and research sharing, and is reported in survey
literature as limited to examination-derived hospital records. *(Citation not
independently verified; obtain the primary source before citing.)*

**What these share.** Every system above applies one cryptographic policy
uniformly. The cipher, the key length, the wrapping scheme and the anchoring
cadence are architectural constants. A record containing only a room number
receives exactly the protection given to an oncology record, and the cost of the
latter is paid on every write.

## 2. Fine-grained access control and attribute-based encryption

A substantial line of work applies attribute-based encryption (ABE) to EHRs,
typically combining ciphertext-policy ABE with blockchain-managed attributes and
IPFS for bulk storage. These schemes make *who may decrypt* a function of
credentials evaluated at decryption time, which is a genuine advance over
role-based lists.

ABE is orthogonal to the problem addressed here, and complementary rather than
competing. ABE adapts the **access policy** while holding cipher strength fixed;
AHE-DHA adapts **cipher strength, key width and anchoring frequency** to the
data. A deployment could reasonably use ABE for the policy and AHE-DHA for the
strength selection. Our parameter 4 is deliberately simpler than ABE: it is a
weighted score against a data-derived threshold, not a cryptographic access
structure, and it does not attempt ABE's collusion resistance.

## 3. Off-chain storage with on-chain anchoring

Storing ciphertext off-chain and anchoring a hash on-chain is now standard, with
IPFS the common substrate [4]. The recurring design question is *how often* to
anchor, since each anchor costs a transaction. Existing systems answer it
statically: per record, per batch, or per fixed interval.

Hash chaining itself is long established. The contribution here is not the chain
construction, which is conventional SHA-256 linking, but that **the anchoring
interval is selected per record from the same sensitivity score that selects the
cipher** — one anchor per record at HIGH, one per ten at LOW.

## 4. Positioning of this work

AHE-DHA differs from the above in one respect: a single computed
per-record quantity drives four decisions that prior systems fix at design time.

| Decision | Prior systems | AHE-DHA |
|---|---|---|
| Cipher and key width | Architectural constant | From sensitivity tier |
| Key wrapping cost | Per record, or per session [4] | Per session, width from tier |
| Anchoring frequency | Static interval | From tier policy |
| Read authorisation bar | Fixed policy or attributes | Threshold rises with sensitivity |

**Honest delta on parameter 2.** Session-scoped symmetric keys are not novel;
Healthchain [4] already uses them. Two things here are different: keys are
*derived* per record by HKDF from one session secret rather than a single session
key being shared across records, so compromise of one record key does not
generalise; and the derived width is taken from the record's tier, so a session
serves AES-128 and AES-256 records simultaneously. The measured benefit of the
session structure itself (Section 4 of Results) should be read as confirming a
known technique in this setting, not as a new one.

**Honest delta on parameter 1.** Sensitivity scoring of health data is not new
in the abstract; what is new here is using a scalar sensitivity score as the
*control input to the cryptographic stack* rather than as a classification label
for governance or auditing.

**A limitation this section must state.** The evaluation corpus does not
exercise the adaptive mechanism: every record is complete, so no record reaches
the LOW tier and the AES-128 path is never taken (Results, Sections 1 and 9). The
architectural claim — that these four decisions *can* be driven from one
computed score, at negligible on-chain cost — is demonstrated. The empirical
claim that doing so yields a better cost/protection tradeoff on real EHR data is
**not** established by this experiment, and this section should not be written as
though it were.

## References

1. Azaria, A., Ekblaw, A., Vieira, T., & Lippman, A. (2016). MedRec: Using
   Blockchain for Medical Data Access and Permission Management. *2016 2nd
   International Conference on Open and Big Data (OBD)*, Vienna, 25–30.

2. Zhang, P., White, J., Schmidt, D. C., Lenz, G., & Rosenbloom, S. T. (2018).
   FHIRChain: Applying Blockchain to Securely and Scalably Share Clinical Data.
   *Computational and Structural Biotechnology Journal*, 16, 267–278.
   https://doi.org/10.1016/j.csbj.2018.07.004

3. Dagher, G. G., Mohler, J., Milojkovic, M., & Marella, P. B. (2018). Ancile:
   Privacy-Preserving Framework for Access Control and Interoperability of
   Electronic Health Records Using Blockchain Technology. *Sustainable Cities
   and Society*, 39, 283–297.

4. Chenthara, S., Ahmed, K., Wang, H., Whittaker, F., & Chen, Z. (2020).
   Healthchain: A novel framework on privacy preservation of electronic health
   records using blockchain technology. *PLOS ONE*, 15(12), e0243043.
   https://doi.org/10.1371/journal.pone.0243043

### Still to source

- **MedBlock** — described from survey literature only.
- **ABE + IPFS for EHR** — Section 2 characterises this line of work without
  citing specific papers. Several 2023–2025 candidates exist (Cluster Computing,
  Scientific Reports, IEEE Access); pick two or three representative ones and
  cite them directly rather than citing a survey.
- **A recent survey** for the opening paragraph, to establish that the field is
  active without enumerating every system.
