# Results

All values are produced by `bench_crypto.py` and `bench_gas.py` and read
directly from the CSVs in `results/`. Figure numbers refer to
`results/figures/`.

## 1. Sensitivity tier distribution

*(Figure 1, Figure 2)*

| Tier | Records | Share | Cipher |
|---|---:|---:|---|
| LOW | 0 | 0.0 % | AES-128-GCM |
| MEDIUM | 5,638 | 10.16 % | AES-256-GCM |
| HIGH | 49,862 | 89.84 % | AES-256-GCM |

Scores span 0.59 to 1.00, occupying 20 of 50 histogram bins. Scoring the full
corpus took 0.46 s (approximately 120,000 records/s).

**No record in this corpus reaches the LOW tier, and this is a property of the
dataset rather than of the scheme.** Every record in the Kaggle corpus has all
15 fields populated, so the field score F is exactly 1.0 for all 55,500 records
and contributes a constant 0.4000 with zero variance. The minimum achievable
score is therefore

```
0.40·1.00 + 0.30·0.40 + 0.20·0.20 + 0.10·0.30 = 0.59
```

which is precisely the observed minimum. The LOW band (SS < 0.35) is
arithmetically unreachable on complete records.

The consequence is that **the adaptive tiering is not demonstrated by this
experiment.** The corpus exercises two of three tiers, and F — carrying 40 % of
the weight — performs no discrimination whatsoever. A fixed AES-256 policy would
produce identical cipher selection for 100 % of these records. Section 9
discusses this as the principal threat to validity.

## 2. Component contribution

*(Figure 3)*

| Component | Weight | Mean weighted | Share of score |
|---|---:|---:|---:|
| F, field score | 0.40 | 0.4000 | 52.8 % |
| C, condition score | 0.30 | 0.1906 | 25.1 % |
| R, result score | 0.20 | 0.1220 | 16.1 % |
| V, vulnerability score | 0.10 | 0.0454 | 6.0 % |

F contributes exactly its maximum, 0.4000, with zero variance — it is a constant
offset on this corpus, not a signal. All observed variation in SS comes from C,
R and V, whose combined range spans 0.19 of the 0 to 1 interval.

## 3. Encryption and decryption throughput

*(no figure; `crypto_throughput.csv`)*

| Tier | Cipher | Records | Mean bytes | Encrypt µs/rec | Decrypt µs/rec | Encrypt rec/s |
|---|---|---:|---:|---:|---:|---:|
| MEDIUM | AES-256-GCM | 1,000 | 409.5 | 12.03 | 9.54 | 83,135 |
| HIGH | AES-256-GCM | 1,000 | 412.7 | 11.29 | 9.12 | 88,585 |

Symmetric cost is negligible relative to record handling: roughly 11–12 µs to
encrypt and 9–10 µs to decrypt a ~410-byte record, including HKDF derivation.

**The AES-128 versus AES-256 comparison could not be made.** No LOW-tier records
exist in the corpus, so the tier whose policy specifies AES-128 has no samples.
The two rows above use the same cipher at the same key width, and the 6 %
difference between them reflects measurement noise and record size, not the
tier.

## 4. RSA cost: session-based versus per-record wrapping

*(Figure 4)*

| Records | Path | RSA ops | Stored key bytes | Write (s) | Read (s) | Read speedup |
|---:|---|---:|---:|---:|---:|---:|
| 100 | per record | 200 | 25,600 | 0.0030 | 0.0584 | — |
| 100 | session | 2 | 256 | 0.0015 | 0.0017 | **34.0×** |
| 500 | per record | 1,000 | 128,000 | 0.0178 | 0.2846 | — |
| 500 | session | 2 | 256 | 0.0061 | 0.0052 | **54.3×** |
| 1,000 | per record | 2,000 | 256,000 | 0.0360 | 0.5209 | — |
| 1,000 | session | 2 | 256 | 0.0107 | 0.0079 | **65.7×** |

This is the strongest result in the evaluation. The asymmetry between the write
and read paths is the reason: RSA public-key encryption with e = 65537 is cheap,
so the write path improves only 2.0× to 3.4×, but RSA *private-key* decryption
is expensive, and the read path improves **34× to 66×**, widening with N as
expected.

Stored key material is constant at 256 bytes regardless of record count, against
256 bytes per record for the per-record path — a 1000× reduction at N = 1,000.

## 5. Session rotation across the corpus

*(Figure 5)*

| Session record cap | Sessions | RSA wraps | Reduction |
|---:|---:|---:|---:|
| 100 | 555 | 555 | 100× |
| 500 | 111 | 111 | 500× |
| **1,000 (default)** | **56** | **56** | **991×** |
| 5,000 | 12 | 12 | 4,625× |
| 10,000 | 6 | 6 | 9,250× |

Ingesting all 55,500 records at the default cap costs 56 RSA wrap operations
rather than 55,500.

## 6. Anchor chain scaling

*(Figure 6)*

| Records | Build (s) | Verify (s) | Build µs/rec | Verify µs/rec |
|---:|---:|---:|---:|---:|
| 100 | 0.00026 | 0.00012 | 2.62 | 1.20 |
| 500 | 0.00126 | 0.00057 | 2.52 | 1.14 |
| 1,000 | 0.00228 | 0.00112 | 2.28 | 1.12 |
| 5,000 | 0.01141 | 0.00660 | 2.28 | 1.32 |
| 10,000 | 0.02405 | 0.02190 | 2.41 | **2.19** |

Build cost is flat at 2.28–2.62 µs/record across two orders of magnitude.
Verifying an entire 10,000-record history takes 22 ms, so full-history integrity
checking is cheap enough to run on every read.

**Verification cost per record is not flat.** It sits at 1.12–1.32 µs up to
5,000 records and then nearly doubles to 2.19 µs at 10,000. Build cost does not
show the same rise. We did not isolate the cause; cache behaviour is the likely
explanation, but this is not established, and a single run at one size is
insufficient evidence either way.

## 7. Access control over the real corpus

*(Figure 7)*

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
to the entire MEDIUM tier but only 93.7 % and 65.9 % of HIGH, so their access
narrows as record sensitivity rises within a tier. This is the mechanism working
as designed.

**The remaining six rows do not.** Doctors reach 100 % of the corpus and
non-clinical roles reach 0 %, which is what a static role-based policy would
also produce. On this corpus the scheme degenerates to a binary clinical /
non-clinical split for three quarters of the profiles tested. The compressed
score range identified in Section 1 is the direct cause: with SS confined to
[0.59, 1.00], T(SS) spans only [0.566, 0.750], and most requester weights fall
cleanly outside that narrow band.

The GDPR row differs from the HIPAA row by 0.020 in W and produces an identical
outcome, so regulation sensitivity is also unexercised here.

## 8. On-chain gas cost

*(Figure 8, Figure 9)*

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

`EHRStorage` deployment rose from 499,665 gas to 633,778 when
`publishAnchorHead`, `getAnchorHead` and `verifyAnchorHead` were added, an
increase of 134,113 gas paid once at deployment. `uploadRecord` is unchanged,
because the anchor head is published by a separate function rather than folded
into the write path.

### Anchor head publication

| Publication | Gas |
|---|---:|
| First, cold storage slot | 157,218 |
| Subsequent, warm slot | 46,229 |
| Mean over 5 samples | 68,427 |

Publishing the head costs **less than a fifth of a record write** once the slot
is warm, and it runs once per anchor interval rather than once per record. At
the LOW tier interval of ten records that is 4,623 gas amortised per record,
against 238,469 to write the record itself. The wide standard deviation is
expected and not noise: it is the one-off cost of the first storage write.

### Gas is independent of sensitivity tier

| Tier | n | Mean gas |
|---|---:|---:|
| LOW | 5 | 238,466 |
| MEDIUM | 5 | 238,469 |
| HIGH | 5 | 238,471 |

**Spread across tiers: 5 gas**, or 0.002 % of a 238,469-gas transaction.
Encryption strength scales with sensitivity while on-chain cost does not,
because only a 32-byte hash reaches the chain irrespective of what was
encrypted. This is the one place where the adaptive design is cleanly
demonstrated on this corpus, because the tier is supplied to the benchmark
directly rather than derived from the data.

Note that all three tiers appear here while Section 1 reports zero LOW records:
the gas benchmark constructs a synthetic record for each tier so that all three
are exercised.

### Gas does scale with storage reference length

`uploadRecord` ranges from 215,687 to 376,444 gas (mean 278,839, std dev
65,822) as the storage reference string grows from 32 to 256 characters. The
tier-independence result above holds the reference length constant. Deployments
should keep storage references short; the constant-cost claim applies to record
sensitivity, not to reference length.

## 9. Threats to validity

**The corpus cannot exercise the adaptive mechanism.** This is the dominant
limitation. Because every record is complete, F is constant, SS is confined to
[0.59, 1.00], no record reaches the LOW tier, and the AES-128 path is never
taken. Sections 1, 3 and 7 are all affected. The scheme's central claim —
that encryption strength should track record sensitivity — is *implemented and
verified by unit tests* but **not demonstrated on real data by this
experiment.** Establishing it requires either a corpus with realistic
missingness or thresholds recalibrated to the observed distribution, and either
choice needs to be made before this claim is asserted.

**Single-machine, single-run measurements.** All timings come from one run on
one laptop. No confidence intervals are reported. The anomaly in Section 6 is a
concrete instance of what this cannot distinguish from noise.

**Local chain.** Gas is measured on Anvil, which implements mainnet gas
semantics faithfully, but no claim is made about wall-clock latency or fee
behaviour under real network conditions.

**Access weights are unvalidated.** The role, purpose and regulation weights and
the two threshold constants were chosen by the authors on face validity. They
have not been derived from policy documents or validated against clinician
judgement, and Section 7 shows the corpus does not discriminate between most of
them.

**RSA-2048 throughout.** The tier policy specifies RSA-4096 for HIGH, but the
cost comparison in Section 4 uses RSA-2048 on both arms so the paths differ only
in structure. Private-key cost grows sharply with modulus size, so the session
advantage reported there is a conservative lower bound for a HIGH-tier
deployment.
