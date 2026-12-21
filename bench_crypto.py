# FILE IN ONE LINE: measures the project's performance without the blockchain:
# scoring, encryption speed, RSA savings, anchor chain speed and who can access
# what. It writes the result tables (CSV) used in the paper.
"""
Offline benchmark suite for AHE-DHA. Needs no blockchain.

Runs the four parameters over the real Kaggle healthcare corpus and writes
CSVs ready for plotting. Everything here is reproducible without a chain,
which is what makes it the reliable half of the results section.

What is measured
----------------
1. Tier distribution
   Scores every record in the corpus and reports how the population splits
   across LOW, MEDIUM and HIGH. This is the number that justifies adaptive
   encryption at all: if every record landed in one tier, a fixed cipher
   would do just as well.

2. Component contribution
   Mean weighted contribution of F, C, R and V across the corpus, showing
   which inputs actually move the score in practice rather than in theory.

3. Encryption and decryption throughput by tier
   Records per second and microseconds per record, split by tier, so the
   cost of AES-256 over AES-128 is visible.

4. RSA cost, session based versus per record
   Operation counts, stored key bytes and wall clock on both the write and
   the read path. The read path is the important one: per record wrapping
   needs N RSA private key operations, which are far more expensive than
   the public key operations on the write path.

5. Session rotation over the corpus
   How many sessions the full corpus needs at the configured limits, and
   therefore how many RSA operations the whole ingest costs.

6. Anchor chain scaling
   Build and verify time against record count, showing the chain stays
   linear and that verification of the whole history is cheap.

7. Access decision matrix over the real corpus
   For each requester profile, the share of real records they can reach.
   A single number per row that summarises parameter 4 against real data.

Usage
-----
    python bench_crypto.py                  default sample sizes
    python bench_crypto.py --sample 10000   more records in the timing runs
    python bench_crypto.py --all            time every record in the corpus
    python bench_crypto.py --raw-scores     also dump the per record scores

Outputs land in results/.
"""

# Standard tools for timing, statistics and files.
import argparse
import csv
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

# RSA key generation for the comparison test.
from cryptography.hazmat.primitives.asymmetric import rsa

# The project's own AHE-DHA functions that are being measured.
from ahe_dha import (
    ALPHA,
    BETA,
    GAMMA,
    TIER_NAMES,
    TIER_POLICIES,
    AnchorChain,
    access_weight,
    ciphertext_digest,
    classify_record,
    compute_sensitivity_score,
    evaluate_access,
    explain,
    map_to_tier,
    new_session,
    required_threshold,
    wrap_session,
)
from ahe_dha.session_keys import unwrap_session

# Where results go and where the Kaggle dataset is.
PROJECT_ROOT = Path(__file__).parent
RESULTS_DIR = PROJECT_ROOT / "results"
DATASET = PROJECT_ROOT / "healthcare_dataset.csv" / "healthcare_dataset.csv"

#: Records used in the timing runs. Scoring always covers the whole corpus,
#: since that is cheap and the distribution is a headline result.
# Records used in the timing tests (scoring always uses all of them).
DEFAULT_SAMPLE = 3000

#: Record counts used for the anchor chain scaling curve.
# Chain lengths tested.
ANCHOR_SIZES = (100, 500, 1000, 5000, 10000)

#: Requester profiles for the access matrix. Chosen to span the trust range.
# The kinds of users tested in the access table.
REQUESTERS = (
    ("treating_doctor", "treatment", "HIPAA"),
    ("doctor", "treatment", "HIPAA"),
    ("nurse", "treatment", "HIPAA"),
    ("pharmacist", "treatment", "HIPAA"),
    ("admin", "billing", "HIPAA"),
    ("researcher", "research", "HIPAA"),
    ("researcher", "research", "GDPR"),
    ("intruder", "unspecified", "HIPAA"),
)


# Writes a table to a CSV file.
def write_csv(path, rows, fields):
    """Write rows to CSV, creating the results directory on demand."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    return path


# Reads the dataset.
def load_dataset(limit=None):
    """Load the Kaggle corpus as a list of plain dicts."""
    import pandas as pd

    if not DATASET.exists():
        raise SystemExit(
            f"Dataset not found at {DATASET}\n"
            f"  Expected the Kaggle healthcare CSV there."
        )
    frame = pd.read_csv(DATASET, nrows=limit)
    return frame.to_dict("records")


# Prints a section heading.
def section(title):
    print()
    print("=" * 78)
    print(title)
    print("=" * 78)


# ---------------------------------------------------------------------------
# 1. Tier distribution
# ---------------------------------------------------------------------------

# TEST 1: score every record and count how many are LOW, MEDIUM and HIGH.
def bench_tier_distribution(records, written):
    """Score the whole corpus and report the tier split."""
    section("1. TIER DISTRIBUTION OVER THE FULL CORPUS")

    start = time.perf_counter()
    scores = [compute_sensitivity_score(record) for record in records]
    elapsed = time.perf_counter() - start
    tiers = [map_to_tier(score) for score in scores]

    total = len(scores)
    print(f"  scored {total:,} records in {elapsed:.2f}s "
          f"({total / elapsed:,.0f} records/sec)")
    print()
    print(f"  {'tier':16} {'count':>8} {'share':>8} {'cipher':>14} "
          f"{'anchor':>8}")
    print("  " + "-" * 60)

    rows = []
    for tier in (1, 2, 3):
        count = tiers.count(tier)
        policy = TIER_POLICIES[tier]
        share = count / total if total else 0.0
        print(f"  {tier} {TIER_NAMES[tier]:14} {count:>8,} {share:>7.1%} "
              f"{policy['cipher']:>14} {policy['anchor_interval']:>8}")
        rows.append({
            "tier": tier,
            "tier_name": TIER_NAMES[tier],
            "count": count,
            "share": round(share, 6),
            "cipher": policy["cipher"],
            "key_bits": policy["key_bits"],
            "key_wrap": policy["key_wrap"],
            "anchor_interval": policy["anchor_interval"],
        })

    print()
    print(f"  score  min {min(scores):.4f}  mean {statistics.fmean(scores):.4f}  "
          f"median {statistics.median(scores):.4f}  max {max(scores):.4f}  "
          f"stdev {statistics.stdev(scores):.4f}")

    written.append(write_csv(
        RESULTS_DIR / "tier_distribution.csv", rows,
        ["tier", "tier_name", "count", "share", "cipher", "key_bits",
         "key_wrap", "anchor_interval"],
    ))

    # Histogram bins, enough to plot a distribution without shipping 55k rows.
    bin_count = 50
    bins = [0] * bin_count
    for score in scores:
        index = min(bin_count - 1, int(score * bin_count))
        bins[index] += 1
    hist_rows = [
        {
            "bin_start": round(i / bin_count, 4),
            "bin_end": round((i + 1) / bin_count, 4),
            "count": count,
            "share": round(count / total, 6),
        }
        for i, count in enumerate(bins)
    ]
    written.append(write_csv(
        RESULTS_DIR / "score_histogram.csv", hist_rows,
        ["bin_start", "bin_end", "count", "share"],
    ))

    return scores, tiers


# ---------------------------------------------------------------------------
# 2. Component contribution
# ---------------------------------------------------------------------------

# TEST 2: how much each of the four parts adds to the sensitivity score.
def bench_components(records, written, sample):
    """Mean weighted contribution of each score component."""
    section("2. COMPONENT CONTRIBUTION")

    subset = records[:sample]
    totals = {"F": [], "C": [], "R": [], "V": []}
    for record in subset:
        report = explain(record)
        for name in totals:
            totals[name].append(report["components"][name]["weighted"])

    print(f"  over {len(subset):,} records")
    print()
    print(f"  {'':2} {'component':22} {'weight':>7} {'mean':>9} {'share of SS':>12}")
    print("  " + "-" * 56)

    grand_total = sum(statistics.fmean(v) for v in totals.values())
    rows = []
    labels = {"F": "field score", "C": "condition score",
              "R": "result score", "V": "vulnerability score"}
    weights = {"F": 0.40, "C": 0.30, "R": 0.20, "V": 0.10}
    for name in ("F", "C", "R", "V"):
        mean = statistics.fmean(totals[name])
        share = mean / grand_total if grand_total else 0.0
        print(f"  {name:2} {labels[name]:22} {weights[name]:>7.2f} "
              f"{mean:>9.4f} {share:>11.1%}")
        rows.append({
            "component": name,
            "label": labels[name],
            "weight": weights[name],
            "mean_weighted": round(mean, 6),
            "share_of_score": round(share, 6),
        })

    written.append(write_csv(
        RESULTS_DIR / "component_contributions.csv", rows,
        ["component", "label", "weight", "mean_weighted", "share_of_score"],
    ))


# ---------------------------------------------------------------------------
# 3. Encryption and decryption throughput
# ---------------------------------------------------------------------------

# TEST 3: time to encrypt and decrypt one record in each tier.
def bench_crypto_throughput(records, tiers, written, sample):
    """Time encryption and decryption, split by tier."""
    section("3. ENCRYPTION AND DECRYPTION THROUGHPUT BY TIER")

    # Group a bounded number of records per tier so every tier gets samples
    # even though the corpus is not evenly split.
    per_tier = max(1, sample // 3)
    buckets = {1: [], 2: [], 3: []}
    for record, tier in zip(records, tiers):
        if len(buckets[tier]) < per_tier:
            buckets[tier].append(record)
        if all(len(b) >= per_tier for b in buckets.values()):
            break

    # A high record cap isolates crypto cost from rotation cost, which is
    # measured separately.
    session = new_session(ttl_seconds=3600, max_records=10**9)

    print(f"  {'tier':16} {'n':>7} {'enc us/rec':>11} {'dec us/rec':>11} "
          f"{'enc rec/s':>11} {'bytes':>8}")
    print("  " + "-" * 70)

    rows = []
    for tier in (1, 2, 3):
        subset = buckets[tier]
        if not subset:
            continue
        payloads = [
            json.dumps(r, ensure_ascii=False, sort_keys=True, default=str
                       ).encode("utf-8")
            for r in subset
        ]
        mean_bytes = statistics.fmean(len(p) for p in payloads)

        start = time.perf_counter()
        envelopes = [
            session.encrypt(f"rec-{tier}-{i}", tier, payload)
            for i, payload in enumerate(payloads)
        ]
        enc_elapsed = time.perf_counter() - start

        start = time.perf_counter()
        for envelope in envelopes:
            session.decrypt(envelope)
        dec_elapsed = time.perf_counter() - start

        n = len(subset)
        enc_us = enc_elapsed / n * 1e6
        dec_us = dec_elapsed / n * 1e6
        print(f"  {tier} {TIER_NAMES[tier]:14} {n:>7,} {enc_us:>11.1f} "
              f"{dec_us:>11.1f} {n / enc_elapsed:>11,.0f} {mean_bytes:>8.0f}")

        rows.append({
            "tier": tier,
            "tier_name": TIER_NAMES[tier],
            "cipher": TIER_POLICIES[tier]["cipher"],
            "key_bits": TIER_POLICIES[tier]["key_bits"],
            "records": n,
            "mean_record_bytes": round(mean_bytes, 1),
            "encrypt_us_per_record": round(enc_us, 3),
            "decrypt_us_per_record": round(dec_us, 3),
            "encrypt_records_per_sec": round(n / enc_elapsed, 1),
            "decrypt_records_per_sec": round(n / dec_elapsed, 1),
        })

    written.append(write_csv(
        RESULTS_DIR / "crypto_throughput.csv", rows,
        ["tier", "tier_name", "cipher", "key_bits", "records",
         "mean_record_bytes", "encrypt_us_per_record", "decrypt_us_per_record",
         "encrypt_records_per_sec", "decrypt_records_per_sec"],
    ))


# ---------------------------------------------------------------------------
# 4. RSA cost, session versus per record
# ---------------------------------------------------------------------------

# TEST 4: our session-key method against using RSA once for every record. This
# is the main speed result.
def bench_rsa_cost(written, counts=(100, 500, 1000)):
    """Compare session based key handling against per record wrapping."""
    section("4. RSA COST, SESSION BASED VERSUS PER RECORD")

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from ahe_dha.session_keys import _oaep

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    payload = b'{"Name": "Priya Nair", "Medical Condition": "Arthritis"}'

    print(f"  {'n':>6} {'path':16} {'RSA ops':>8} {'key bytes':>11} "
          f"{'write s':>9} {'read s':>9}")
    print("  " + "-" * 66)

    rows = []
    for n in counts:
        # Our way: one RSA operation to write, one to read.
        # Session based: one wrap on write, one unwrap on read.
        session = new_session(ttl_seconds=3600, max_records=10**9)
        start = time.perf_counter()
        envelope = wrap_session(session, public_key)
        sealed = [session.encrypt(f"rec-{i}", 3, payload) for i in range(n)]
        session_write = time.perf_counter() - start
        wrapped_bytes = len(bytes.fromhex(envelope["wrapped_secret"]))

        start = time.perf_counter()
        restored = unwrap_session(envelope, private_key)
        for item in sealed:
            restored.decrypt(item)
        session_read = time.perf_counter() - start

        # The naive way: an RSA operation for every single record.
        # Per record: one wrap and one unwrap for every record.
        start = time.perf_counter()
        naive = []
        for i in range(n):
            key = AESGCM.generate_key(bit_length=256)
            nonce = os.urandom(12)
            ciphertext = AESGCM(key).encrypt(nonce, payload, None)
            naive.append((public_key.encrypt(key, _oaep()), nonce, ciphertext))
        naive_write = time.perf_counter() - start

        start = time.perf_counter()
        for wrapped_key, nonce, ciphertext in naive:
            key = private_key.decrypt(wrapped_key, _oaep())
            AESGCM(key).decrypt(nonce, ciphertext, None)
        naive_read = time.perf_counter() - start

        print(f"  {n:>6,} {'per record':16} {n * 2:>8,} "
              f"{n * wrapped_bytes:>11,} {naive_write:>9.3f} "
              f"{naive_read:>9.3f}")
        print(f"  {'':>6} {'session based':16} {2:>8,} "
              f"{wrapped_bytes:>11,} {session_write:>9.3f} "
              f"{session_read:>9.3f}")

        rows.append({
            "records": n,
            "path": "per_record",
            "rsa_ops": n * 2,
            "rsa_ops_write": n,
            "rsa_ops_read": n,
            "stored_key_bytes": n * wrapped_bytes,
            "write_seconds": round(naive_write, 6),
            "read_seconds": round(naive_read, 6),
        })
        rows.append({
            "records": n,
            "path": "session_based",
            "rsa_ops": 2,
            "rsa_ops_write": 1,
            "rsa_ops_read": 1,
            "stored_key_bytes": wrapped_bytes,
            "write_seconds": round(session_write, 6),
            "read_seconds": round(session_read, 6),
        })

        print(f"  {'':>6} {'read speedup':16} "
              f"{naive_read / session_read:>8.1f}x")
        print()

    written.append(write_csv(
        RESULTS_DIR / "rsa_cost.csv", rows,
        ["records", "path", "rsa_ops", "rsa_ops_write", "rsa_ops_read",
         "stored_key_bytes", "write_seconds", "read_seconds"],
    ))


# ---------------------------------------------------------------------------
# 5. Session rotation over the corpus
# ---------------------------------------------------------------------------

# TEST 5: how many sessions the whole dataset needs for different session sizes.
def bench_rotation(total_records, written):
    """How many sessions and RSA operations the whole corpus costs."""
    section("5. SESSION ROTATION OVER THE FULL CORPUS")

    from ahe_dha import DEFAULT_MAX_RECORDS

    print(f"  {'max records/session':24} {'sessions':>10} {'RSA wraps':>11} "
          f"{'vs per record':>14}")
    print("  " + "-" * 64)

    rows = []
    for cap in (100, 500, DEFAULT_MAX_RECORDS, 5000, 10000):
        sessions = -(-total_records // cap)  # ceiling division
        reduction = total_records / sessions
        marker = "  <- default" if cap == DEFAULT_MAX_RECORDS else ""
        print(f"  {cap:<24,} {sessions:>10,} {sessions:>11,} "
              f"{reduction:>13.0f}x{marker}")
        rows.append({
            "max_records_per_session": cap,
            "corpus_records": total_records,
            "sessions_needed": sessions,
            "rsa_wraps": sessions,
            "rsa_wraps_per_record_path": total_records,
            "reduction_factor": round(reduction, 2),
            "is_default": cap == DEFAULT_MAX_RECORDS,
        })

    written.append(write_csv(
        RESULTS_DIR / "session_rotation.csv", rows,
        ["max_records_per_session", "corpus_records", "sessions_needed",
         "rsa_wraps", "rsa_wraps_per_record_path", "reduction_factor",
         "is_default"],
    ))


# ---------------------------------------------------------------------------
# 6. Anchor chain scaling
# ---------------------------------------------------------------------------

# TEST 6: time to build and check hash chains of growing length.
def bench_anchor_scaling(written, sizes=ANCHOR_SIZES):
    """Build and verify time against chain length."""
    section("6. ANCHOR CHAIN SCALING")

    print(f"  {'records':>9} {'build s':>9} {'verify s':>10} "
          f"{'build us/rec':>13} {'verify us/rec':>14}")
    print("  " + "-" * 60)

    rows = []
    for size in sizes:
        digests = [ciphertext_digest(f"record-{i}".encode()) for i in range(size)]

        chain = AnchorChain()
        start = time.perf_counter()
        for i, digest in enumerate(digests):
            chain.append(digest, f"2026-08-03T09:{i % 60:02d}:00+00:00",
                         f"patient_{i % 100:03d}", f"rec-{i:06d}", (i % 3) + 1)
        build = time.perf_counter() - start

        start = time.perf_counter()
        intact = chain.verify_chain()
        verify = time.perf_counter() - start

        print(f"  {size:>9,} {build:>9.4f} {verify:>10.4f} "
              f"{build / size * 1e6:>13.2f} {verify / size * 1e6:>14.2f}")

        rows.append({
            "records": size,
            "build_seconds": round(build, 6),
            "verify_seconds": round(verify, 6),
            "build_us_per_record": round(build / size * 1e6, 3),
            "verify_us_per_record": round(verify / size * 1e6, 3),
            "intact": intact,
        })

    written.append(write_csv(
        RESULTS_DIR / "anchor_scaling.csv", rows,
        ["records", "build_seconds", "verify_seconds", "build_us_per_record",
         "verify_us_per_record", "intact"],
    ))


# ---------------------------------------------------------------------------
# 7. Access decision matrix over the real corpus
# ---------------------------------------------------------------------------

# TEST 7: for each user type, what share of records they are allowed to read.
def bench_access_matrix(scores, tiers, written):
    """Share of the real corpus each requester profile can reach."""
    section("7. ACCESS DECISION MATRIX OVER THE REAL CORPUS")

    total = len(scores)
    by_tier_total = {t: tiers.count(t) for t in (1, 2, 3)}

    print(f"  {'role':16} {'purpose':12} {'reg':6} {'W':>7} "
          f"{'LOW':>7} {'MEDIUM':>7} {'HIGH':>7} {'corpus':>8}")
    print("  " + "-" * 76)

    rows = []
    for role, purpose, regulation in REQUESTERS:
        weight = access_weight(role, purpose, regulation)

        granted_total = 0
        granted_by_tier = {1: 0, 2: 0, 3: 0}
        for score, tier in zip(scores, tiers):
            if weight >= required_threshold(score):
                granted_total += 1
                granted_by_tier[tier] += 1

        shares = {
            t: (granted_by_tier[t] / by_tier_total[t]) if by_tier_total[t] else 0.0
            for t in (1, 2, 3)
        }
        corpus_share = granted_total / total

        print(f"  {role:16} {purpose:12} {regulation:6} {weight:>7.4f} "
              f"{shares[1]:>6.1%} {shares[2]:>7.1%} {shares[3]:>7.1%} "
              f"{corpus_share:>7.1%}")

        rows.append({
            "role": role,
            "purpose": purpose,
            "regulation": regulation,
            "weight": weight,
            "granted_low": granted_by_tier[1],
            "granted_medium": granted_by_tier[2],
            "granted_high": granted_by_tier[3],
            "share_low": round(shares[1], 6),
            "share_medium": round(shares[2], 6),
            "share_high": round(shares[3], 6),
            "granted_total": granted_total,
            "share_of_corpus": round(corpus_share, 6),
        })

    print()
    print(f"  alpha {ALPHA}  beta {BETA}  gamma {GAMMA}")
    print(f"  corpus: {total:,} records "
          f"(LOW {by_tier_total[1]:,}, MEDIUM {by_tier_total[2]:,}, "
          f"HIGH {by_tier_total[3]:,})")

    written.append(write_csv(
        RESULTS_DIR / "access_matrix.csv", rows,
        ["role", "purpose", "regulation", "weight", "granted_low",
         "granted_medium", "granted_high", "share_low", "share_medium",
         "share_high", "granted_total", "share_of_corpus"],
    ))


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

# Runs all the tests and lists the files written.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=int, default=DEFAULT_SAMPLE,
                        help=f"records in timing runs (default {DEFAULT_SAMPLE})")
    parser.add_argument("--all", action="store_true",
                        help="use every record in the timing runs")
    parser.add_argument("--limit", type=int, default=None,
                        help="load only the first N records of the corpus")
    parser.add_argument("--raw-scores", action="store_true",
                        help="also write the per record scores")
    args = parser.parse_args()

    print()
    print("AHE-DHA offline benchmark suite")
    print(f"dataset: {DATASET}")

    started = time.perf_counter()
    records = load_dataset(args.limit)
    print(f"loaded {len(records):,} records")

    sample = len(records) if args.all else min(args.sample, len(records))
    written = []

    scores, tiers = bench_tier_distribution(records, written)
    bench_components(records, written, sample)
    bench_crypto_throughput(records, tiers, written, sample)
    bench_rsa_cost(written)
    bench_rotation(len(records), written)
    bench_anchor_scaling(written)
    bench_access_matrix(scores, tiers, written)

    if args.raw_scores:
        rows = [
            {"index": i, "score": s, "tier": t, "tier_name": TIER_NAMES[t]}
            for i, (s, t) in enumerate(zip(scores, tiers))
        ]
        written.append(write_csv(
            RESULTS_DIR / "raw_scores.csv", rows,
            ["index", "score", "tier", "tier_name"],
        ))

    section("OUTPUT")
    for path in written:
        size = path.stat().st_size
        print(f"  {str(path.relative_to(PROJECT_ROOT)):44} {size:>9,} bytes")
    print()
    print(f"  total runtime {time.perf_counter() - started:.1f}s")
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
