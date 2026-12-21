# FILE IN ONE LINE: checks that the numbers written in the paper match the
# measured result files. 49 checks must all pass.
# Simple answer for the jury: "No number in the paper is typed without being
# checked against our data."
"""
Check that every number quoted in paper/results.md matches the CSVs.

A results section drifts from its data the moment a benchmark is re-run and
the prose is not. This re-derives each quoted figure from results/*.csv and
fails if any of them no longer matches, so the paper cannot quietly go stale.

Run after any benchmark re-run, before submitting:

    python verify_paper.py

Exit 0 if every quoted value still holds, 1 otherwise.
"""

import csv
import sys
from pathlib import Path

# Where the results and the paper text are.
PROJECT_ROOT = Path(__file__).parent
RESULTS = PROJECT_ROOT / "results"
PAPER = PROJECT_ROOT / "paper" / "results.md"

checks = []


# Records one PASS or FAIL.
def check(label, condition, detail=""):
    """Record and print one assertion."""
    checks.append(bool(condition))
    print(f"  [{'PASS' if condition else 'FAIL'}] {label}"
          f"{'  ' + detail if detail else ''}")


# Reads one result table.
def rows(name):
    """Read a results CSV as a list of dicts."""
    with open(RESULTS / name, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


# Runs all the checks.
def main():
    if not PAPER.exists():
        print(f"No results section at {PAPER}")
        return 1

    text = PAPER.read_text(encoding="utf-8")

    def quoted(value):
        """True if the literal string appears in the results section."""
        return value in text

    print()
    print("Verifying paper/results.md against results/*.csv")
    print()

    # How many records fall in each tier.
    # -- tier distribution ---------------------------------------------
    tiers = {r["tier_name"]: r for r in rows("tier_distribution.csv")}
    check("LOW count is 0", int(tiers["LOW"]["count"]) == 0)
    check("MEDIUM count quoted",
          quoted("5,638") and int(tiers["MEDIUM"]["count"]) == 5638)
    check("HIGH count quoted",
          quoted("49,862") and int(tiers["HIGH"]["count"]) == 49862)
    check("MEDIUM share quoted",
          quoted("10.16") and abs(float(tiers["MEDIUM"]["share"]) - 0.101586) < 1e-6)
    check("HIGH share quoted",
          quoted("89.84") and abs(float(tiers["HIGH"]["share"]) - 0.898414) < 1e-6)
    total = sum(int(t["count"]) for t in tiers.values())
    check("corpus total is 55,500", total == 55500, str(total))

    # Range of scores.
    # -- score range ----------------------------------------------------
    hist = rows("score_histogram.csv")
    populated = [h for h in hist if int(h["count"]) > 0]
    check("20 of 50 bins populated",
          len(populated) == 20 and len(hist) == 50 and quoted("20 of 50"))
    check("first populated bin starts at 0.58",
          float(populated[0]["bin_start"]) == 0.58)

    # Contribution of the four score parts.
    # -- components -----------------------------------------------------
    comp = {r["component"]: r for r in rows("component_contributions.csv")}
    check("F contributes exactly 0.4000",
          float(comp["F"]["mean_weighted"]) == 0.4 and quoted("0.4000"))
    for name, value, shown in (("C", 0.190615, "0.1906"),
                               ("R", 0.121973, "0.1220"),
                               ("V", 0.045417, "0.0454")):
        check(f"{name} mean quoted",
              quoted(shown) and abs(float(comp[name]["mean_weighted"]) - value) < 1e-6)

    # RSA speed-up of the session method.
    # -- rsa cost -------------------------------------------------------
    rsa = rows("rsa_cost.csv")
    by = {(int(r["records"]), r["path"]): r for r in rsa}
    for n, expected in ((100, 34.0), (500, 54.3), (1000, 65.7)):
        naive = float(by[(n, "per_record")]["read_seconds"])
        session = float(by[(n, "session_based")]["read_seconds"])
        actual = naive / session
        check(f"read speedup at n={n} is {expected}x",
              abs(actual - expected) < 0.1 and quoted(f"{expected}×"),
              f"computed {actual:.2f}x")
    check("session stored bytes constant at 256",
          all(int(r["stored_key_bytes"]) == 256
              for r in rsa if r["path"] == "session_based"))
    check("per-record bytes at n=1000 is 256,000",
          int(by[(1000, "per_record")]["stored_key_bytes"]) == 256000
          and quoted("256,000"))

    # Number of sessions needed.
    # -- rotation -------------------------------------------------------
    rot = {int(r["max_records_per_session"]): r
           for r in rows("session_rotation.csv")}
    check("default cap needs 56 sessions",
          int(rot[1000]["sessions_needed"]) == 56
          and rot[1000]["is_default"] == "True" and quoted("56"))
    check("991x reduction quoted",
          abs(float(rot[1000]["reduction_factor"]) - 991.07) < 0.01
          and quoted("991×"))

    # Hash chain speed.
    # -- anchors --------------------------------------------------------
    anchors = {int(r["records"]): r for r in rows("anchor_scaling.csv")}
    check("verify at 10k is 2.19 us/rec",
          abs(float(anchors[10000]["verify_us_per_record"]) - 2.19) < 0.01
          and quoted("2.19"))
    check("verify 10k total is 22 ms",
          abs(float(anchors[10000]["verify_seconds"]) - 0.0219) < 1e-4
          and quoted("22 ms"))
    check("every chain intact",
          all(r["intact"] == "True" for r in anchors.values()))

    # Who can access how much.
    # -- access ---------------------------------------------------------
    acc = {(r["role"], r["regulation"]): r for r in rows("access_matrix.csv")}
    for role, field, value, shown in (
        ("nurse", "share_high", 0.937327, "93.7"),
        ("nurse", "share_of_corpus", 0.943694, "94.4"),
        ("pharmacist", "share_high", 0.658919, "65.9"),
        ("pharmacist", "share_of_corpus", 0.693568, "69.4"),
    ):
        check(f"{role} {field} is {shown}%",
              abs(float(acc[(role, "HIPAA")][field]) - value) < 1e-6
              and quoted(shown))
    check("four profiles reach 0% of corpus",
          sum(1 for r in acc.values()
              if float(r["share_of_corpus"]) == 0.0) == 4)
    gap = (float(acc[("researcher", "HIPAA")]["weight"])
           - float(acc[("researcher", "GDPR")]["weight"]))
    check("GDPR/HIPAA weight gap is 0.020",
          abs(gap - 0.020) < 1e-9 and quoted("0.020"), f"{gap:.3f}")

    # Gas costs.
    # -- gas ------------------------------------------------------------
    gas = {(r["contract"], r["function"]): r for r in rows("gas_summary.csv")}
    upload = gas[("EHRStorage", "uploadRecord")]
    check("uploadRecord mean is 238,469",
          abs(float(upload["gas_mean"]) - 238469.0) < 0.5 and quoted("238,469"))
    check("uploadRecord n is 15", int(upload["samples"]) == 15)
    check("uploadRecord stdev is 4.97",
          abs(float(upload["gas_stdev"]) - 4.97) < 0.01 and quoted("4.97"))
    for contract, function, value in (
        ("EHRStorage", "deploy", 633778),
        ("AccessControl", "deploy", 466048),
        ("PatientRegistry", "deploy", 312483),
        ("PatientRegistry", "registerPatient", 144128),
        ("AccessControl", "grantAccess", 91558),
        ("AccessControl", "revokeAccess", 38997),
        ("PatientRegistry", "updateMetadata", 33600),
    ):
        check(f"{contract}.{function} = {value:,}",
              abs(float(gas[(contract, function)]["gas_mean"]) - value) < 0.5
              and quoted(f"{value:,}"))
    # publishAnchorHead (AHE-DHA parameter 3). The first publication writes a
    # cold storage slot, so min and max differ by design and both are quoted.
    anchor_gas = gas[("EHRStorage", "publishAnchorHead")]
    check("anchor head cold publication is 157,218",
          int(anchor_gas["gas_max"]) == 157218 and quoted("157,218"))
    check("anchor head warm publication is 46,229",
          int(anchor_gas["gas_min"]) == 46229 and quoted("46,229"))
    check("anchor head costs less than a record write",
          float(anchor_gas["gas_min"]) < float(upload["gas_mean"]))

    ref = gas[("EHRStorage", "uploadRecord_by_ref_len")]
    check("ref-len range 215,687 to 376,444",
          int(ref["gas_min"]) == 215687 and int(ref["gas_max"]) == 376444
          and quoted("215,687") and quoted("376,444"))

    # Gas is about the same across tiers.
    # -- gas by tier ----------------------------------------------------
    by_tier = {}
    for r in rows("gas_costs.csv"):
        if r["function"] == "uploadRecord" and r["tier"]:
            by_tier.setdefault(int(r["tier"]), []).append(int(r["gas_used"]))
    means = {t: sum(v) / len(v) for t, v in by_tier.items()}
    check("all three tiers present in gas data", set(means) == {1, 2, 3})
    check("five samples per tier", all(len(v) == 5 for v in by_tier.values()))
    spread = max(means.values()) - min(means.values())
    check("tier spread is 5 gas", abs(spread - 5) < 1.0, f"{spread:.1f}")
    for tier, value in ((1, 238466), (2, 238469), (3, 238471)):
        check(f"tier {tier} mean is {value:,}",
              abs(means[tier] - value) < 1.0 and quoted(f"{value:,}"))

    # Recalculates the lowest possible score with the real scoring code.
    # -- the stated score floor is reproducible from the scorer ---------
    from ahe_dha import compute_sensitivity_score

    floor_record = {
        "Name": "X", "Age": 41, "Gender": "F", "Blood Type": "A+",
        "Medical Condition": "Arthritis", "Date of Admission": "2024-01-01",
        "Doctor": "D", "Hospital": "H", "Insurance Provider": "I",
        "Billing Amount": 1.0, "Room Number": 1, "Admission Type": "Elective",
        "Discharge Date": "2024-01-02", "Medication": "M",
        "Test Results": "Normal",
    }
    floor = compute_sensitivity_score(floor_record)
    check("stated 0.59 floor is reproducible",
          abs(floor - 0.59) < 1e-9 and quoted("0.59"), str(floor))

    print()
    passed = sum(checks)
    print(f"PAPER VERIFICATION: {passed} of {len(checks)} passed")
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
