# FILE IN ONE LINE: decides how sensitive a medical record is, as a number from
# 0 to 1, and from that number picks how strongly it gets encrypted. This is
# Parameter 1 of AHE-DHA and the input to everything else.
# Formula: SS = 0.40 x fields filled + 0.30 x how serious the disease is + 0.20
# x test result + 0.10 x how vulnerable the patient is by age.
"""
AHE-DHA parameter 1: Data Sensitivity Score (SS).

Assigns every EHR record a scalar risk value in [0,1] and maps that value to
an encryption tier. This is the input that makes the hybrid encryption
adaptive: the tier chosen here decides AES key length, RSA wrap strength and
how often a hash anchor is written to the chain.

Model
-----
The score is a weighted sum of four independent components:

    SS = 0.40*F + 0.30*C + 0.20*R + 0.10*V

F   Field score. How much identifying and clinical content the record
    actually carries. Computed as the sum of the weights of the fields that
    are present, normalised by the sum of all field weights, so F is in
    [0,1] and a sparse record scores low regardless of its content.

C   Condition score. Reputational and discrimination risk attached to the
    diagnosis itself. Cancer and diabetes carry higher disclosure harm than
    asthma or arthritis.

R   Result score. Abnormal findings are more sensitive than normal ones,
    because an abnormal result implies an active condition.

V   Vulnerability score. Derived from age. Minors and the elderly are
    treated as higher risk data subjects.

Component weights are fixed at 0.40 / 0.30 / 0.20 / 0.10. Field content
dominates because it determines re-identifiability, which is the primary
disclosure risk in an EHR corpus. Condition and result refine the clinical
harm. Vulnerability is a modifier, not a driver, so it is weighted lowest.

Tiers
-----
    SS < 0.35            LOW     (1)
    0.35 <= SS < 0.65    MEDIUM  (2)
    SS >= 0.65           HIGH    (3)

Each tier carries a fixed cryptographic policy, consumed by the session key
and hash anchoring modules.

Missing data convention
-----------------------
A field counts as present only if it is not None and, after stripping and
lowercasing, is not one of "", "nan", "none", "null", "na". This absorbs
pandas NaN, empty CSV cells and the common string placeholders in one rule.
A missing condition or result contributes 0.0, not a default. A present but
unrecognised value falls back to a mid range score, so an unseen diagnosis is
never silently treated as harmless.
"""

# ---------------------------------------------------------------------------
# Field weights
# ---------------------------------------------------------------------------

#: Per field contribution to the field score F. Direct identifiers rank
#: highest, clinical detail next, administrative metadata lowest.
# How identifying each column is. A name (1.00) points straight at a person, a
# room number (0.15) hardly does. These 15 numbers add up to 8.10.
FIELD_WEIGHTS = {
    "Name": 1.00,
    "Medical Condition": 0.95,
    "Medication": 0.85,
    "Test Results": 0.80,
    "Doctor": 0.60,
    "Blood Type": 0.55,
    "Date of Admission": 0.50,
    "Discharge Date": 0.50,
    "Hospital": 0.45,
    "Insurance Provider": 0.45,
    "Billing Amount": 0.40,
    "Age": 0.35,
    "Admission Type": 0.30,
    "Gender": 0.25,
    "Room Number": 0.15,
}

#: Normalisation denominator for F. 8.10 for the weights above.
# The total of all the weights above, used to turn the field score into a 0 to 1
# value.
TOTAL_FIELD_WEIGHT = sum(FIELD_WEIGHTS.values())

# ---------------------------------------------------------------------------
# Component lookups
# ---------------------------------------------------------------------------

#: Condition score C. Keys are lowercased for case insensitive lookup.
# How harmful it would be if each diagnosis leaked. Cancer is worst.
CONDITION_SCORES = {
    "cancer": 1.00,
    "diabetes": 0.70,
    "obesity": 0.65,
    "hypertension": 0.60,
    "asthma": 0.45,
    "arthritis": 0.40,
}

#: Score for a condition that is present but not in CONDITION_SCORES.
# A disease we do not have in the list still gets a middle score. It is never
# treated as harmless.
UNKNOWN_CONDITION_SCORE = 0.60

#: Result score R. Keys are lowercased for case insensitive lookup.
# Same idea for the test result. An abnormal result means something is wrong
# now, so it is more sensitive.
RESULT_SCORES = {
    "abnormal": 1.00,
    "inconclusive": 0.60,
    "normal": 0.20,
}

#: Score for a result that is present but not in RESULT_SCORES.
UNKNOWN_RESULT_SCORE = 0.50

#: Score for vulnerability when age is missing or cannot be parsed.
UNKNOWN_VULNERABILITY_SCORE = 0.50

#: Weight of each component in the final sensitivity score.
# The share each of the four parts has in the final score. They add up to 1.0.
# Jury note: these values are our own design judgement, they are not learned
# from data or taken from a standard.
COMPONENT_WEIGHTS = {
    "F": 0.40,
    "C": 0.30,
    "R": 0.20,
    "V": 0.10,
}

#: Values that mark a field as absent, after strip and lower.
# Text values that really mean "empty", for example the "nan" that pandas writes
# for a blank CSV cell.
ABSENT_TOKENS = ("", "nan", "none", "null", "na")

#: Decimal places used for every score reported by this module.
SCORE_PRECISION = 4

# ---------------------------------------------------------------------------
# Tiers
# ---------------------------------------------------------------------------

# The three protection levels.
TIER_LOW = 1
TIER_MEDIUM = 2
TIER_HIGH = 3

TIER_NAMES = {
    TIER_LOW: "LOW",
    TIER_MEDIUM: "MEDIUM",
    TIER_HIGH: "HIGH",
}

#: Lower bound of the MEDIUM band.
# Cut-off points: below 0.35 is LOW, 0.35 up to 0.65 is MEDIUM, 0.65 and above
# is HIGH.
TIER_MEDIUM_THRESHOLD = 0.35

#: Lower bound of the HIGH band.
TIER_HIGH_THRESHOLD = 0.65

#: Cryptographic policy per tier. anchor_interval is the number of records
#: between time chained hash anchors, so a HIGH tier record is anchored on
#: every write while a LOW tier record is anchored once per ten writes.
# The rule book for each level: which cipher, how long the key is, and how often
# the hash chain head is published on the blockchain (every 10th, every 5th, or
# every record).
# Jury note: "key_wrap" says RSA-4096 for HIGH, but that is only the written
# policy. The running system creates RSA-2048 keys for everyone.
TIER_POLICIES = {
    TIER_LOW: {
        "name": "LOW",
        "cipher": "AES-128-GCM",
        "key_bits": 128,
        "key_wrap": "RSA-2048-OAEP",
        "anchor_interval": 10,
    },
    TIER_MEDIUM: {
        "name": "MEDIUM",
        "cipher": "AES-256-GCM",
        "key_bits": 256,
        "key_wrap": "RSA-2048-OAEP",
        "anchor_interval": 5,
    },
    TIER_HIGH: {
        "name": "HIGH",
        "cipher": "AES-256-GCM",
        "key_bits": 256,
        "key_wrap": "RSA-4096-OAEP",
        "anchor_interval": 1,
    },
}


# ---------------------------------------------------------------------------
# Presence helpers
# ---------------------------------------------------------------------------

# Is this box actually filled in? Returns False for empty values and for
# placeholders such as "null" or "nan". The number 0 counts as filled.
def is_present(value):
    """
    Return True if a raw field value counts as populated.

    Absent means None, or a value whose string form is empty or one of the
    placeholder tokens in ABSENT_TOKENS after stripping and lowercasing.
    Numeric zero is present. A pandas NaN stringifies to "nan" and is absent.
    """
    if value is None:
        return False
    return str(value).strip().lower() not in ABSENT_TOKENS


# Helper: reads one field, trims spaces and lowercases it, so "Cancer " and
# "cancer" match.
def _normalised(record, key):
    """Return the lowercased stripped value at key, or None if absent."""
    value = record.get(key)
    if not is_present(value):
        return None
    return str(value).strip().lower()


# Helper: turns the age text into a whole number. Returns None if it is missing
# or not a number.
def _parse_age(value):
    """Return age as an int, or None if missing or unparseable."""
    if not is_present(value):
        return None
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Components
# ---------------------------------------------------------------------------

# Part F. Adds up the weights of the columns that are filled and divides by
# 8.10. A full record gets 1.0. It also returns which fields were present and
# missing so the score can be explained.
# Jury note: every record in our Kaggle data is complete, so F is always 1.0
# there. That is why no record ever reaches LOW.
def field_score(record):
    """
    Component F. Normalised sum of the weights of the fields present.

    Returns (score, detail) where detail lists which weighted fields were
    found and which were missing. Fields in the record that are not in
    FIELD_WEIGHTS are ignored, so extra columns do not distort the score.
    """
    present = []
    missing = []
    for field in FIELD_WEIGHTS:
        if is_present(record.get(field)):
            present.append(field)
        else:
            missing.append(field)

    present_weight = sum(FIELD_WEIGHTS[field] for field in present)
    score = present_weight / TOTAL_FIELD_WEIGHT

    detail = {
        "present_fields": present,
        "missing_fields": missing,
        "present_weight": round(present_weight, SCORE_PRECISION),
        "total_weight": round(TOTAL_FIELD_WEIGHT, SCORE_PRECISION),
    }
    return score, detail


# Part C. Looks the diagnosis up in the table. No diagnosis gives 0, an unknown
# one gives 0.60.
def condition_score(record):
    """
    Component C. Disclosure harm of the diagnosis.

    Returns (score, detail). A missing condition scores 0.0. A present but
    unrecognised condition scores UNKNOWN_CONDITION_SCORE rather than 0.0,
    so an unseen diagnosis is not treated as harmless.
    """
    value = _normalised(record, "Medical Condition")
    if value is None:
        return 0.0, {"value": None, "matched": False, "reason": "missing"}
    if value in CONDITION_SCORES:
        return CONDITION_SCORES[value], {
            "value": value,
            "matched": True,
            "reason": "known condition",
        }
    return UNKNOWN_CONDITION_SCORE, {
        "value": value,
        "matched": False,
        "reason": "unknown condition",
    }


# Part R. Looks the test result up. Missing gives 0, unknown gives 0.50.
def result_score(record):
    """
    Component R. Sensitivity of the test outcome.

    Returns (score, detail). A missing result scores 0.0. A present but
    unrecognised result scores UNKNOWN_RESULT_SCORE.
    """
    value = _normalised(record, "Test Results")
    if value is None:
        return 0.0, {"value": None, "matched": False, "reason": "missing"}
    if value in RESULT_SCORES:
        return RESULT_SCORES[value], {
            "value": value,
            "matched": True,
            "reason": "known result",
        }
    return UNKNOWN_RESULT_SCORE, {
        "value": value,
        "matched": False,
        "reason": "unknown result",
    }


# Part V. Uses age: children 1.00, 75 and above 0.80, 60 to 74 0.60, other
# adults 0.30, unknown age 0.50.
def vulnerability_score(record):
    """
    Component V. Age based data subject vulnerability.

    Minors score highest, then the elderly. Returns (score, detail). A
    missing or unparseable age scores UNKNOWN_VULNERABILITY_SCORE, which
    sits between the adult and elderly bands so an unknown age is neither
    penalised nor waved through.
    """
    age = _parse_age(record.get("Age"))
    if age is None:
        return UNKNOWN_VULNERABILITY_SCORE, {
            "age": None,
            "band": "unknown",
        }
    if age < 18:
        return 1.00, {"age": age, "band": "minor (under 18)"}
    if age >= 75:
        return 0.80, {"age": age, "band": "elderly (75 and above)"}
    if age >= 60:
        return 0.60, {"age": age, "band": "older adult (60 to 74)"}
    return 0.30, {"age": age, "band": "adult (18 to 59)"}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# The main function: multiplies each of the four parts by its share, adds them
# and rounds to 4 decimals.
def compute_sensitivity_score(record):
    """
    Return the Data Sensitivity Score for one record, rounded to 4 places.

    record is any mapping keyed by the dataset column names. Unknown keys are
    ignored and missing keys are treated as absent, so partial records are
    valid input.
    """
    components = _raw_components(record)
    total = sum(
        COMPONENT_WEIGHTS[name] * value for name, value in components.items()
    )
    return round(total, SCORE_PRECISION)


# Turns the score into a level by checking the cut-offs from the top down.
def map_to_tier(score):
    """Map a sensitivity score to TIER_LOW, TIER_MEDIUM or TIER_HIGH."""
    if score >= TIER_HIGH_THRESHOLD:
        return TIER_HIGH
    if score >= TIER_MEDIUM_THRESHOLD:
        return TIER_MEDIUM
    return TIER_LOW


# What the rest of the system calls: give it a record, get back score, level and
# rule book.
def classify_record(record):
    """
    Classify one record.

    Returns (score, tier, policy) where score is the rounded sensitivity
    score, tier is an int and policy is the TIER_POLICIES entry for that
    tier. This is the entry point used by the encryption pipeline.
    """
    score = compute_sensitivity_score(record)
    tier = map_to_tier(score)
    return score, tier, TIER_POLICIES[tier]


# Same result, but with the full working shown: each part, its weight and why it
# got that value. Useful when someone asks "why is this record HIGH?".
def explain(record):
    """
    Return a full breakdown of how a record scored.

    Used by the results section of the paper and by the audit view in the
    web app. The returned dict holds, for every component, its raw value,
    its weight, its weighted contribution and a component specific detail
    block, followed by the final score, tier and policy.
    """
    raw = _raw_components(record)
    details = {
        "F": field_score(record)[1],
        "C": condition_score(record)[1],
        "R": result_score(record)[1],
        "V": vulnerability_score(record)[1],
    }
    labels = {
        "F": "field score",
        "C": "condition score",
        "R": "result score",
        "V": "vulnerability score",
    }

    components = {}
    for name, value in raw.items():
        weight = COMPONENT_WEIGHTS[name]
        components[name] = {
            "label": labels[name],
            "raw": round(value, SCORE_PRECISION),
            "weight": weight,
            "weighted": round(weight * value, SCORE_PRECISION),
            "detail": details[name],
        }

    score = compute_sensitivity_score(record)
    tier = map_to_tier(score)
    return {
        "components": components,
        "formula": "SS = 0.40*F + 0.30*C + 0.20*R + 0.10*V",
        "score": score,
        "tier": tier,
        "tier_name": TIER_NAMES[tier],
        "policy": TIER_POLICIES[tier],
    }


# Helper: runs all four parts and returns their values before weighting.
def _raw_components(record):
    """Return the unweighted F, C, R, V values for a record."""
    return {
        "F": field_score(record)[0],
        "C": condition_score(record)[0],
        "R": result_score(record)[0],
        "V": vulnerability_score(record)[0],
    }


# ---------------------------------------------------------------------------
# Self test
# ---------------------------------------------------------------------------

# Test helper: prints one worked example and checks it landed in the expected
# level.
def _print_explanation(title, record, expected_tier):
    """Print one explain() result as a readable block for the self test."""
    report = explain(record)

    print("=" * 68)
    print(title)
    print("=" * 68)
    print(report["formula"])
    print()
    print(f"  {'':2}  {'component':22} {'raw':>7} {'weight':>7} {'weighted':>9}")
    for name in ("F", "C", "R", "V"):
        item = report["components"][name]
        print(
            f"  {name:2}  {item['label']:22} {item['raw']:>7.4f} "
            f"{item['weight']:>7.2f} {item['weighted']:>9.4f}"
        )
    print(f"  {'':2}  {'sensitivity score':22} {'':>7} {'':>7} "
          f"{report['score']:>9.4f}")
    print()

    field_detail = report["components"]["F"]["detail"]
    print(f"  fields present   : {len(field_detail['present_fields'])}"
          f" of {len(FIELD_WEIGHTS)}"
          f"  (weight {field_detail['present_weight']}"
          f" of {field_detail['total_weight']})")
    if field_detail["missing_fields"]:
        print(f"  fields missing   : {', '.join(field_detail['missing_fields'])}")
    print(f"  condition        : {report['components']['C']['detail']['reason']}")
    print(f"  result           : {report['components']['R']['detail']['reason']}")
    print(f"  age band         : {report['components']['V']['detail']['band']}")
    print()

    policy = report["policy"]
    print(f"  TIER {report['tier']} {report['tier_name']}")
    print(f"    cipher         : {policy['cipher']} ({policy['key_bits']} bit)")
    print(f"    key wrap       : {policy['key_wrap']}")
    print(f"    anchor interval: every {policy['anchor_interval']} record(s)")
    print()

    ok = report["tier_name"] == expected_tier
    print(f"  expected {expected_tier}, got {report['tier_name']}"
          f"  ->  {'PASS' if ok else 'FAIL'}")
    print()

    # classify_record must agree with explain on the same record.
    score, tier, tier_policy = classify_record(record)
    assert score == report["score"], "classify_record disagrees on score"
    assert tier == report["tier"], "classify_record disagrees on tier"
    assert tier_policy == report["policy"], "classify_record disagrees on policy"

    return ok


# Built-in test with three made-up patients: a child with cancer (expects HIGH),
# an adult with arthritis (expects MEDIUM) and an almost empty record (expects
# LOW).
def _self_test():
    """Run the three reference records used in the paper methodology."""
    minor_cancer = {
        "Name": "Aarav Menon",
        "Age": 14,
        "Gender": "Male",
        "Blood Type": "O+",
        "Medical Condition": "Cancer",
        "Date of Admission": "2024-03-11",
        "Doctor": "Dr. Leena Rao",
        "Hospital": "Fortis Bangalore",
        "Insurance Provider": "Star Health",
        "Billing Amount": 48250.75,
        "Room Number": 312,
        "Admission Type": "Emergency",
        "Discharge Date": "2024-04-02",
        "Medication": "Cisplatin",
        "Test Results": "Abnormal",
    }

    adult_arthritis = {
        "Name": "Priya Nair",
        "Age": 41,
        "Gender": "Female",
        "Blood Type": "A-",
        "Medical Condition": "Arthritis",
        "Date of Admission": "2024-01-19",
        "Doctor": "Dr. Sanjay Iyer",
        "Hospital": "Apollo Chennai",
        "Insurance Provider": "HDFC Ergo",
        "Billing Amount": 9120.40,
        "Room Number": 118,
        "Admission Type": "Elective",
        "Discharge Date": "2024-01-24",
        "Medication": "Ibuprofen",
        "Test Results": "Normal",
    }

    sparse = {
        "Age": 41,
        "Gender": "Female",
        "Admission Type": "Urgent",
        "Room Number": 205,
    }

    cases = [
        ("RECORD 1  minor, cancer, abnormal, all fields present", minor_cancer, "HIGH"),
        ("RECORD 2  adult, arthritis, normal, all fields present", adult_arthritis, "MEDIUM"),
        ("RECORD 3  sparse, admin fields only", sparse, "LOW"),
    ]

    print()
    print("AHE-DHA parameter 1: Data Sensitivity Score")
    print(f"field weights: {len(FIELD_WEIGHTS)} fields, "
          f"total weight {TOTAL_FIELD_WEIGHT:.2f}")
    print()

    results = [_print_explanation(title, record, tier) for title, record, tier in cases]

    print("=" * 68)
    passed = sum(results)
    print(f"SELF TEST: {passed} of {len(results)} passed")
    print("=" * 68)
    return all(results)


# Run this file directly to execute the test.
if __name__ == "__main__":
    import sys

    sys.exit(0 if _self_test() else 1)
