# FILE IN ONE LINE: decides who may read a record. This is Parameter 4 of
# AHE-DHA.
# The requester gets a score W from their role, their purpose and the law that
# applies. The record sets a bar T from its sensitivity. Access is granted when
# W is at least T.
# W = 0.50 x role + 0.30 x purpose + 0.20 x regulation. T = 0.30 + 0.45 x
# sensitivity.
# Jury note: all these numbers are our own design judgement and are not yet
# validated with doctors or a standard.
"""
AHE-DHA parameter 4: Access Sensitivity Weights (alpha, beta, gamma).

Decides whether a request to read a record is granted. The decision is not a
fixed role check. It weighs how trustworthy the request is against how much
trust the specific record demands, so the same requester can be granted a low
sensitivity record and refused a high sensitivity one.

Two halves
----------
1. Request weight W, how trustworthy this request is, in [0,1]:

       W = alpha*R + beta*P + gamma*C

   R   Role trust. What the requester is. A patient reading their own chart
       ranks highest, an unknown role lowest.
   P   Purpose fit. Why they are asking. Treatment and emergency rank above
       billing and research.
   C   Regulation allowance. Which regime governs the record. A stricter
       regime contributes less, so it is harder to clear the bar.

   alpha + beta + gamma = 1, so W stays in [0,1].

2. Required threshold T, how much trust this record demands, from the
   parameter 1 sensitivity score:

       T(SS) = THRESHOLD_BASE + THRESHOLD_SLOPE * SS

   Access is granted when W >= T(SS).

Why the threshold moves rather than the weight
----------------------------------------------
An earlier prototype folded (1 - SS) into W itself. That conflates two
different things: how much the framework trusts the requester, and how much
protection the data needs. Separating them means W can be computed once per
requester and reused across records, and the results section can report a
single decision matrix of requesters against tiers. It also makes the policy
auditable, since a denial states both numbers rather than one blended score.

Two rules sit outside the arithmetic
------------------------------------
Data subject access. A patient reading their own record is always granted.
This is a right under both HIPAA and GDPR, not a score to be cleared.

Emergency break-glass. A clinical role in a declared emergency is granted even
when W falls short. The grant is flagged in the decision so the audit trail
records that an override was used. Non-clinical roles get no override.

Defaults below are placeholders pending the sensitivity analysis in the paper.
The weights and the two threshold constants are the tuning knobs.
"""

from collections.abc import Mapping

try:
    from .sensitivity import (
        TIER_NAMES,
        classify_record,
        compute_sensitivity_score,
        map_to_tier,
    )
except ImportError:  # pragma: no cover - direct script execution
    # Allows `python ahe_dha/access.py` as well as `python -m ahe_dha.access`.
    from sensitivity import (
        TIER_NAMES,
        classify_record,
        compute_sensitivity_score,
        map_to_tier,
    )


# ---------------------------------------------------------------------------
# Component weights
# ---------------------------------------------------------------------------

#: alpha. Weight of role trust. Highest, because who is asking is the single
#: strongest predictor of whether access is legitimate.
# How much each part counts in W. Role matters most.
ALPHA = 0.50

#: beta. Weight of purpose fit. Refines the role, since the same clinician
#: asking for treatment and for research is not the same request.
BETA = 0.30

#: gamma. Weight of regulation allowance. Lowest, because it shifts every
#: request under a regime equally rather than distinguishing between them.
GAMMA = 0.20

#: Threshold at zero sensitivity. The floor any request must clear.
# The bar starts at 0.30 for harmless data and rises to 0.75 for the most
# sensitive.
THRESHOLD_BASE = 0.30

#: How much the threshold rises across the full sensitivity range. With the
#: base above, T runs from 0.30 at SS=0 to 0.75 at SS=1.
THRESHOLD_SLOPE = 0.45

#: Decimal places for every value this module reports.
SCORE_PRECISION = 4


# ---------------------------------------------------------------------------
# Component lookups
# ---------------------------------------------------------------------------

#: R. Role trust. Keys are lowercased for case insensitive lookup.
#:
#: These score the role *alone*, with no claim of ownership attached. The
#: data subject access right is a separate, absolute rule (see is_owner in
#: evaluate_access), so a patient reading their own chart never consults this
#: table at all.
#:
#: That distinction is why "patient" is low rather than high. It previously
#: sat at 1.00, on the reading that a patient reading their own chart is the
#: most trusted case. But ownership was already granted unconditionally
#: elsewhere, so the 1.00 only ever applied to a patient requesting *someone
#: else's* record, and it let them clear every threshold in the range:
#:
#:     W = 0.50(1.00) + 0.30(1.00) + 0.20(0.55) = 0.91  vs  T <= 0.75
#:
#: A patient with no relationship to a record has less claim on it than an
#: admin doing billing or a researcher with an approved purpose, so they now
#: rank below both, and above only an unrecognised role.
# Trust in each role. "patient" is low on purpose: this is a patient asking for
# SOMEONE ELSE's record. Reading your own record is allowed by a separate rule
# further down.
ROLE_TRUST = {
    "treating_doctor": 0.90,
    "doctor": 0.75,
    "nurse": 0.60,
    "pharmacist": 0.50,
    "researcher": 0.30,
    "admin": 0.25,
    "patient": 0.20,
}

#: Trust given to a role that is not in ROLE_TRUST. Low by design, so an
#: unrecognised role is refused rather than defaulted into access.
# A role we do not know gets almost no trust.
UNKNOWN_ROLE_TRUST = 0.10

#: Roles permitted to invoke emergency break-glass.
# Roles that may use the emergency override.
CLINICAL_ROLES = frozenset(
    {"patient", "treating_doctor", "doctor", "nurse", "pharmacist"}
)

#: P. Purpose fit. Keys are lowercased for case insensitive lookup.
# How well the stated reason fits. Treatment is highest, research low.
PURPOSE_FIT = {
    "treatment": 1.00,
    "emergency": 0.95,
    "diagnosis": 0.90,
    "billing": 0.50,
    "audit": 0.45,
    "research": 0.35,
}

#: Fit given to a purpose that is not stated or not recognised.
UNKNOWN_PURPOSE_FIT = 0.20

#: C. Regulation allowance. A stricter regime allows less, so it contributes
#: less to W and makes the bar harder to clear.
# Stricter privacy laws (GDPR) give a lower value, which makes access harder.
REGULATION_ALLOWANCE = {
    "hipaa": 0.55,
    "gdpr": 0.45,
    "dpdp": 0.50,
    "none": 0.70,
}

#: Allowance for an unrecognised regime. Matches "none", since no named
#: regime means no additional restriction is known to apply.
DEFAULT_REGULATION_ALLOWANCE = 0.70


# Error raised for bad input.
class AccessError(Exception):
    """Raised when access parameters are malformed."""


# Safety check when the program starts: the three weights must add up to 1.
def _validate_weights():
    """Fail loudly at import if alpha, beta and gamma do not sum to 1."""
    total = ALPHA + BETA + GAMMA
    if abs(total - 1.0) > 1e-9:
        raise AccessError(
            f"ALPHA + BETA + GAMMA must equal 1, got {total}"
        )


_validate_weights()


# ---------------------------------------------------------------------------
# Components
# ---------------------------------------------------------------------------

# Helper: lowercases and trims a word before looking it up.
def _key(value):
    """Normalise a lookup key to a lowercase stripped string."""
    if value is None:
        return None
    return str(value).strip().lower()


# Looks up the trust value of a role.
def role_trust(role):
    """Component R. Returns (score, detail)."""
    key = _key(role)
    if key in ROLE_TRUST:
        return ROLE_TRUST[key], {"value": key, "matched": True}
    return UNKNOWN_ROLE_TRUST, {
        "value": key,
        "matched": False,
        "reason": "unknown role",
    }


# Looks up the value of a purpose.
def purpose_fit(purpose):
    """Component P. Returns (score, detail)."""
    key = _key(purpose)
    if key in PURPOSE_FIT:
        return PURPOSE_FIT[key], {"value": key, "matched": True}
    return UNKNOWN_PURPOSE_FIT, {
        "value": key,
        "matched": False,
        "reason": "unstated or unknown purpose",
    }


# Looks up the value of a regulation.
def regulation_allowance(regulation):
    """Component C. Returns (score, detail)."""
    key = _key(regulation)
    if key in REGULATION_ALLOWANCE:
        return REGULATION_ALLOWANCE[key], {"value": key, "matched": True}
    return DEFAULT_REGULATION_ALLOWANCE, {
        "value": key,
        "matched": False,
        "reason": "unknown regime, no additional restriction applied",
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# Calculates the requester score W.
def access_weight(role, purpose="treatment", regulation="HIPAA"):
    """
    Compute the request weight W for a requester.

    W = alpha*R + beta*P + gamma*C, in [0,1]. Independent of any particular
    record, so it can be computed once per requester and reused.
    """
    r, _ = role_trust(role)
    p, _ = purpose_fit(purpose)
    c, _ = regulation_allowance(regulation)
    return round(ALPHA * r + BETA * p + GAMMA * c, SCORE_PRECISION)


# Calculates the bar T for a given sensitivity, kept between 0 and 1.
def required_threshold(sensitivity_score):
    """
    Threshold a request must clear for a record of this sensitivity.

    T(SS) = THRESHOLD_BASE + THRESHOLD_SLOPE * SS, clamped to [0,1].
    """
    value = THRESHOLD_BASE + THRESHOLD_SLOPE * float(sensitivity_score)
    return round(min(1.0, max(0.0, value)), SCORE_PRECISION)


# Accepts either a full record or just its sensitivity score.
def _resolve_subject(subject):
    """
    Accept either a record mapping or a precomputed sensitivity score.

    Returns (score, tier). Passing a score avoids rescoring the same record
    once per requester when building a decision matrix.
    """
    if isinstance(subject, Mapping):
        score, tier, _ = classify_record(subject)
        return score, tier
    try:
        score = round(float(subject), SCORE_PRECISION)
    except (TypeError, ValueError):
        raise AccessError(
            f"subject must be a record mapping or a numeric score, "
            f"got {type(subject).__name__}"
        )
    return score, map_to_tier(score)


# The main decision. Returns yes or no together with every number used, so each
# refusal can be explained.
def evaluate_access(
    subject,
    role,
    purpose="treatment",
    regulation="HIPAA",
    is_owner=False,
    emergency=False,
):
    """
    Decide one access request and return the full reasoning.

    subject is a record mapping or a precomputed sensitivity score.
    is_owner marks the requester as the data subject of this record.
    emergency marks a declared emergency, enabling break-glass for clinical
    roles.

    The returned dict carries both numbers behind the decision, the component
    breakdown, and which rule decided it. Used by the audit view and by the
    results section of the paper.
    """
    score, tier = _resolve_subject(subject)
    threshold = required_threshold(score)

    r, r_detail = role_trust(role)
    p, p_detail = purpose_fit(purpose)
    c, c_detail = regulation_allowance(regulation)
    weight = round(ALPHA * r + BETA * p + GAMMA * c, SCORE_PRECISION)

    # Rule 1: the patient who owns the record may always read it.
    # Rule 1: data subject access right. Not a score to be cleared.
    if is_owner:
        granted, rule, override = True, "data subject access right", False
    # Rule 2: otherwise the score must reach the bar.
    # Rule 2: the arithmetic.
    elif weight >= threshold:
        granted, rule, override = True, "weight meets threshold", False
    # Rule 3: in an emergency, clinical staff get in anyway. The reply marks
    # this as an override.
    # Jury note: the override is only flagged in the reply. It is not saved to
    # any log.
    # Rule 3: emergency break-glass, clinical roles only.
    elif emergency and _key(role) in CLINICAL_ROLES:
        granted, rule, override = True, "emergency break-glass", True
    else:
        granted, rule, override = False, "weight below threshold", False

    return {
        "granted": granted,
        "rule": rule,
        "override": override,
        "weight": weight,
        "threshold": threshold,
        "margin": round(weight - threshold, SCORE_PRECISION),
        "sensitivity_score": score,
        "tier": tier,
        "tier_name": TIER_NAMES[tier],
        "formula": "W = 0.50*R + 0.30*P + 0.20*C,  "
                   "T(SS) = 0.30 + 0.45*SS,  grant if W >= T",
        "components": {
            "R": {
                "label": "role trust",
                "raw": r,
                "weight": ALPHA,
                "weighted": round(ALPHA * r, SCORE_PRECISION),
                "detail": r_detail,
            },
            "P": {
                "label": "purpose fit",
                "raw": p,
                "weight": BETA,
                "weighted": round(BETA * p, SCORE_PRECISION),
                "detail": p_detail,
            },
            "C": {
                "label": "regulation allowance",
                "raw": c,
                "weight": GAMMA,
                "weighted": round(GAMMA * c, SCORE_PRECISION),
                "detail": c_detail,
            },
        },
        "request": {
            "role": _key(role),
            "purpose": _key(purpose),
            "regulation": _key(regulation),
            "is_owner": bool(is_owner),
            "emergency": bool(emergency),
        },
    }


# Short version that returns only True or False.
def check_access(
    subject,
    role,
    purpose="treatment",
    regulation="HIPAA",
    is_owner=False,
    emergency=False,
):
    """Return True if the request is granted. Convenience over evaluate_access."""
    return evaluate_access(
        subject, role, purpose, regulation, is_owner, emergency
    )["granted"]


# ---------------------------------------------------------------------------
# Self test
# ---------------------------------------------------------------------------

# Test helper: prints PASS or FAIL.
def _check(results, label, condition, detail=""):
    """Record and print one assertion."""
    results.append(bool(condition))
    mark = "PASS" if condition else "FAIL"
    suffix = f"  {detail}" if detail else ""
    print(f"  [{mark}] {label}{suffix}")
    return bool(condition)


# Built-in test of the scoring, the bar, the decision table and the two special
# rules.
def _self_test():
    """Exercise weights, thresholds, the decision matrix and both overrides."""
    import json

    results = []
    print()
    print("AHE-DHA parameter 4: Access Sensitivity Weights")
    print(f"alpha {ALPHA}  beta {BETA}  gamma {GAMMA}")
    print(f"T(SS) = {THRESHOLD_BASE} + {THRESHOLD_SLOPE}*SS")
    print()

    # The three reference records from parameter 1.
    high = {
        "Name": "Aarav Menon", "Age": 14, "Gender": "Male", "Blood Type": "O+",
        "Medical Condition": "Cancer", "Date of Admission": "2024-03-11",
        "Doctor": "Dr. Leena Rao", "Hospital": "Fortis Bangalore",
        "Insurance Provider": "Star Health", "Billing Amount": 48250.75,
        "Room Number": 312, "Admission Type": "Emergency",
        "Discharge Date": "2024-04-02", "Medication": "Cisplatin",
        "Test Results": "Abnormal",
    }
    medium = dict(high, **{
        "Name": "Priya Nair", "Age": 41, "Medical Condition": "Arthritis",
        "Test Results": "Normal", "Medication": "Ibuprofen",
    })
    low = {"Age": 41, "Gender": "Female", "Admission Type": "Urgent",
           "Room Number": 205}

    subjects = []
    for label, record in (("HIGH", high), ("MEDIUM", medium), ("LOW", low)):
        score, tier, _ = classify_record(record)
        subjects.append((label, score, tier))

    # Test 1: the weights add to 1 and the bar rises with sensitivity.
    # -- 1. weights and thresholds ----------------------------------------
    print("=" * 74)
    print("1. WEIGHTS AND THRESHOLDS")
    print("=" * 74)
    _check(results, "alpha + beta + gamma equals 1",
           abs(ALPHA + BETA + GAMMA - 1.0) < 1e-9,
           f"{ALPHA + BETA + GAMMA}")

    for label, score, tier in subjects:
        print(f"  {label:6} SS {score:.4f}  ->  T {required_threshold(score):.4f}")

    thresholds = [required_threshold(s) for _, s, _ in subjects]
    _check(results, "threshold rises with sensitivity",
           thresholds == sorted(thresholds, reverse=True))
    _check(results, "threshold stays in [0,1]",
           all(0.0 <= required_threshold(s) <= 1.0
               for s in (0.0, 0.5, 1.0, 2.0, -1.0)))
    _check(results, "weight stays in [0,1]",
           all(0.0 <= access_weight(r, p, g) <= 1.0
               for r in list(ROLE_TRUST) + ["ghost"]
               for p in list(PURPOSE_FIT) + ["ghost"]
               for g in list(REGULATION_ALLOWANCE) + ["ghost"]))
    print()

    # Test 2: the same people against LOW, MEDIUM and HIGH records.
    # -- 2. decision matrix -----------------------------------------------
    print("=" * 74)
    print("2. DECISION MATRIX, SAME REQUESTER ACROSS TIERS")
    print("=" * 74)
    requesters = [
        ("treating_doctor", "treatment", "HIPAA"),
        ("doctor", "treatment", "HIPAA"),
        ("nurse", "treatment", "HIPAA"),
        ("pharmacist", "treatment", "HIPAA"),
        ("admin", "billing", "HIPAA"),
        ("researcher", "research", "HIPAA"),
        ("researcher", "research", "GDPR"),
        ("intruder", "unspecified", "HIPAA"),
    ]

    header = f"  {'role':16} {'purpose':12} {'reg':6} {'W':>7}"
    for label, _, _ in subjects:
        header += f" {label:>8}"
    print(header)
    print("  " + "-" * 70)

    matrix = {}
    for role, purpose, regulation in requesters:
        weight = access_weight(role, purpose, regulation)
        row = f"  {role:16} {purpose:12} {regulation:6} {weight:>7.4f}"
        for label, score, _ in subjects:
            granted = check_access(score, role, purpose, regulation)
            matrix[(role, regulation, label)] = granted
            row += f" {'GRANT' if granted else 'DENY':>8}"
        print(row)
    print()

    _check(results, "treating doctor is granted the HIGH record",
           matrix[("treating_doctor", "HIPAA", "HIGH")])
    _check(results, "researcher is denied the HIGH record",
           not matrix[("researcher", "HIPAA", "HIGH")])
    _check(results, "researcher is granted the LOW record",
           matrix[("researcher", "HIPAA", "LOW")])
    _check(results, "same researcher flips decision across tiers",
           matrix[("researcher", "HIPAA", "LOW")]
           and not matrix[("researcher", "HIPAA", "HIGH")])
    _check(results, "GDPR is stricter than HIPAA for the same researcher",
           access_weight("researcher", "research", "GDPR")
           < access_weight("researcher", "research", "HIPAA"))
    _check(results, "unknown role is denied at every tier",
           not any(matrix[("intruder", "HIPAA", label)]
                   for label, _, _ in subjects))
    print()

    # Test 3: own-record right and emergency override.
    # -- 3. rules outside the arithmetic ----------------------------------
    print("=" * 74)
    print("3. DATA SUBJECT ACCESS AND EMERGENCY BREAK-GLASS")
    print("=" * 74)
    # A patient reading someone else's record is scored on role alone, and
    # must not clear the bar. The data subject right is tested separately
    # below, and is the only thing that grants a patient a record.
    stranger = evaluate_access(high, "patient", "treatment", "HIPAA")
    _check(results, "patient is refused another patient's record",
           stranger["granted"] is False,
           f"W {stranger['weight']:.4f} vs T {stranger['threshold']:.4f}")
    _check(results, "refusal is by arithmetic, not by an override",
           stranger["rule"] == "weight below threshold")
    _check(results, "patient ranks below admin on role alone",
           ROLE_TRUST["patient"] < ROLE_TRUST["admin"])
    _check(results, "patient still outranks an unrecognised role",
           ROLE_TRUST["patient"] > UNKNOWN_ROLE_TRUST)

    owner = evaluate_access(high, "patient", "treatment", "HIPAA", is_owner=True)
    print(f"  owner reading own HIGH record: {owner['rule']}")
    _check(results, "patient is always granted their own record",
           owner["granted"] and not owner["override"])

    high_score = subjects[0][1]
    normal = evaluate_access(high_score, "nurse", "treatment", "HIPAA")
    print(f"  nurse on HIGH, no emergency: W {normal['weight']:.4f} "
          f"vs T {normal['threshold']:.4f} -> "
          f"{'GRANT' if normal['granted'] else 'DENY'}")
    _check(results, "nurse falls short on the HIGH record", not normal["granted"])

    glass = evaluate_access(high_score, "nurse", "emergency", "HIPAA",
                            emergency=True)
    print(f"  nurse on HIGH, emergency:    W {glass['weight']:.4f} "
          f"vs T {glass['threshold']:.4f} -> "
          f"{'GRANT' if glass['granted'] else 'DENY'}  ({glass['rule']})")
    _check(results, "emergency break-glass grants a clinical role",
           glass["granted"] and glass["override"])

    blocked = evaluate_access(high_score, "researcher", "emergency", "HIPAA",
                              emergency=True)
    _check(results, "break-glass does not help a non-clinical role",
           not blocked["granted"], f"rule: {blocked['rule']}")
    _check(results, "override is flagged for the audit trail",
           glass["override"] is True and normal["override"] is False)
    print()

    # Test 4: the printed breakdown of a refusal.
    # -- 4. reporting ------------------------------------------------------
    print("=" * 74)
    print("4. DECISION BREAKDOWN")
    print("=" * 74)
    decision = evaluate_access(high, "researcher", "research", "HIPAA")
    print(f"  {decision['formula']}")
    print()
    print(f"  {'':2}  {'component':22} {'raw':>7} {'weight':>7} {'weighted':>9}")
    for name in ("R", "P", "C"):
        item = decision["components"][name]
        print(f"  {name:2}  {item['label']:22} {item['raw']:>7.4f} "
              f"{item['weight']:>7.2f} {item['weighted']:>9.4f}")
    print(f"  {'':2}  {'request weight W':22} {'':>7} {'':>7} "
          f"{decision['weight']:>9.4f}")
    print(f"  {'':2}  {'required threshold T':22} {'':>7} {'':>7} "
          f"{decision['threshold']:>9.4f}")
    print(f"  {'':2}  {'margin':22} {'':>7} {'':>7} "
          f"{decision['margin']:>9.4f}")
    print()
    print(f"  tier {decision['tier']} {decision['tier_name']}, "
          f"SS {decision['sensitivity_score']:.4f}")
    print(f"  decision: {'GRANT' if decision['granted'] else 'DENY'} "
          f"({decision['rule']})")
    print()

    _check(results, "denial reports both numbers, not one blended score",
           decision["weight"] != decision["threshold"]
           and decision["margin"] < 0)
    _check(results, "decision is JSON serialisable",
           json.loads(json.dumps(decision))["granted"] is False)
    _check(results, "check_access agrees with evaluate_access",
           check_access(high, "researcher", "research", "HIPAA")
           == decision["granted"])
    _check(results, "a record and its score decide identically",
           check_access(high, "doctor") == check_access(high_score, "doctor"))
    print()

    print("=" * 74)
    passed = sum(results)
    print(f"SELF TEST: {passed} of {len(results)} passed")
    print("=" * 74)
    return all(results)


# Run this file directly to execute the test.
if __name__ == "__main__":
    import sys

    sys.exit(0 if _self_test() else 1)
