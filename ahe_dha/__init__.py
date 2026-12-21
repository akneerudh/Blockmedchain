# FILE IN ONE LINE: the front door of the AHE-DHA package. It gathers the
# functions of the four parameter files so the rest of the program can import
# them from one place.
"""
AHE-DHA: Adaptive Hybrid Encryption with Dynamic Hash Anchoring.

Core contribution package for the BlockMedChain framework. Encryption strength
is not fixed. It is selected per record from a Data Sensitivity Score, so that
low risk records are not over-encrypted and high risk records are not under
protected.

The scheme is built from four parameters:

1. Data Sensitivity Score (SS)
   Per record risk value in [0,1]. Drives the encryption tier.
2. Session-Based Symmetric Keys (Ks)
   Short lived AES keys, derived per session rather than stored per record.
3. Time-Chained Hash Anchors (THA)
   Periodic on-chain anchors that chain to the previous anchor, giving
   tamper evidence over time without writing every record to the chain.
4. Access Sensitivity Weights (alpha, beta, gamma)
   Weights applied at access control time to score a request against the
   sensitivity of the data being requested.

Modules
-------
sensitivity
    Parameter 1. Data Sensitivity Score and encryption tier selection.
session_keys
    Parameter 2. Session scoped HKDF derived AES keys, width set by tier.
anchors
    Parameter 3. Time-chained hash anchors and tamper detection.
access
    Parameter 4. Access weights scored against a sensitivity driven threshold.
"""

# Version number of the package.
__version__ = "0.4.0"

# Parameter 4: who may read.
from .access import (
    ALPHA,
    BETA,
    GAMMA,
    THRESHOLD_BASE,
    THRESHOLD_SLOPE,
    AccessError,
    access_weight,
    check_access,
    evaluate_access,
    required_threshold,
)
# Parameter 3: tamper detection.
from .anchors import (
    ANCHOR_SIZE,
    GENESIS_ANCHOR,
    AnchorChain,
    AnchorError,
    ciphertext_digest,
    compute_anchor,
    should_anchor,
)
# Parameter 2: the keys.
from .session_keys import (
    DEFAULT_MAX_RECORDS,
    DEFAULT_TTL_SECONDS,
    Session,
    SessionExpiredError,
    SessionKeyError,
    SessionMismatchError,
    associated_data,
    derivation_info,
    derive_record_key,
    new_session,
    unwrap_session,
    wrap_session,
)
# Parameter 1: how sensitive a record is.
from .sensitivity import (
    FIELD_WEIGHTS,
    TIER_LOW,
    TIER_MEDIUM,
    TIER_HIGH,
    TIER_NAMES,
    TIER_POLICIES,
    classify_record,
    compute_sensitivity_score,
    explain,
    map_to_tier,
)

# The list of names that other files are allowed to use.
__all__ = [
    # Parameter 1: Data Sensitivity Score
    "FIELD_WEIGHTS",
    "TIER_LOW",
    "TIER_MEDIUM",
    "TIER_HIGH",
    "TIER_NAMES",
    "TIER_POLICIES",
    "classify_record",
    "compute_sensitivity_score",
    "explain",
    "map_to_tier",
    # Parameter 2: Session-Based Symmetric Keys
    "DEFAULT_MAX_RECORDS",
    "DEFAULT_TTL_SECONDS",
    "Session",
    "SessionExpiredError",
    "SessionKeyError",
    "SessionMismatchError",
    "associated_data",
    "derivation_info",
    "derive_record_key",
    "new_session",
    "unwrap_session",
    "wrap_session",
    # Parameter 3: Time-Chained Hash Anchors
    "ANCHOR_SIZE",
    "GENESIS_ANCHOR",
    "AnchorChain",
    "AnchorError",
    "ciphertext_digest",
    "compute_anchor",
    "should_anchor",
    # Parameter 4: Access Sensitivity Weights
    "ALPHA",
    "BETA",
    "GAMMA",
    "THRESHOLD_BASE",
    "THRESHOLD_SLOPE",
    "AccessError",
    "access_weight",
    "check_access",
    "evaluate_access",
    "required_threshold",
]
