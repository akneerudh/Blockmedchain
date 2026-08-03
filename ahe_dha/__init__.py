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
"""

__version__ = "0.1.0"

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

__all__ = [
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
]
