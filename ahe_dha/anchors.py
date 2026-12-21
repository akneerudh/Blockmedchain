# FILE IN ONE LINE: tamper detection. This is Parameter 3 of AHE-DHA.
# Every record gets a fingerprint (anchor) calculated from its own data PLUS the
# previous anchor, like links in a chain. Change any old record and every link
# from that point stops matching.
"""
AHE-DHA parameter 3: Time-Chained Hash Anchors (THA).

Gives tamper evidence over a sequence of EHR writes without putting any record
on the blockchain. Each write produces an anchor that commits to the anchor
before it, so the chain behaves like a ledger held off-chain. Only the head
anchor needs to go on-chain.

Anchor formula
--------------
    H(i) = SHA256( H(i-1) || ciphertext_hash || timestamp || patient_id )

    H(-1) is 32 zero bytes, the genesis anchor.

All four inputs are concatenated as raw bytes. ciphertext_hash is the SHA-256
digest of the stored ciphertext, supplied as 32 bytes. timestamp and
patient_id are encoded as UTF-8.

Why chaining matters
--------------------
An anchor commits to its own record and to every record before it. Altering
one stored record changes its ciphertext_hash, which changes its anchor, which
invalidates every anchor after it. So a single on-chain head value proves the
integrity of the entire history behind it, not just the last write.

That is the property that makes this cheap. Writing every record to the chain
costs one transaction per record. Writing only the head costs one transaction
per anchor interval, and still detects any change anywhere in the history.

Anchor intervals
----------------
How often an anchor is written is set by the record's sensitivity tier, from
the parameter 1 policy table. HIGH tier anchors on every record, MEDIUM every
fifth, LOW every tenth. See should_anchor.

Tamper detection
----------------
verify_chain recomputes the whole chain from genesis. detect_tamper reports
the index of the first entry that fails, which localises the damage rather
than only reporting that damage exists. Both catch an altered ciphertext_hash,
timestamp, patient_id, stored anchor or stored previous anchor.
"""

# SHA-256 turns any data into a 32 byte fingerprint. A tiny change in the data
# gives a completely different fingerprint.
import hashlib

try:
    from .sensitivity import TIER_NAMES, TIER_POLICIES
except ImportError:  # pragma: no cover - direct script execution
    # Allows `python ahe_dha/anchors.py` as well as `python -m ahe_dha.anchors`.
    from sensitivity import TIER_NAMES, TIER_POLICIES


#: Width of a SHA-256 digest in bytes. Anchors and ciphertext hashes are both
#: this size.
# Every fingerprint is 32 bytes long.
ANCHOR_SIZE = 32

#: H(-1). The chain starts here, so an empty chain still has a well defined
#: head that can be written on-chain.
# The starting point of the chain: 32 zero bytes, used before the first record.
GENESIS_ANCHOR = b"\x00" * ANCHOR_SIZE


# Error raised for bad anchor data.
class AnchorError(Exception):
    """Raised when anchor input is malformed or a chain fails to load."""


# ---------------------------------------------------------------------------
# Anchor computation
# ---------------------------------------------------------------------------

# The core formula: new anchor = SHA-256 of (previous anchor + encrypted record
# fingerprint + time + patient id).
def compute_anchor(previous_anchor, ciphertext_hash, timestamp, patient_id):
    """
    Compute one anchor.

        H(i) = SHA256( H(i-1) || ciphertext_hash || timestamp || patient_id )

    previous_anchor and ciphertext_hash are 32 raw bytes each. timestamp and
    patient_id are strings, encoded UTF-8. Returns 32 raw bytes.
    """
    if len(previous_anchor) != ANCHOR_SIZE:
        raise AnchorError(
            f"previous_anchor must be {ANCHOR_SIZE} bytes, "
            f"got {len(previous_anchor)}"
        )
    if len(ciphertext_hash) != ANCHOR_SIZE:
        raise AnchorError(
            f"ciphertext_hash must be {ANCHOR_SIZE} bytes, "
            f"got {len(ciphertext_hash)}"
        )

    digest = hashlib.sha256()
    digest.update(previous_anchor)
    digest.update(ciphertext_hash)
    digest.update(str(timestamp).encode("utf-8"))
    digest.update(str(patient_id).encode("utf-8"))
    return digest.digest()


# Fingerprint of the encrypted record. We fingerprint the encrypted form, so
# checking never needs the plain medical data.
def ciphertext_digest(ciphertext):
    """
    Convenience helper. SHA-256 of stored ciphertext, as 32 raw bytes.

    The write path calls this on the ciphertext produced by parameter 2, then
    hands the result to AnchorChain.append.
    """
    return hashlib.sha256(ciphertext).digest()


# Decides whether this record's anchor should go to the blockchain: every 1st,
# 5th or 10th record depending on its level. Writing to a blockchain costs gas,
# so less sensitive data is published less often.
def should_anchor(record_index, tier_policy):
    """
    Decide whether a record at record_index triggers an on-chain anchor write.

    True when record_index modulo the tier's anchor_interval is zero. A HIGH
    tier policy has interval 1 so every record anchors. A LOW tier policy has
    interval 10 so every tenth record anchors.
    """
    interval = tier_policy["anchor_interval"]
    if interval <= 0:
        raise AnchorError(f"anchor_interval must be positive, got {interval}")
    return record_index % interval == 0


# ---------------------------------------------------------------------------
# Chain
# ---------------------------------------------------------------------------

# The chain itself: an ordered list of entries that is only ever added to.
class AnchorChain:
    """
    An append-only chain of time-chained hash anchors.

    Holds the genesis anchor plus one entry per appended record. Entries store
    raw bytes internally. Serialisation hex encodes them, so a chain survives
    a restart as plain JSON.
    """

    # Starts an empty chain.
    def __init__(self):
        self.genesis = GENESIS_ANCHOR
        self.records = []

    # -- append ------------------------------------------------------------

    # Adds one record to the end of the chain and returns the new anchor.
    def append(self, ciphertext_hash, timestamp, patient_id, record_id, tier):
        """
        Chain one record onto the head and return the new anchor as hex.

        ciphertext_hash is 32 raw bytes. The entry keeps the previous anchor
        alongside the new one, so a single entry carries enough to be checked
        against its neighbour.
        """
        previous = self._head_bytes()
        anchor = compute_anchor(previous, ciphertext_hash, timestamp, patient_id)

        self.records.append(
            {
                "index": len(self.records),
                "previous_anchor": previous,
                "ciphertext_hash": bytes(ciphertext_hash),
                "timestamp": timestamp,
                "patient_id": patient_id,
                "record_id": record_id,
                "tier": tier,
                "anchor": anchor,
            }
        )
        return anchor.hex()

    # -- head --------------------------------------------------------------

    # The latest anchor (the "head"). It stands for the whole history, so
    # publishing just this one value protects every record before it.
    def _head_bytes(self):
        """Current anchor as raw bytes. Genesis when the chain is empty."""
        if not self.records:
            return self.genesis
        return self.records[-1]["anchor"]

    def head(self):
        """
        Current anchor as hex. This is the value written to the blockchain.

        An empty chain returns the genesis anchor, so there is always a
        well defined value to publish.
        """
        return self._head_bytes().hex()

    # Removes the newest entries. Used when a later step of an upload fails, so
    # the chain does not keep a record that was never saved.
    def rollback(self, count=1):
        """
        Drop the most recent entries from the tail.

        The chain is append-only in normal operation. This exists for one
        narrow case: an append whose surrounding transaction then failed, so
        the entry was never published and nothing can have chained onto it.
        Using it on an entry whose anchor was already written on-chain would
        silently break the link between the chain and the ledger.

        Returns the number of entries actually removed.
        """
        if count < 0:
            raise AnchorError(f"count must not be negative, got {count}")
        removed = min(count, len(self.records))
        for _ in range(removed):
            self.records.pop()
        return removed

    # -- verification ------------------------------------------------------

    # Walks the chain from the start, recalculates every anchor and returns the
    # position of the first one that does not match. None means nothing was
    # altered.
    def detect_tamper(self):
        """
        Return the index of the first broken link, or None if intact.

        Walks from genesis and recomputes each anchor from the running
        previous value. An entry fails if its stored index is out of
        sequence, its stored previous anchor does not match the running
        value, or its stored anchor does not match the recomputation.
        """
        expected_previous = self.genesis
        for position, entry in enumerate(self.records):
            if entry["index"] != position:
                return position
            if entry["previous_anchor"] != expected_previous:
                return position

            recomputed = compute_anchor(
                expected_previous,
                entry["ciphertext_hash"],
                entry["timestamp"],
                entry["patient_id"],
            )
            if recomputed != entry["anchor"]:
                return position

            expected_previous = entry["anchor"]
        return None

    # Simple yes or no version of the check above.
    def verify_chain(self):
        """Recompute every anchor from genesis. True if all match."""
        return self.detect_tamper() is None

    # -- serialisation -----------------------------------------------------

    # Turns the chain into plain text data so it can be saved to a file.
    def to_dict(self):
        """
        Serialise the chain to plain JSON safe types.

        All byte fields are hex encoded. The result round trips through
        from_dict without changing the head.
        """
        return {
            "genesis": self.genesis.hex(),
            "anchor_size": ANCHOR_SIZE,
            "head": self.head(),
            "length": len(self.records),
            "records": [
                {
                    "index": entry["index"],
                    "previous_anchor": entry["previous_anchor"].hex(),
                    "ciphertext_hash": entry["ciphertext_hash"].hex(),
                    "timestamp": entry["timestamp"],
                    "patient_id": entry["patient_id"],
                    "record_id": entry["record_id"],
                    "tier": entry["tier"],
                    "anchor": entry["anchor"].hex(),
                }
                for entry in self.records
            ],
        }

    # Loads a saved chain back.
    @classmethod
    def from_dict(cls, data):
        """
        Rebuild a chain from to_dict output.

        Byte fields are decoded back from hex. The chain is loaded as stored,
        including any tampering, so a caller can load and then verify rather
        than having a load silently repair the damage.
        """
        chain = cls()
        chain.genesis = bytes.fromhex(data["genesis"])
        if len(chain.genesis) != ANCHOR_SIZE:
            raise AnchorError(
                f"genesis must be {ANCHOR_SIZE} bytes, got {len(chain.genesis)}"
            )

        chain.records = [
            {
                "index": entry["index"],
                "previous_anchor": bytes.fromhex(entry["previous_anchor"]),
                "ciphertext_hash": bytes.fromhex(entry["ciphertext_hash"]),
                "timestamp": entry["timestamp"],
                "patient_id": entry["patient_id"],
                "record_id": entry["record_id"],
                "tier": entry["tier"],
                "anchor": bytes.fromhex(entry["anchor"]),
            }
            for entry in data["records"]
        ]
        return chain

    # -- reporting ---------------------------------------------------------

    # Chain length, and a short printable summary.
    def __len__(self):
        return len(self.records)

    def __repr__(self):
        broken = self.detect_tamper()
        state = "intact" if broken is None else f"broken at {broken}"
        return f"<AnchorChain {len(self.records)} records {state}>"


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


# Built-in test: build 20 records, change one bit in record 7 and check that
# position 7 is reported.
def _self_test():
    """Build, verify, tamper with and round trip a 20 record chain."""
    import os
    from datetime import datetime, timedelta, timezone

    results = []
    record_count = 20
    tamper_index = 7

    print()
    print("AHE-DHA parameter 3: Time-Chained Hash Anchors")
    print("H(i) = SHA256( H(i-1) || ciphertext_hash || timestamp || patient_id )")
    print()

    # Test 1: build a clean chain.
    # -- 1. build ---------------------------------------------------------
    print("=" * 68)
    print(f"1. BUILD A CHAIN OF {record_count} RECORDS")
    print("=" * 68)
    chain = AnchorChain()
    print(f"  genesis head: {chain.head()}")
    _check(results, "empty chain head is genesis",
           chain.head() == GENESIS_ANCHOR.hex())

    base_time = datetime(2026, 8, 3, 9, 0, 0, tzinfo=timezone.utc)
    for i in range(record_count):
        chain.append(
            ciphertext_hash=os.urandom(ANCHOR_SIZE),
            timestamp=(base_time + timedelta(seconds=i * 30)).isoformat(),
            patient_id=f"patient_{i % 4:03d}",
            record_id=f"rec-{i:05d}",
            tier=(i % 3) + 1,
        )

    print(f"  appended {len(chain)} records")
    print(f"  head: {chain.head()}")
    _check(results, "chain length is correct", len(chain) == record_count,
           f"{len(chain)} records")
    _check(results, "verify_chain is True on a fresh chain",
           chain.verify_chain() is True)
    _check(results, "detect_tamper is None on a fresh chain",
           chain.detect_tamper() is None)
    print()

    # Test 2: check how often each level publishes.
    # -- 2. anchor intervals ----------------------------------------------
    print("=" * 68)
    print("2. ANCHOR INTERVALS BY TIER")
    print("=" * 68)
    for tier in (1, 2, 3):
        policy = TIER_POLICIES[tier]
        anchored = [
            i for i in range(record_count) if should_anchor(i, policy)
        ]
        print(f"  tier {tier} {TIER_NAMES[tier]:6} interval "
              f"{policy['anchor_interval']:>2}  "
              f"{len(anchored):>2} of {record_count} records anchor")
    _check(results, "HIGH tier anchors every record",
           all(should_anchor(i, TIER_POLICIES[3]) for i in range(record_count)))
    _check(results, "LOW tier anchors every tenth record",
           [i for i in range(record_count)
            if should_anchor(i, TIER_POLICIES[1])] == [0, 10])
    print()

    # Test 3: tamper with one record and catch it.
    # -- 3. tamper --------------------------------------------------------
    print("=" * 68)
    print(f"3. TAMPER WITH RECORD {tamper_index}")
    print("=" * 68)
    original = chain.records[tamper_index]["ciphertext_hash"]
    mutated = bytearray(original)
    mutated[0] ^= 0x01
    chain.records[tamper_index]["ciphertext_hash"] = bytes(mutated)

    print(f"  flipped one bit of record {tamper_index} ciphertext_hash")
    print(f"    was: {original.hex()[:32]}...")
    print(f"    now: {bytes(mutated).hex()[:32]}...")

    _check(results, "verify_chain is now False",
           chain.verify_chain() is False)
    _check(results, f"detect_tamper returns {tamper_index}",
           chain.detect_tamper() == tamper_index,
           f"got {chain.detect_tamper()}")
    print()

    # Test 3b: undo an append.
    # -- 3b. rollback -----------------------------------------------------
    print("=" * 68)
    print("3b. ROLLBACK OF AN UNPUBLISHED APPEND")
    print("=" * 68)
    rollback_chain = AnchorChain()
    for i in range(3):
        rollback_chain.append(os.urandom(ANCHOR_SIZE), f"t{i}", "patient_000",
                              f"rec-{i}", 3)
    head_before_append = rollback_chain.head()

    rollback_chain.append(os.urandom(ANCHOR_SIZE), "t3", "patient_000",
                          "rec-3", 3)
    _check(results, "append moves the head",
           rollback_chain.head() != head_before_append)

    removed = rollback_chain.rollback()
    _check(results, "rollback removes one entry", removed == 1,
           f"{len(rollback_chain)} records left")
    _check(results, "rollback restores the previous head",
           rollback_chain.head() == head_before_append)
    _check(results, "chain still verifies after rollback",
           rollback_chain.verify_chain())
    _check(results, "rollback cannot go past genesis",
           rollback_chain.rollback(99) == 3 and len(rollback_chain) == 0)
    _check(results, "emptied chain heads back to genesis",
           rollback_chain.head() == GENESIS_ANCHOR.hex())
    print()

    # Test 4: save and reload without losing the ability to detect tampering.
    # -- 4. round trip ----------------------------------------------------
    print("=" * 68)
    print("4. SERIALISE AND RELOAD")
    print("=" * 68)
    head_before = chain.head()
    payload = chain.to_dict()
    reloaded = AnchorChain.from_dict(payload)

    print(f"  head before: {head_before}")
    print(f"  head after : {reloaded.head()}")
    _check(results, "head survives to_dict and from_dict",
           reloaded.head() == head_before)
    _check(results, "record count survives round trip",
           len(reloaded) == len(chain))
    _check(results, "tamper is still detected after reload",
           reloaded.detect_tamper() == tamper_index,
           f"got {reloaded.detect_tamper()}")

    # Serialisation must be JSON safe, not merely dict shaped.
    import json

    encoded = json.dumps(payload)
    _check(results, "to_dict output is JSON serialisable",
           AnchorChain.from_dict(json.loads(encoded)).head() == head_before,
           f"{len(encoded)} bytes")

    # An intact chain must also survive the round trip.
    clean = AnchorChain()
    for i in range(5):
        clean.append(os.urandom(ANCHOR_SIZE), f"t{i}", "patient_000",
                     f"rec-{i}", 3)
    clean_reloaded = AnchorChain.from_dict(json.loads(json.dumps(clean.to_dict())))
    _check(results, "intact chain still verifies after reload",
           clean_reloaded.verify_chain() is True)
    print()

    print("=" * 68)
    passed = sum(results)
    print(f"SELF TEST: {passed} of {len(results)} passed")
    print("=" * 68)
    return all(results)


# Run this file directly to execute the test.
if __name__ == "__main__":
    import sys

    sys.exit(0 if _self_test() else 1)
