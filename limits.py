# FILE IN ONE LINE: protects the public demo from abuse with id checks, storage
# limits and request rate limits.
"""
Quotas, identifier validation and rate limiting for the hosted deployment.

Why this exists
---------------
On loopback, an unbounded write path is harmless: the only person who can
exhaust the disk is the person who owns it. Once the app is on the internet
the same code has three ways to be turned into a denial of service, and one
of them is reachable without doing anything unusual.

1. Unbounded RSA keypairs. get_or_create_keys writes two PEM files for any
   patient id it has not seen. patient_id arrives in the URL, so a loop over
   random ids fills the disk with keypairs for patients that never existed.
   validate_patient_id bounds the shape; the caller bounds the count.

2. Unbounded records. Nothing capped how many records one patient could
   accumulate, or how many patients could exist. Each record is a file plus
   a chain transaction plus an anchor.

3. Unbounded request rate. Every upload costs an RSA operation, a file write
   and a transaction, so a plain loop is enough to saturate the box.

Design notes
------------
Limits apply only in hosted mode (config.is_hosted()). A local checkout is
unrestricted, because restricting it would make the demo annoying to drive
and would change the numbers the benchmarks report.

The rate limiter is a fixed-window counter held in memory. That is the right
size for one container: it needs no dependency, survives nothing, and resets
on restart, which is acceptable because the quotas above are what actually
bound total damage. A multi-instance deployment would need shared state, and
this module is where that would go.
"""

import math
import re
import threading
import time
from collections import defaultdict
from datetime import date

import config

#: Patient identifiers are used as directory names and as key file stems, so
#: they are restricted to characters that cannot escape a path or collide
#: with the framework's own reserved names.
# Allowed patient ids: 3 to 64 letters, digits, _ or -. This blocks tricks such
# as "../" in file names.
PATIENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")

#: Names that would collide with framework state under the storage root.
# Ids reserved for system folders.
RESERVED_IDS = frozenset({"_sessions", "instance", "keys"})

#: Hosted quotas. Generous enough that an honest visitor never notices.
# Maximum patients and records on the public demo.
MAX_PATIENTS = 200
MAX_RECORDS_PER_PATIENT = 50
MAX_TOTAL_RECORDS = 2000

#: Fixed-window rate limits, as (max_events, window_seconds).
# Maximum requests per time window: 30 writes a minute, 120 reads a minute, 10
# logins every 5 minutes.
RATE_LIMITS = {
    "write": (30, 60),      # uploads, registrations, consent changes
    "read": (120, 60),      # retrievals
    "login": (10, 300),     # credential attempts
}


# Error raised when a limit is hit.
class QuotaError(Exception):
    """Raised when a request would exceed a hosted quota."""

    def __init__(self, message, detail=None):
        super().__init__(message)
        self.message = message
        self.detail = detail or {}


# Checks a patient id is safe to use.
def validate_patient_id(patient_id):
    """Return the patient id, or raise QuotaError if it is unusable.

    Enforced everywhere, hosted or not, because a patient id that escapes its
    directory is a bug rather than a capacity question.
    """
    if not isinstance(patient_id, str):
        raise QuotaError("patient_id must be a string")

    candidate = patient_id.strip()
    if candidate.lower() in RESERVED_IDS:
        raise QuotaError("that patient_id is reserved")
    if not PATIENT_ID_PATTERN.match(candidate):
        raise QuotaError(
            "patient_id must be 3 to 64 characters, letters, digits, "
            "underscore or hyphen, and must start with a letter or digit"
        )
    return candidate


#: Record identifiers are generated as uuid4().hex, so they are always 32 hex
#: characters. Anything else did not come from this system.
# Record ids are always 32 hexadecimal characters.
RECORD_ID_PATTERN = re.compile(r"^[0-9a-fA-F]{32}$")


# Checks a record id is safe to use.
def validate_record_id(record_id):
    """Return the record id, or raise QuotaError if it is unusable.

    record_id is concatenated into a filesystem path:

        storage_root / patient_id / f"{record_id}.json"

    and was never checked. Traversal is currently blocked by Flask's default
    route converter refusing slashes, which is protection by accident rather
    than by design: changing that converter to <path:record_id>, or reaching
    this code from anywhere other than a route, would open it.

    Matching the generator's own format is stricter than escaping and needs no
    reasoning about encodings.
    """
    if not isinstance(record_id, str):
        raise QuotaError("record_id must be a string")
    candidate = record_id.strip()
    if not RECORD_ID_PATTERN.match(candidate):
        raise QuotaError("record_id must be 32 hexadecimal characters")
    return candidate


# Refuses new patients when the demo is full.
def validate_record_values(record):
    """Raise QuotaError if a typed record field holds an impossible value.

    Only fields that are present are checked. A negative billing amount is
    allowed, because the source dataset contains them (refunds and
    adjustments). An empty date means "not set yet".
    """
    age = record.get("Age")
    if age is not None and not (type(age) is int and 0 <= age <= 130):
        raise QuotaError("Age must be a whole number from 0 to 130")

    amount = record.get("Billing Amount")
    if amount is not None and not (
        type(amount) in (int, float) and math.isfinite(amount)
    ):
        raise QuotaError("Billing Amount must be a number")

    for field in ("Date of Admission", "Discharge Date"):
        value = record.get(field)
        if value in (None, ""):
            continue
        try:
            date.fromisoformat(value)
        except (TypeError, ValueError):
            raise QuotaError(field + " must be a date as YYYY-MM-DD") from None


def check_new_patient(existing_count):
    """Refuse a new patient once the hosted corpus is full."""
    if not config.is_hosted():
        return
    if existing_count >= MAX_PATIENTS:
        raise QuotaError(
            "the demo is at its patient limit",
            {"limit": MAX_PATIENTS, "current": existing_count},
        )


# Refuses new records when the limits are reached.
def check_new_record(patient_record_count, total_record_count):
    """Refuse a new record once either record quota is reached."""
    if not config.is_hosted():
        return
    if patient_record_count >= MAX_RECORDS_PER_PATIENT:
        raise QuotaError(
            "this patient has reached its record limit",
            {"limit": MAX_RECORDS_PER_PATIENT, "current": patient_record_count},
        )
    if total_record_count >= MAX_TOTAL_RECORDS:
        raise QuotaError(
            "the demo is at its total record limit",
            {"limit": MAX_TOTAL_RECORDS, "current": total_record_count},
        )


# Counts recent requests per user to enforce the rate limits.
class RateLimiter:
    """Fixed-window request counter, keyed by bucket and caller."""

    def __init__(self, limits=None):
        self._limits = limits or RATE_LIMITS
        self._hits = defaultdict(list)
        self._lock = threading.Lock()

    # Records one request and returns how long to wait, or 0 if allowed. Only
    # active on the public server.
    def check(self, bucket, caller, now=None):
        """Record one event. Returns seconds to wait, or 0 when allowed."""
        if not config.is_hosted():
            return 0

        max_events, window = self._limits.get(bucket, (None, None))
        if max_events is None:
            return 0

        now = time.time() if now is None else now
        key = (bucket, caller)

        with self._lock:
            events = [t for t in self._hits[key] if now - t < window]
            if len(events) >= max_events:
                self._hits[key] = events
                # Wait until the oldest event leaves the window.
                return max(1, int(window - (now - events[0])) + 1)
            events.append(now)
            self._hits[key] = events
            return 0

    def reset(self):
        """Forget all history. Used by the self test."""
        with self._lock:
            self._hits.clear()


# One shared counter for the whole program.
#: Process-wide limiter. One container, one counter.
limiter = RateLimiter()


# Built-in test.
if __name__ == "__main__":
    import os

    results = []

    def _check(label, condition):
        results.append(bool(condition))
        print("  [" + ("PASS" if condition else "FAIL") + "] " + label)

    def _raises(fn, *args):
        try:
            fn(*args)
            return False
        except QuotaError:
            return True

    print("limits.py self test")

    # --- identifier validation, always on ---
    _check("plain id accepted", validate_patient_id("patient_001") == "patient_001")
    _check("surrounding space trimmed", validate_patient_id("  p001  ") == "p001")
    _check("path traversal refused", _raises(validate_patient_id, "../../etc/passwd"))
    _check("separator refused", _raises(validate_patient_id, "a/b"))
    _check("backslash refused", _raises(validate_patient_id, "a\\b"))
    _check("too short refused", _raises(validate_patient_id, "ab"))
    _check("too long refused", _raises(validate_patient_id, "x" * 65))
    _check("reserved name refused", _raises(validate_patient_id, "_sessions"))
    _check("leading hyphen refused", _raises(validate_patient_id, "-abc"))
    _check("non-string refused", _raises(validate_patient_id, None))
    _check("null byte refused", _raises(validate_patient_id, "a\x00b"))

    # --- record identifiers ---
    _check("generated record id accepted",
           validate_record_id("08d71ded7aed4156a7b2e5247733c8cb")
           == "08d71ded7aed4156a7b2e5247733c8cb")
    _check("traversal refused", _raises(validate_record_id, "../../etc/passwd"))
    _check("encoded traversal refused",
           _raises(validate_record_id, "..%2f..%2fsecret"))
    _check("separator refused", _raises(validate_record_id, "a/b"))
    _check("wrong length refused", _raises(validate_record_id, "abc123"))
    _check("non-hex refused", _raises(validate_record_id, "z" * 32))
    _check("non-string refused", _raises(validate_record_id, None))
    _check("null byte refused",
           _raises(validate_record_id, "a" * 31 + chr(0)))

    # --- record values ---
    validate_record_values({"Age": 40, "Billing Amount": -12.5,
                            "Date of Admission": "2024-01-31",
                            "Discharge Date": ""})
    _check("ordinary record values pass", True)
    for label, bad in (("text age", {"Age": "abc"}),
                       ("negative age", {"Age": -5}),
                       ("text amount", {"Billing Amount": "lots"}),
                       ("infinite amount", {"Billing Amount": float("inf")}),
                       ("bad date", {"Discharge Date": "soon"})):
        _check(label + " refused", _raises(validate_record_values, bad))

    # --- quotas are inert locally ---
    os.environ.pop("BLOCKMEDCHAIN_HOSTED", None)
    check_new_patient(10_000)
    check_new_record(10_000, 10_000)
    _check("quotas inert when not hosted", True)

    # --- quotas bite when hosted ---
    os.environ["BLOCKMEDCHAIN_HOSTED"] = "1"
    check_new_patient(MAX_PATIENTS - 1)
    _check("patient allowed below limit", True)
    _check("patient refused at limit", _raises(check_new_patient, MAX_PATIENTS))
    _check("record refused at per-patient limit",
           _raises(check_new_record, MAX_RECORDS_PER_PATIENT, 0))
    _check("record refused at total limit",
           _raises(check_new_record, 0, MAX_TOTAL_RECORDS))

    # --- rate limiting ---
    rl = RateLimiter({"test": (3, 60)})
    base = 1_000_000.0
    allowed = [rl.check("test", "alice", base + i) for i in range(3)]
    _check("first three allowed", allowed == [0, 0, 0])
    _check("fourth refused", rl.check("test", "alice", base + 3) > 0)
    _check("a different caller is unaffected",
           rl.check("test", "bob", base + 3) == 0)
    _check("window expiry lets it through",
           rl.check("test", "alice", base + 61) == 0)
    _check("unknown bucket is unlimited", rl.check("nope", "alice", base) == 0)

    os.environ.pop("BLOCKMEDCHAIN_HOSTED", None)
    _check("rate limit inert when not hosted",
           all(rl.check("test", "carol", base) == 0 for _ in range(50)))

    print("\n" + str(sum(results)) + " of " + str(len(results)) + " passed")
    raise SystemExit(0 if all(results) else 1)
