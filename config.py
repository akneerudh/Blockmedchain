# FILE IN ONE LINE: decides where the program keeps its changing data (records,
# keys, secrets) and whether it is running on a laptop or on the public server.
"""
Where BlockMedChain keeps its mutable state.

Why this module exists
----------------------
Every writable path used to be derived from the source directory:

    offchain_data/   encrypted records
    keys/            RSA keypairs
    instance/        the session signing key
    anvil_state.json the local chain

That is fine when the app runs from a checkout you own. It breaks the moment
the app runs from a container image, because the image layer is read-only in
practice and is rebuilt on every deploy, so anything written beside the code
is lost. Hosting the demo means the records people enter have to outlive the
container that accepted them.

So all mutable state moves under one root, chosen by the environment:

    BLOCKMEDCHAIN_DATA_DIR   the root. Defaults to the project directory, so
                             a local checkout behaves exactly as before.

In the container this points at a mounted volume. Locally it is unset and
nothing changes, which is the property that lets the same code serve both.

Layout under the root
---------------------
    <root>/offchain_data/    encrypted records and session state
    <root>/keys/             RSA keypairs, one pair per patient
    <root>/instance/         session signing key
    <root>/anvil_state.json  persisted chain

Nothing here creates directories. The modules that own each path create it,
so a path can be resolved without a side effect.
"""

import os
from pathlib import Path

# The folder holding the source code.
#: The project directory. Code lives here; state does not have to.
PROJECT_ROOT = Path(__file__).parent


# Main data folder. The server can point it at a separate disk with an
# environment setting.
def data_root() -> Path:
    """The root under which all mutable state is kept.

    Defaults to the project directory so an ordinary checkout is unaffected.
    """
    override = os.environ.get("BLOCKMEDCHAIN_DATA_DIR")
    return Path(override) if override else PROJECT_ROOT


# Folder for encrypted records.
def storage_root() -> Path:
    """Encrypted off-chain records, plus framework session state."""
    return data_root() / "offchain_data"


# Folder for RSA keys.
def keys_dir() -> Path:
    """RSA keypairs. One pair per patient id."""
    return data_root() / "keys"


# Folder for the cookie signing secret.
def instance_dir() -> Path:
    """Secrets generated at runtime, currently the session signing key."""
    return data_root() / "instance"


# File where the test blockchain saves its state.
def chain_state_file() -> Path:
    """Anvil's persisted state, so a restart keeps the deployment."""
    return data_root() / "anvil_state.json"


# Whether cookies should travel only over HTTPS. Yes on the public server.
def cookie_secure() -> bool:
    """Whether the session cookie should carry the Secure attribute.

    Defaults to whatever is_hosted() reports, which is right for a real
    deployment: the platform terminates TLS, and a session cookie must never
    travel in clear.

    It is wrong in exactly one situation. Running the hosted image directly,
    over plain HTTP, is how the container gets tested locally and how it runs
    on a box without TLS. A Secure cookie is not sent over http:// by
    conforming clients, so login silently fails for anything that is not a
    browser. Browsers exempt localhost as a trusted origin and work anyway,
    which makes the failure look arbitrary.

    BLOCKMEDCHAIN_COOKIE_INSECURE=1 turns the attribute off. Use it for local
    container testing only. Setting it on a public deployment puts the
    session cookie on the wire in plaintext.
    """
    if os.environ.get("BLOCKMEDCHAIN_COOKIE_INSECURE", "").lower() in (
        "1", "true", "yes"
    ):
        return False
    return is_hosted()


# True on the public server.
def is_hosted() -> bool:
    """True when the app is running as a public deployment.

    Hosted mode is stricter: it trusts a TLS-terminating proxy, marks the
    session cookie Secure, and applies the write quotas that stop one visitor
    exhausting shared storage. Set BLOCKMEDCHAIN_HOSTED=1 in the deployment.
    """
    return os.environ.get("BLOCKMEDCHAIN_HOSTED", "").lower() in ("1", "true", "yes")


# Built-in test of these settings.
if __name__ == "__main__":
    results = []

    def _check(label, condition):
        results.append(bool(condition))
        print("  [" + ("PASS" if condition else "FAIL") + "] " + label)

    print("config.py self test")

    saved = os.environ.pop("BLOCKMEDCHAIN_DATA_DIR", None)
    try:
        _check("defaults to the project directory", data_root() == PROJECT_ROOT)
        _check("storage sits under the root",
               storage_root() == PROJECT_ROOT / "offchain_data")
        _check("keys sit under the root", keys_dir() == PROJECT_ROOT / "keys")

        os.environ["BLOCKMEDCHAIN_DATA_DIR"] = "/data"
        _check("override is honoured", data_root() == Path("/data"))
        _check("every path follows the override", all(
            str(p).replace("\\", "/").startswith("/data")
            for p in (storage_root(), keys_dir(), instance_dir(),
                      chain_state_file())
        ))
        _check("resolving creates nothing", not Path("/data").exists())

        os.environ.pop("BLOCKMEDCHAIN_DATA_DIR")
        _check("unsetting restores the default", data_root() == PROJECT_ROOT)

        for value, expected in (("1", True), ("true", True), ("YES", True),
                                ("0", False), ("", False)):
            os.environ["BLOCKMEDCHAIN_HOSTED"] = value
            _check(f"hosted flag {value!r} -> {expected}", is_hosted() is expected)
        os.environ.pop("BLOCKMEDCHAIN_HOSTED", None)
        _check("hosted defaults to false", is_hosted() is False)

        # The cookie Secure attribute tracks hosted mode, with one override
        # for testing the hosted image over plain HTTP.
        os.environ.pop("BLOCKMEDCHAIN_COOKIE_INSECURE", None)
        _check("cookie insecure locally", cookie_secure() is False)

        os.environ["BLOCKMEDCHAIN_HOSTED"] = "1"
        _check("cookie secure when hosted", cookie_secure() is True)

        os.environ["BLOCKMEDCHAIN_COOKIE_INSECURE"] = "1"
        _check("override forces it off even when hosted",
               cookie_secure() is False)

        os.environ["BLOCKMEDCHAIN_COOKIE_INSECURE"] = "0"
        _check("override off leaves hosted secure", cookie_secure() is True)

        os.environ.pop("BLOCKMEDCHAIN_COOKIE_INSECURE", None)
        os.environ.pop("BLOCKMEDCHAIN_HOSTED", None)
    finally:
        if saved is not None:
            os.environ["BLOCKMEDCHAIN_DATA_DIR"] = saved

    print("\n" + str(sum(results)) + " of " + str(len(results)) + " passed")
    raise SystemExit(0 if all(results) else 1)
