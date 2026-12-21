# FILE IN ONE LINE: the proper way to start the website. It runs the app with
# Waitress, a production-quality web server.
"""
Shipped entry point for the BlockMedChain local sandbox.

Why not `python app.py`
-----------------------
app.py starts Werkzeug's development server, which prints a warning telling
you not to ship it, and means it. It is single-threaded, so one slow read
blocks the whole demo, and its error handling is built for a developer at a
terminal rather than for an unattended process.

waitress is a pure-Python WSGI server that runs natively on Windows, which
gunicorn does not. It is the smallest thing that is honestly serveable.

Binding
-------
Loopback only, by default and by intent. This sandbox holds patient-shaped
records and every private key that decrypts them, and its authentication is
a fixed demo password. It must not be reachable from the network.

BLOCKMEDCHAIN_HOST can override the interface, and refusing to do that
quietly is the point of the warning below: if you bind this to 0.0.0.0 you
have published the keys along with the data.

    python serve.py
"""

import os
import sys

from waitress import serve

import config
from app import app, print_banner

# The launcher redirects stdout to a file or a minimized window, and Python
# switches to block buffering when stdout is not a terminal. The banner
# carries the sandbox logins, so it has to appear before the server blocks.
# Print messages immediately, so the test logins appear before the server starts
# waiting.
sys.stdout.reconfigure(line_buffering=True)

HOSTED = config.is_hosted()

# Hosted, the platform's proxy fronts us, so we must bind every interface
# inside the container and take the port it assigns. Locally, loopback.
# On a laptop, listen only to this computer on port 5555. On the server, listen
# publicly on port 8080.
DEFAULT_HOST = "0.0.0.0" if HOSTED else "127.0.0.1"
DEFAULT_PORT = "8080" if HOSTED else "5555"

HOST = os.environ.get("BLOCKMEDCHAIN_HOST", DEFAULT_HOST)
# PORT is the convention every platform sets. Honour it before our own name.
PORT = int(
    os.environ.get("PORT")
    or os.environ.get("BLOCKMEDCHAIN_PORT")
    or DEFAULT_PORT
)

# One thread per concurrent reader. A single-operator demo never needs many,
# and each RSA unwrap is short. Hosted, a few more, since visitors overlap.
# How many requests can be handled at the same time.
THREADS = int(os.environ.get("BLOCKMEDCHAIN_THREADS", "8" if HOSTED else "4"))

LOOPBACK = ("127.0.0.1", "localhost", "::1")


# Print the banner and warnings, then start serving.
def main():
    print_banner()

    if HOSTED:
        print("Hosted mode: quotas and rate limits active, one proxy hop "
              "trusted.")
        if app.config["SESSION_COOKIE_SECURE"]:
            print("Session cookie is Secure, so non-browser clients will not "
                  "send it over plain HTTP.")
        else:
            print("WARNING: session cookie is NOT Secure "
                  "(BLOCKMEDCHAIN_COOKIE_INSECURE is set). Local container "
                  "testing only, never on a public deployment.")
    elif HOST not in LOOPBACK:
        print("=" * 70)
        print(f"WARNING: binding to {HOST}, not loopback, "
              f"and BLOCKMEDCHAIN_HOSTED is not set.")
        print("This serves decrypted records and stores every patient private")
        print("key on disk, behind a shared demo password, with no quotas and")
        print("no rate limiting. Set BLOCKMEDCHAIN_HOSTED=1 or bind loopback.")
        print("=" * 70)
        print()

    print(f"Serving on http://{HOST}:{PORT} with {THREADS} threads")
    print("Ctrl-C to stop.\n")

    serve(app, host=HOST, port=PORT, threads=THREADS, ident="BlockMedChain")


if __name__ == "__main__":
    main()
