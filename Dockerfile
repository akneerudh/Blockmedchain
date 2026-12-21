# FILE IN ONE LINE: the recipe for packaging the whole project into one
# container that runs on any server.
# BlockMedChain, hosted as a single self-contained container.
#
# The image carries three things that would otherwise be prerequisites for
# whoever runs it: the compiled contracts, the Anvil binary, and the Python
# app. A visitor needs a browser. An operator needs Docker and nothing else.
#
# Node appears only in the build. Truffle's exact solc settings are what
# produced the gas figures the paper reports and verify_paper.py asserts, so
# the contracts are compiled with Truffle rather than with a Python solc
# binding, which would risk different bytecode and therefore different gas.
# The runtime stage deploys those artifacts with web3.py, so no Node, no npm
# tree and no Truffle reach the running image.

# ---------------------------------------------------------------------------
# Stage 1: compile the contracts
# ---------------------------------------------------------------------------
# Stage 1: compile the smart contracts.
FROM node:20-slim AS contracts

WORKDIR /src

# Dependencies first, so edits to the contracts do not invalidate the layer.
#
# `npm install`, not `npm ci`, and deliberately without the lock file.
#
# package-lock.json was generated on macOS and records two fsevents entries.
# node_modules/fsevents is flagged optional and npm skips it, but
# node_modules/ganache/node_modules/fsevents is not flagged, so `npm ci`
# replays it as a hard dependency and dies on Linux:
#
#     npm error code EBADPLATFORM
#     Unsupported platform for fsevents@2.3.2: wanted {"os":"darwin"}
#
# --omit=optional does not help, because the offending entry is not marked
# optional. `npm install` re-resolves against the real platform instead of
# replaying the lock, and drops fsevents correctly.
#
# Losing the lock file costs less than it appears: this stage exists only to
# run `truffle compile`, and the bytecode is determined by solc 0.8.21, which
# truffle-config.js pins and downloads itself. Truffle's own dependency tree
# does not affect the compiled output, so the gas figures the paper reports
# are unaffected.
COPY package.json ./
RUN npm install --omit=optional --no-audit --no-fund

COPY truffle-config.js ./
COPY contracts ./contracts

# Produces /src/build/contracts/*.json, each holding the ABI and bytecode.
RUN npx truffle compile


# ---------------------------------------------------------------------------
# Stage 2: the Anvil binary
# ---------------------------------------------------------------------------
# Stage 2: get the Anvil blockchain program.
FROM ghcr.io/foundry-rs/foundry:latest AS foundry


# ---------------------------------------------------------------------------
# Stage 3: runtime
# ---------------------------------------------------------------------------
# Stage 3: the final image with Python, the app and the compiled contracts.
FROM python:3.11-slim AS runtime

# curl is used by the entrypoint to poll the chain, and by the container
# healthcheck. Everything else the app needs is a Python wheel.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=foundry /usr/local/bin/anvil /usr/local/bin/anvil

WORKDIR /app

# Python dependencies before app code, for the same layer-caching reason.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Compiled artifacts from stage 1. The app reads ABI and bytecode from here;
# deployed addresses are written to the volume instead, since this directory
# is replaced on every deploy while the chain is not.
COPY --from=contracts /src/build/contracts ./build/contracts

COPY ahe_dha ./ahe_dha
COPY templates ./templates
COPY static ./static
COPY app.py auth.py config.py deploy_contracts.py limits.py \
     legacy_ahe_dha.py offchain_storage.py serve.py ./
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# All mutable state lives here. Mount a volume at this path or every record
# entered is lost when the container is replaced.
ENV BLOCKMEDCHAIN_DATA_DIR=/data \
    BLOCKMEDCHAIN_HOSTED=1 \
    BLOCKMEDCHAIN_RPC=http://127.0.0.1:8545 \
    PORT=8080 \
    PYTHONUNBUFFERED=1

RUN mkdir -p /data
VOLUME ["/data"]

EXPOSE 8080

# The chain listens on loopback inside the container only. It is not exposed
# and must not be: it has unlocked, prefunded accounts.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT}/api/status" > /dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
