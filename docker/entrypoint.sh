#!/bin/sh
# FILE IN ONE LINE: what the live server runs on startup: start the blockchain,
# deploy the contracts if needed, then start the website.
# Bring up the chain, deploy if needed, then serve.
#
# Order matters. The app resolves its contracts at import time, so the chain
# has to be listening and the contracts deployed before serve.py starts, or
# every request would 503 until a restart.

# Stop immediately if any step fails.
set -eu

# Where data is kept on the server.
DATA_DIR="${BLOCKMEDCHAIN_DATA_DIR:-/data}"
STATE_FILE="${DATA_DIR}/anvil_state.json"
RPC="${BLOCKMEDCHAIN_RPC:-http://127.0.0.1:8545}"

mkdir -p "${DATA_DIR}"

echo "[entrypoint] data dir: ${DATA_DIR}"
if [ ! -w "${DATA_DIR}" ]; then
    echo "[entrypoint] FATAL: ${DATA_DIR} is not writable." >&2
    echo "[entrypoint] Mount a volume there, or records cannot be stored." >&2
    exit 1
fi

# Warn loudly if the data directory is not a mount. Without a volume the
# container still runs, but every record entered dies with the container,
# which is the opposite of what this deployment is for.
if ! mount | grep -q " on ${DATA_DIR} "; then
    echo "[entrypoint] WARNING: ${DATA_DIR} is not a mounted volume."
    echo "[entrypoint] Stored records will be lost when this container stops."
fi

# --- chain -----------------------------------------------------------------
# Loopback only. The chain has unlocked prefunded accounts and must never be
# reachable from outside the container.
#
# --state loads the file if it exists and dumps on exit; --state-interval
# also dumps periodically, so an ungraceful stop does not lose the
# deployment along with every anchored hash.
# A truncated state file is fatal to anvil and unrecoverable on its own:
#
#   error: invalid value '/data/anvil_state.json' for '--state <PATH>':
#   failed to parse json file: EOF while parsing a value at line 1 column 0
#
# --state-interval writes periodically, so a machine stopped mid-dump leaves a
# half-written file. anvil then refuses to start, the wait below times out, the
# machine restarts, and it loops forever with the app permanently down.
#
# Losing the chain is recoverable: deploy_contracts.py redeploys, and the
# off-chain records, patient accounts and keys all live elsewhere on the volume.
# An app that will not boot is not recoverable. So a state file that does not
# parse is set aside rather than trusted.
if [ -s "${STATE_FILE}" ]; then
    if ! python -c "import json,sys; json.load(open(sys.argv[1]))" "${STATE_FILE}" 2>/dev/null; then
        BACKUP="${STATE_FILE}.corrupt-$(date +%s)"
        echo "[entrypoint] WARNING: ${STATE_FILE} is not valid JSON."
        echo "[entrypoint] Moving it to ${BACKUP} and starting a fresh chain."
        echo "[entrypoint] Contracts will redeploy. Off-chain records are untouched."
        mv "${STATE_FILE}" "${BACKUP}"
    fi
elif [ -e "${STATE_FILE}" ]; then
    echo "[entrypoint] ${STATE_FILE} is empty. Removing it and starting fresh."
    rm -f "${STATE_FILE}"
fi

echo "[entrypoint] starting anvil"
# --accounts must cover limits.MAX_PATIENTS. PatientRegistry binds one patient
# per wallet, so the number of funded accounts is a hard ceiling on how many
# patients can ever be registered. The default of 10 capped the demo at ten
# while the hosted quota advertised 200.
#
# Raising it is safe against an existing state file: anvil funds every derived
# account at genesis regardless of what the loaded state contains. Verified by
# reloading a live state file with --accounts 200 and confirming both the
# preserved block height and funded balances beyond index 9.
# Start the blockchain, reachable only from inside the server.
anvil \
    --host 127.0.0.1 \
    --port 8545 \
    --chain-id 31337 \
    --accounts 200 \
    --state "${STATE_FILE}" \
    --state-interval 5 \
    --silent &
ANVIL_PID=$!

# Stop the chain cleanly when the platform stops the container, so Anvil
# gets the chance to write its final state dump.
trap 'echo "[entrypoint] stopping anvil"; kill -TERM "${ANVIL_PID}" 2>/dev/null || true; wait "${ANVIL_PID}" 2>/dev/null || true' INT TERM

echo "[entrypoint] waiting for ${RPC}"
i=0
# Wait until the blockchain answers.
until curl -fsS -X POST -H 'Content-Type: application/json' \
        --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' \
        "${RPC}" > /dev/null 2>&1; do
    i=$((i + 1))
    if [ "${i}" -ge 60 ]; then
        echo "[entrypoint] FATAL: anvil did not come up within 30s." >&2
        exit 1
    fi
    sleep 0.5
done
echo "[entrypoint] chain up"

# --- contracts -------------------------------------------------------------
# Idempotent. Skips deployment when the recorded addresses still hold code,
# which is the normal case for a restart against a persisted chain.
echo "[entrypoint] ensuring contracts"
# Deploy the contracts if missing.
python deploy_contracts.py

# --- app -------------------------------------------------------------------
echo "[entrypoint] starting the app"
# Start the website.
exec python serve.py
