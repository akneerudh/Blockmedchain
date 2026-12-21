# FILE IN ONE LINE: run this on Windows to start everything for the demo:
# blockchain, contracts and website at http://127.0.0.1:5555
# BlockMedChain local sandbox launcher.
#
# Starts Anvil with a persistent state file, deploys the contracts only when
# the chain does not already carry them, and serves the Flask app on
# loopback through waitress.
#
#   .\run_sandbox.ps1              start everything
#   .\run_sandbox.ps1 -Reset       wipe chain state and redeploy from scratch
#   .\run_sandbox.ps1 -ChainOnly   start Anvil, skip the web app
#
# Why the state file matters
# --------------------------
# Anvil is an in-memory chain. Without --state every restart gives a fresh
# chain, while build/contracts/*.json still holds the addresses from the
# previous one. app.py then loads a contract from an address that holds no
# code, and the first call fails with an opaque decode error. Persisting the
# state means the addresses in the artifacts stay valid across restarts, so
# `truffle migrate` becomes a first-run step rather than a daily ritual.

[CmdletBinding()]
param(
    [switch]$Reset,
    [switch]$ChainOnly
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Set-Location $root

$RpcPort   = 8545
$RpcUrl    = "http://127.0.0.1:$RpcPort"
$StateFile = Join-Path $root "anvil_state.json"
$Venv      = Join-Path $root "venv\Scripts\python.exe"

# --- locate anvil ----------------------------------------------------------
# The persisted user PATH points at D:\foundry\bin, which holds only
# foundryup. The real binaries land in ~\.foundry\bin. Resolve explicitly
# rather than depending on whichever PATH the shell inherited.
# Find the Anvil program.
function Resolve-Anvil {
    $candidates = @(
        $env:BLOCKMEDCHAIN_ANVIL,
        (Join-Path $env:USERPROFILE ".foundry\bin\anvil.exe"),
        "D:\foundry\bin\anvil.exe"
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) { return $c }
    }
    $onPath = Get-Command anvil -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }

    throw "anvil not found. Install Foundry, or set BLOCKMEDCHAIN_ANVIL to anvil.exe."
}

# Is the blockchain already running?
function Test-RpcUp {
    try {
        $body = '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}'
        $r = Invoke-RestMethod -Uri $RpcUrl -Method Post -Body $body `
                -ContentType "application/json" -TimeoutSec 2
        return $null -ne $r.result
    } catch {
        return $false
    }
}

# --- chain -----------------------------------------------------------------
# Start the blockchain (-Reset wipes it first).
if ($Reset -and (Test-Path $StateFile)) {
    Write-Output "Reset: removing $StateFile"
    Remove-Item $StateFile -Force
}

if (Test-RpcUp) {
    Write-Output "Anvil already listening on $RpcUrl"
} else {
    $anvil = Resolve-Anvil
    Write-Output "Starting Anvil: $anvil"

    # --state loads the file if present and dumps on exit.
    # --state-interval also dumps every N seconds, so a hard kill (closing the
    # window, a reboot) does not lose the deployment.
    # --accounts covers limits.MAX_PATIENTS. PatientRegistry binds one patient
    # per wallet, so the funded account count caps how many patients can ever
    # be registered. Safe to raise against an existing state file.
    $anvilArgs = @(
        "--host", "127.0.0.1",
        "--port", "$RpcPort",
        "--chain-id", "31337",
        "--accounts", "200",
        "--state", $StateFile,
        "--state-interval", "5",
        "--silent"
    )
    Start-Process -FilePath $anvil -ArgumentList $anvilArgs -WindowStyle Minimized

    $waited = 0
    while (-not (Test-RpcUp)) {
        Start-Sleep -Milliseconds 400
        $waited += 400
        if ($waited -ge 20000) { throw "Anvil did not come up within 20s." }
    }
    Write-Output "Anvil up on $RpcUrl"
}

# --- contracts -------------------------------------------------------------
# deploy_contracts.py handles this: it skips any contract whose recorded
# address still holds code, and deploys the rest from the compiled bytecode
# using web3.py. Truffle is only needed to *compile*, not to deploy, so a
# normal run touches Node not at all.
# Compile the contracts if needed, then deploy.
if (-not (Test-Path (Join-Path $root "build\contracts\PatientRegistry.json"))) {
    Write-Output "No compiled artifacts. Compiling with Truffle (needs Node)."
    & (Join-Path $root "node_modules\.bin\truffle.cmd") compile
    if ($LASTEXITCODE -ne 0) { throw "truffle compile failed." }
}

$env:BLOCKMEDCHAIN_RPC = $RpcUrl
& $Venv (Join-Path $root "deploy_contracts.py")
if ($LASTEXITCODE -ne 0) { throw "contract deployment failed." }

if ($ChainOnly) {
    Write-Output "Chain ready. Skipping the web app (-ChainOnly)."
    exit 0
}

# Start the website.
# --- app -------------------------------------------------------------------
Write-Output "Starting the sandbox on http://127.0.0.1:5555"
& $Venv (Join-Path $root "serve.py")
