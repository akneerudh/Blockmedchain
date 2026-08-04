# BlockMedChain

Blockchain framework for secure distributed EHR management. Academic research
project with two deliverables: a working implementation and a conference paper.

## Stack
- Python 3.11, Flask, web3.py, py-solc-x
- Solidity smart contracts, Anvil local blockchain, Truffle, MetaMask
- cryptography library for AES and RSA
- Windows, PowerShell, VS Code

## Paths
- Venv: D:\BlockMedChain\venv (activate with .\venv\Scripts\activate)
- Off-chain storage: D:\BlockMedChain\offchain_data
- Encryption package: D:\BlockMedChain\ahe_dha

## Dataset
Kaggle healthcare dataset (prasad22/healthcare-dataset), already prepared by
data_prep.py. Columns: Name, Age, Gender, Blood Type, Medical Condition,
Date of Admission, Doctor, Hospital, Insurance Provider, Billing Amount,
Room Number, Admission Type, Discharge Date, Medication, Test Results.

## Core contribution
Adaptive Hybrid Encryption with Dynamic Hash Anchoring (AHE-DHA), built from
four parameters:
1. Data Sensitivity Score (SS)
2. Session-Based Symmetric Keys (Ks)
3. Time-Chained Hash Anchors (THA)
4. Access Sensitivity Weights (alpha, beta, gamma)

## Working style
- Make edits in the files directly, do not describe them
- One module at a time, confirm it runs before moving to the next
- Every module needs a runnable self test under if __name__ == "__main__"
- Every module needs docstrings, since they feed the paper methodology
- Windows notes: use venv\Scripts\activate not source, use use_reloader=False
  with Flask, check ports with netstat before starting
- Chain: Anvil on 127.0.0.1:8545, chain id 31337. Override the endpoint with
  the BLOCKMEDCHAIN_RPC environment variable, do not hardcode it. After
  starting a fresh chain run truffle migrate --reset, since the artifacts
  keep stale addresses from every earlier chain

## Output preferences
No em dashes. No emojis. Concise. Point form. Simple vocabulary.
