// FILE IN ONE LINE: the smart contract that registers patients. Each patient id
// is tied to one blockchain wallet address.
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/**
 * @title PatientRegistry
 * @notice Registers patients with a unique digital identity (wallet address + metadata hash).
 */
contract PatientRegistry {

    // What is stored for a patient: wallet, a fingerprint of their details (not
    // the details), registration time.
    struct Patient {
        address wallet;
        bytes32 metadataHash;   // keccak256 of off-chain patient metadata
        uint256 registeredAt;
        bool    exists;
    }

    // patientId (string hash) => Patient
    // Patient lookup by id.
    mapping(bytes32 => Patient) private patients;
    // wallet => patientId  (reverse lookup)
    // Reverse lookup: which patient owns a wallet.
    mapping(address => bytes32) private walletToPatient;

    // Total number of patients.
    uint256 public patientCount;

    // ---- Events ----
    // Log entries for registration and updates.
    event PatientRegistered(bytes32 indexed patientId, address indexed wallet, bytes32 metadataHash, uint256 timestamp);
    event PatientUpdated(bytes32 indexed patientId, bytes32 newMetadataHash, uint256 timestamp);

    // ---- Modifiers ----
    // Guard: only the patient's own wallet may run the protected function.
    modifier onlyPatientOwner(bytes32 _patientId) {
        require(patients[_patientId].exists, "Patient does not exist");
        require(patients[_patientId].wallet == msg.sender, "Not the patient owner");
        _;
    }

    // ---- Functions ----

    /**
     * @notice Register a new patient.
     * @param _patientId  Unique identifier (pre-hashed off-chain, e.g. keccak256 of name+DOB).
     * @param _metadataHash  Hash of the patient's demographic metadata stored off-chain.
     */
    // Registers a patient. One id can register once, and one wallet can hold
    // only one patient.
    function registerPatient(bytes32 _patientId, bytes32 _metadataHash) external {
        require(!patients[_patientId].exists, "Patient already registered");
        require(walletToPatient[msg.sender] == bytes32(0), "Wallet already linked to a patient");

        patients[_patientId] = Patient({
            wallet: msg.sender,
            metadataHash: _metadataHash,
            registeredAt: block.timestamp,
            exists: true
        });
        walletToPatient[msg.sender] = _patientId;
        patientCount++;

        emit PatientRegistered(_patientId, msg.sender, _metadataHash, block.timestamp);
    }

    /**
     * @notice Update the metadata hash for an existing patient (only the patient themselves).
     */
    // The patient can update the fingerprint of their details.
    function updateMetadata(bytes32 _patientId, bytes32 _newMetadataHash) external onlyPatientOwner(_patientId) {
        patients[_patientId].metadataHash = _newMetadataHash;
        emit PatientUpdated(_patientId, _newMetadataHash, block.timestamp);
    }

    /**
     * @notice Get patient details.
     */
    // Returns a patient's stored entry.
    function getPatient(bytes32 _patientId) external view returns (
        address wallet,
        bytes32 metadataHash,
        uint256 registeredAt,
        bool    exists
    ) {
        Patient storage p = patients[_patientId];
        return (p.wallet, p.metadataHash, p.registeredAt, p.exists);
    }

    /**
     * @notice Look up the patientId for a given wallet address.
     */
    // Finds the patient id for a wallet.
    function getPatientByWallet(address _wallet) external view returns (bytes32) {
        return walletToPatient[_wallet];
    }
}
