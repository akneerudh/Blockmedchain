// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

/**
 * @title EHRStorage
 * @notice Stores encrypted EHR data hashes on-chain with timestamps and provider info.
 *         Actual encrypted data lives off-chain (local filesystem / IPFS).
 */
contract EHRStorage {

    struct EHRRecord {
        bytes32 patientId;
        bytes32 dataHash;       // SHA-256 hash of the encrypted off-chain file
        string  storageRef;     // off-chain reference (file path or IPFS CID)
        address provider;       // healthcare provider who uploaded the record
        uint256 timestamp;
        bool    exists;
    }

    // recordId => EHRRecord
    mapping(bytes32 => EHRRecord) private records;
    // patientId => list of recordIds
    mapping(bytes32 => bytes32[]) private patientRecords;

    uint256 public recordCount;

    // ---- Events ----
    event RecordUploaded(
        bytes32 indexed recordId,
        bytes32 indexed patientId,
        address indexed provider,
        bytes32 dataHash,
        string  storageRef,
        uint256 timestamp
    );

    // ---- Functions ----

    /**
     * @notice Store a new EHR record hash on-chain.
     * @param _recordId   Unique record identifier (generated off-chain).
     * @param _patientId  The patient this record belongs to.
     * @param _dataHash   Hash of the encrypted data stored off-chain.
     * @param _storageRef Off-chain storage reference (file path or IPFS CID).
     */
    function uploadRecord(
        bytes32 _recordId,
        bytes32 _patientId,
        bytes32 _dataHash,
        string calldata _storageRef
    ) external {
        require(!records[_recordId].exists, "Record already exists");

        records[_recordId] = EHRRecord({
            patientId: _patientId,
            dataHash: _dataHash,
            storageRef: _storageRef,
            provider: msg.sender,
            timestamp: block.timestamp,
            exists: true
        });
        patientRecords[_patientId].push(_recordId);
        recordCount++;

        emit RecordUploaded(_recordId, _patientId, msg.sender, _dataHash, _storageRef, block.timestamp);
    }

    /**
     * @notice Retrieve an EHR record by its ID.
     */
    function getRecord(bytes32 _recordId) external view returns (
        bytes32 patientId,
        bytes32 dataHash,
        string memory storageRef,
        address provider,
        uint256 timestamp,
        bool    exists
    ) {
        EHRRecord storage r = records[_recordId];
        return (r.patientId, r.dataHash, r.storageRef, r.provider, r.timestamp, r.exists);
    }

    /**
     * @notice Get all record IDs for a given patient.
     */
    function getPatientRecordIds(bytes32 _patientId) external view returns (bytes32[] memory) {
        return patientRecords[_patientId];
    }

    /**
     * @notice Verify a record's integrity by comparing its stored hash against a provided hash.
     */
    function verifyRecord(bytes32 _recordId, bytes32 _dataHash) external view returns (bool) {
        require(records[_recordId].exists, "Record does not exist");
        return records[_recordId].dataHash == _dataHash;
    }
}
