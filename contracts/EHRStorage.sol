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

    /**
     * @dev Head of the off-chain time-chained anchor sequence (AHE-DHA
     *      parameter 3). Each anchor commits to its predecessor:
     *
     *          H(i) = SHA256( H(i-1) || ciphertext_hash || ts || patientId )
     *
     *      so one head attests to the integrity of the entire history behind
     *      it. Publishing only the head is what decouples integrity coverage
     *      from transaction count: anchoring costs one transaction per
     *      interval rather than one per record. The interval is set by the
     *      record's sensitivity tier.
     *
     *      The chain is global rather than per-patient, matching the off-chain
     *      implementation, so a single head is stored.
     */
    struct AnchorHead {
        bytes32 head;        // anchor value
        uint256 index;       // chain length this head attests to
        address publisher;
        uint256 timestamp;
        bool    exists;
    }

    // recordId => EHRRecord
    mapping(bytes32 => EHRRecord) private records;
    // patientId => list of recordIds
    mapping(bytes32 => bytes32[]) private patientRecords;

    AnchorHead private anchorHead;

    uint256 public recordCount;
    uint256 public anchorPublishCount;

    // ---- Events ----
    event RecordUploaded(
        bytes32 indexed recordId,
        bytes32 indexed patientId,
        address indexed provider,
        bytes32 dataHash,
        string  storageRef,
        uint256 timestamp
    );

    event AnchorHeadPublished(
        address indexed publisher,
        uint256 indexed index,
        bytes32 head,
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

    /**
     * @notice Publish the head of the off-chain anchor chain.
     * @param _head  Current head value, SHA-256 over the chained inputs.
     * @param _index Chain length this head attests to.
     *
     * @dev The index must strictly increase. Without that, an attacker who
     *      could send a transaction could replace the head with an earlier,
     *      still-valid one and thereby re-legitimise a truncated history.
     *      Monotonicity makes the published head append-only.
     *
     *      Kept separate from uploadRecord deliberately. Folding it in would
     *      charge every write for an anchor publication even when the tier
     *      policy does not call for one, which is the cost the interval
     *      exists to avoid.
     */
    function publishAnchorHead(bytes32 _head, uint256 _index) external {
        require(_head != bytes32(0), "Anchor head must be non-zero");
        require(
            !anchorHead.exists || _index > anchorHead.index,
            "Anchor index must advance"
        );

        anchorHead = AnchorHead({
            head: _head,
            index: _index,
            publisher: msg.sender,
            timestamp: block.timestamp,
            exists: true
        });
        anchorPublishCount++;

        emit AnchorHeadPublished(msg.sender, _index, _head, block.timestamp);
    }

    /**
     * @notice Read the currently published anchor head.
     */
    function getAnchorHead() external view returns (
        bytes32 head,
        uint256 index,
        address publisher,
        uint256 timestamp,
        bool    exists
    ) {
        return (
            anchorHead.head,
            anchorHead.index,
            anchorHead.publisher,
            anchorHead.timestamp,
            anchorHead.exists
        );
    }

    /**
     * @notice Check a locally recomputed head against the published one.
     * @dev Returns false rather than reverting on mismatch, since a mismatch
     *      is a legitimate answer to the question and the caller decides what
     *      it means.
     */
    function verifyAnchorHead(bytes32 _head) external view returns (bool) {
        require(anchorHead.exists, "No anchor head published");
        return anchorHead.head == _head;
    }
}
