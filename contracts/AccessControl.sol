// FILE IN ONE LINE: the blockchain program (smart contract) for patient consent.
// A patient gives or takes back a provider's permission, and every change is
// permanently logged.
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

// Uses the patient registry to check who really is the patient.
import "./PatientRegistry.sol";

/**
 * @title AccessControl
 * @notice Allows patients to grant or revoke data access to healthcare providers in real time.
 *         Emits events for a full audit trail.
 */
contract AccessControl {

    // Link to the deployed registry contract.
    PatientRegistry public registry;

    // patientId => (providerAddress => isGranted)
    // The permission table: for each patient, which provider wallets currently
    // have access.
    mapping(bytes32 => mapping(address => bool)) private accessPermissions;

    // patientId => list of providers who have (or had) access
    // Every provider ever granted access for a patient, including revoked ones.
    mapping(bytes32 => address[]) private providerList;

    // ---- Events (used for audit trail) ----
    // Log entries written to the blockchain on grant and revoke. They form the
    // audit trail.
    event AccessGranted(bytes32 indexed patientId, address indexed provider, uint256 timestamp);
    event AccessRevoked(bytes32 indexed patientId, address indexed provider, uint256 timestamp);

    // Runs once at deployment and remembers where the registry is.
    constructor(address _registryAddress) {
        registry = PatientRegistry(_registryAddress);
    }

    // ---- Modifiers ----
    // Guard: only the patient's own wallet may run the function it protects.
    // This is enforced by the blockchain itself, not by our website.
    modifier onlyPatientOwner(bytes32 _patientId) {
        (address wallet, , , bool exists) = registry.getPatient(_patientId);
        require(exists, "Patient does not exist");
        require(wallet == msg.sender, "Not the patient owner");
        _;
    }

    // ---- Functions ----

    /**
     * @notice Grant a provider access to the patient's records.
     * @param _patientId  The patient granting access.
     * @param _provider   The provider wallet being granted access.
     */
    // Give a provider access. Rejects an empty address and double grants.
    function grantAccess(bytes32 _patientId, address _provider) external onlyPatientOwner(_patientId) {
        require(_provider != address(0), "Invalid provider address");
        require(!accessPermissions[_patientId][_provider], "Access already granted");

        accessPermissions[_patientId][_provider] = true;
        providerList[_patientId].push(_provider);

        emit AccessGranted(_patientId, _provider, block.timestamp);
    }

    /**
     * @notice Revoke a provider's access to the patient's records.
     */
    // Take access away. The history stays in the logs.
    function revokeAccess(bytes32 _patientId, address _provider) external onlyPatientOwner(_patientId) {
        require(accessPermissions[_patientId][_provider], "Access not currently granted");

        accessPermissions[_patientId][_provider] = false;

        emit AccessRevoked(_patientId, _provider, block.timestamp);
    }

    /**
     * @notice Check whether a provider currently has access to a patient's records.
     */
    // Answers yes or no: does this provider have access right now? Reading costs
    // no gas.
    function hasAccess(bytes32 _patientId, address _provider) external view returns (bool) {
        return accessPermissions[_patientId][_provider];
    }

    /**
     * @notice Get all providers who have been granted access (includes revoked — check hasAccess).
     */
    // Lists providers who were ever granted access.
    function getProviders(bytes32 _patientId) external view returns (address[] memory) {
        return providerList[_patientId];
    }
}
