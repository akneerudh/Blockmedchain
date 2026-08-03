// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;

import "./PatientRegistry.sol";

/**
 * @title AccessControl
 * @notice Allows patients to grant or revoke data access to healthcare providers in real time.
 *         Emits events for a full audit trail.
 */
contract AccessControl {

    PatientRegistry public registry;

    // patientId => (providerAddress => isGranted)
    mapping(bytes32 => mapping(address => bool)) private accessPermissions;

    // patientId => list of providers who have (or had) access
    mapping(bytes32 => address[]) private providerList;

    // ---- Events (used for audit trail) ----
    event AccessGranted(bytes32 indexed patientId, address indexed provider, uint256 timestamp);
    event AccessRevoked(bytes32 indexed patientId, address indexed provider, uint256 timestamp);

    constructor(address _registryAddress) {
        registry = PatientRegistry(_registryAddress);
    }

    // ---- Modifiers ----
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
    function revokeAccess(bytes32 _patientId, address _provider) external onlyPatientOwner(_patientId) {
        require(accessPermissions[_patientId][_provider], "Access not currently granted");

        accessPermissions[_patientId][_provider] = false;

        emit AccessRevoked(_patientId, _provider, block.timestamp);
    }

    /**
     * @notice Check whether a provider currently has access to a patient's records.
     */
    function hasAccess(bytes32 _patientId, address _provider) external view returns (bool) {
        return accessPermissions[_patientId][_provider];
    }

    /**
     * @notice Get all providers who have been granted access (includes revoked — check hasAccess).
     */
    function getProviders(bytes32 _patientId) external view returns (address[] memory) {
        return providerList[_patientId];
    }
}
