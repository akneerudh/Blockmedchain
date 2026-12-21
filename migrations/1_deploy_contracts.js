// FILE IN ONE LINE: the Truffle tool's version of contract deployment. The app
// itself uses deploy_contracts.py.
const PatientRegistry = artifacts.require("PatientRegistry");
const EHRStorage = artifacts.require("EHRStorage");
const AccessControl = artifacts.require("AccessControl");

module.exports = async function (deployer) {
  // 1. Deploy PatientRegistry first (no dependencies)
  await deployer.deploy(PatientRegistry);
  const registryInstance = await PatientRegistry.deployed();

  // 2. Deploy EHRStorage (standalone)
  await deployer.deploy(EHRStorage);

  // 3. Deploy AccessControl with reference to PatientRegistry
  await deployer.deploy(AccessControl, registryInstance.address);
};
