/**
 * measure_consent_gas.js
 *
 * Gas of the child-issuer consent mechanism for cross-issuer dependency edges
 * (Hardhat in-process EVM, MockVerifier). Reported in Supplementary Table S3.
 *
 * Run:  npx hardhat run scripts/measure_consent_gas.js
 */
const { ethers } = require("hardhat");

const MERKLE_ROOT = ethers.zeroPadValue("0x01", 32);
const ZP = { pA: [0n, 0n], pB: [[0n, 0n], [0n, 0n]], pC: [0n, 0n] };
const DID_A = "did:example:issuer-A";
const DID_B = "did:example:issuer-B";

function makeCert(seed) {
  const certID = ethers.zeroPadValue(ethers.toBeHex(seed), 32);
  return { certID, pubSig: [BigInt(certID), BigInt(MERKLE_ROOT)] };
}

async function main() {
  const [owner, issuerA, issuerB] = await ethers.getSigners();
  const verifier = await (await ethers.getContractFactory("MockVerifier")).deploy(true);
  await verifier.waitForDeployment();
  const registry = await (await ethers.getContractFactory("RevocationRegistry"))
    .deploy(owner.address, await verifier.getAddress());
  await registry.waitForDeployment();
  await registry.connect(owner).authorizeIssuer(issuerA.address, DID_A);
  await registry.connect(owner).authorizeIssuer(issuerB.address, DID_B);

  const reg = async (issuer, did, seed) => {
    const { certID, pubSig } = makeCert(seed);
    await registry.connect(issuer).registerCertificate(
      certID, MERKLE_ROOT, did, ZP.pA, ZP.pB, ZP.pC, pubSig);
    return certID;
  };
  const pA = await reg(issuerA, DID_A, 14001); // parent, issuer A
  const pA2 = await reg(issuerA, DID_A, 14002); // second parent, issuer A
  const cB = await reg(issuerB, DID_B, 14003); // child, issuer B
  const cA = await reg(issuerA, DID_A, 14004); // child, issuer A

  const gas = async (tx) => Number((await (await tx).wait()).gasUsed);
  const out = {
    setDependencyApproval: await gas(registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, true)),
    addDependency_crossIssuer_approved: await gas(registry.connect(issuerA).addDependency(pA, cB, DID_A)),
    addDependency_sameIssuer: await gas(registry.connect(issuerA).addDependency(pA2, cA, DID_A)),
  };
  console.log(JSON.stringify(out, null, 2));
}
main().catch((e) => { console.error(e); process.exit(1); });
