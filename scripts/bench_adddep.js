// Gas of addDependency (first edge / second parent) and, if present, revocationStatus.
const { ethers } = require("hardhat");
const MR = ethers.zeroPadValue("0x01", 32);
async function main() {
  const [owner, issuer] = await ethers.getSigners();
  const V = await ethers.getContractFactory("MockVerifier");
  const v = await V.deploy(true); await v.waitForDeployment();
  const R = await ethers.getContractFactory("RevocationRegistry");
  const r = await R.deploy(owner.address, await v.getAddress()); await r.waitForDeployment();
  const DID = "did:example:issuer-A";
  await r.connect(owner).authorizeIssuer(issuer.address, DID);
  const id = (n) => ethers.zeroPadValue(ethers.toBeHex(n), 32);
  const reg = async (n) => r.connect(issuer).registerCertificate(
    id(n), MR, DID, [0n,0n], [[0n,0n],[0n,0n]], [0n,0n], [BigInt(id(n)), BigInt(MR)]);
  for (let n = 1; n <= 40; n++) await reg(n);
  const g = async (p, c) => (await (await r.connect(issuer).addDependency(id(p), id(c), DID)).wait()).gasUsed;
  console.log("addDependency first edge (new parent list, new child):", (await g(1, 2)).toString());
  console.log("addDependency 2nd edge, same parent, new child       :", (await g(1, 3)).toString());
  console.log("addDependency 2nd parent for an already-linked child  :", (await g(4, 2)).toString());
  if (r.revocationStatus) {
    for (let n = 6; n <= 38; n++) await g(n - 1, n); // chain 5→6→…→38 (34 nodes)
    const e = async (c) => (await r.revocationStatus.estimateGas(id(c))).toString();
    console.log("revocationStatus estimateGas, no parents (cert 1)    :", await e(1));
    console.log("revocationStatus estimateGas, chain depth 2 (cert 7)  :", await e(7));
    console.log("revocationStatus estimateGas, chain depth 32 (cert 37):", await e(37));
  }
}
main().catch((e) => { console.error(e); process.exit(1); });
