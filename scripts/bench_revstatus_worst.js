// Worst-case revocationStatus: leaf with N distinct parents (fan-in), nothing revoked.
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
  const reg = (n) => r.connect(issuer).registerCertificate(
    id(n), MR, DID, [0n,0n], [[0n,0n],[0n,0n]], [0n,0n], [BigInt(id(n)), BigInt(MR)]);
  await reg(1); // leaf
  let have_ = 0;
  for (const N of [64, 128]) {
    // grow parent set up to N
    const have = have_ ;
    for (let n = 2 + have; n < 2 + N; n++) {
      await reg(n);
      await r.connect(issuer).addDependency(id(n), id(1), DID);
    }
    have_ = N;
    console.log("built", N);
    const [rev, trunc] = await r.revocationStatus(id(1));
    console.log("called", N);
    // measure by sending the view call as a transaction (gasUsed from receipt)
    const tx = await issuer.sendTransaction({
      to: await r.getAddress(),
      data: r.interface.encodeFunctionData("revocationStatus", [id(1)]),
      gasLimit: 16_000_000,
    });
    const gas = (await tx.wait()).gasUsed;
    console.log(`fan-in ${N}: revoked=${rev} truncated=${trunc} txGas=${gas}`);
  }
}
main().catch((e) => { console.error(e); process.exit(1); });
