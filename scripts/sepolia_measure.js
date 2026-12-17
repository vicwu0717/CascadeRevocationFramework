/**
 * sepolia_measure.js -- single-signer on-chain measurement (public testnet or local dry run).
 *
 * The signer is the registry owner AND the issuer (one private key is enough).
 *
 * Part A (PART=A, default): real Groth16 proofs on an already deployed registry.
 *   Registers certID 111, 222, 333 with the proofs in scripts/poc_proofs.json, adds
 *   111->222 and 222->333, revokes 111 with revokeCascade and checks that all three
 *   are revoked.  Needs REGISTRY_ADDRESS (the registry deployed by scripts/deploy.js)
 *   on a public network.  Each certID can be registered once per registry, so Part A
 *   can be completed only once on a given registry.
 *
 * Part B (PART=B or AB): revokeCascade gas versus chain depth with a MockVerifier.
 *   Deploys a SEPARATE measurement registry that uses MockVerifier (proof cost excluded,
 *   same method as the paper's depth benchmark and the topology benchmark), builds a
 *   linear chain of depth+1 certificates for each depth in DEPTHS (default "5,10"),
 *   and revokes the root.  The mock-verifier registry accepts any proof: it is a
 *   measurement instrument only and must never be used as a trust anchor.
 *
 * Environment variables:
 *   REGISTRY_ADDRESS  deployed RevocationRegistry (Part A on a public network)
 *   PART              A | B | AB          (default A)
 *   DEPTHS            e.g. "5,10,20,32"   (default "5,10")
 *   DID               issuer DID          (default "did:example:issuer001")
 *   OUT_DIR           output directory    (default "results_sepolia")
 *
 * Usage:
 *   npx hardhat run scripts/sepolia_measure.js                      # local dry run
 *   PART=AB npx hardhat run scripts/sepolia_measure.js              # local dry run, both parts
 *   REGISTRY_ADDRESS=0x... npx hardhat run scripts/sepolia_measure.js --network sepolia
 */
"use strict";

const hre  = require("hardhat");
const path = require("path");
const fs   = require("fs");

const { ethers, network } = hre;

const PART   = (process.env.PART || "A").toUpperCase();
const DEPTHS = (process.env.DEPTHS || "5,10").split(",").map((s) => parseInt(s.trim(), 10));
const DID    = process.env.DID || "did:example:issuer001";
const OUT    = process.env.OUT_DIR || "results_sepolia";

const records = [];

const id32 = (n) => ethers.zeroPadValue(ethers.toBeHex(n), 32);

/** Send one transaction, wait for its receipt, and record gas / block / timing. */
async function measure(label, sendFn) {
  const t0 = Date.now();
  const tx = await sendFn();
  const t1 = Date.now();
  const r  = await tx.wait();
  const t2 = Date.now();
  const blk = await r.getBlock();
  const price = r.gasPrice; // effective gas price (wei)
  const rec = {
    label,
    txHash: r.hash,
    blockNumber: r.blockNumber,
    blockTimestamp: blk.timestamp,
    gasUsed: r.gasUsed.toString(),
    effectiveGasPriceWei: price.toString(),
    feeWei: (r.gasUsed * price).toString(),
    submitMs: t1 - t0,
    confirmMs: t2 - t1,
  };
  records.push(rec);
  console.log(
    `  ${label.padEnd(34)} gas=${rec.gasUsed.padStart(9)}  block=${rec.blockNumber}  confirm=${rec.confirmMs} ms`
  );
  return r;
}

async function ensureIssuer(registry, signer) {
  const rec = await registry.authorizedIssuers(signer.address);
  if (rec.active) {
    if (rec.did !== DID) {
      throw new Error(`Signer already authorised with DID "${rec.did}". Re-run with DID="${rec.did}".`);
    }
    console.log("  issuer already authorised:", signer.address, "->", rec.did);
    return;
  }
  const owner = await registry.owner();
  if (owner.toLowerCase() !== signer.address.toLowerCase()) {
    throw new Error(`Signer ${signer.address} is not the registry owner (${owner}); cannot authorise itself.`);
  }
  await measure("authorizeIssuer", () => registry.authorizeIssuer(signer.address, DID));
}

async function partA(signer) {
  console.log("\n=== Part A: real Groth16 proofs (certID 111, 222, 333) ===");
  let registry;
  if (process.env.REGISTRY_ADDRESS) {
    registry = await ethers.getContractAt("RevocationRegistry", process.env.REGISTRY_ADDRESS, signer);
    console.log("  using registry:", process.env.REGISTRY_ADDRESS);
  } else if (network.name === "hardhat") {
    const V = await ethers.getContractFactory("Groth16Verifier");
    const v = await V.deploy(); await v.waitForDeployment();
    const R = await ethers.getContractFactory("RevocationRegistry");
    registry = await R.deploy(signer.address, await v.getAddress()); await registry.waitForDeployment();
    console.log("  local dry run: deployed registry", await registry.getAddress());
  } else {
    throw new Error("Set REGISTRY_ADDRESS to the registry deployed by scripts/deploy.js.");
  }

  const proofs = JSON.parse(fs.readFileSync(path.join(__dirname, "poc_proofs.json"), "utf8"));
  const ids = [111, 222, 333];

  for (const n of ids) {
    if ((await registry.anchors(id32(n))).timestamp !== 0n) {
      console.log(`  certID ${n} is already registered on this registry; Part A can only be completed once. Skipping Part A.`);
      return;
    }
  }

  await ensureIssuer(registry, signer);

  for (const n of ids) {
    const { pA, pB, pC, pubSignals, merkleRoot } = proofs[n];
    const root = ethers.zeroPadValue(ethers.toBeHex(BigInt(merkleRoot)), 32);
    await measure(`registerCertificate ${n}`, () =>
      registry.registerCertificate(id32(n), root, DID, pA, pB, pC, pubSignals));
  }
  await measure("addDependency 111->222", () => registry.addDependency(id32(111), id32(222), DID));
  await measure("addDependency 222->333", () => registry.addDependency(id32(222), id32(333), DID));

  const r = await measure("revokeCascade 111 (depth 2)", () =>
    registry.revokeCascade(id32(111), DID, "sepolia measurement"));
  const ok = [];
  for (const n of ids) ok.push(await registry.isRevoked(id32(n)));
  console.log("  isRevoked(111,222,333) =", ok.join(", "));
  if (!ok.every(Boolean)) throw new Error("Cascade did not reach all certificates.");
  console.log("  cascade verified; revokeCascade gas =", r.gasUsed.toString());
}

async function partB(signer) {
  console.log("\n=== Part B: revokeCascade gas versus depth (MockVerifier measurement registry) ===");
  const M = await ethers.getContractFactory("MockVerifier");
  const m = await M.deploy(true); await m.waitForDeployment();
  const R = await ethers.getContractFactory("RevocationRegistry");
  const registry = await R.deploy(signer.address, await m.getAddress()); await registry.waitForDeployment();
  console.log("  measurement registry (MockVerifier):", await registry.getAddress());
  console.log("  mock verifier                      :", await m.getAddress());
  await ensureIssuer(registry, signer);

  const root = ethers.zeroPadValue("0x01", 32);
  for (const depth of DEPTHS) {
    console.log(`\n  -- chain depth ${depth} (${depth + 1} certificates) --`);
    const base = depth * 1000;
    const ids = Array.from({ length: depth + 1 }, (_, i) => id32(base + i));
    for (let i = 0; i < ids.length; i++) {
      const pub = [BigInt(ids[i]), BigInt(root)];
      await registry.registerCertificate(ids[i], root, DID, [0n, 0n], [[0n, 0n], [0n, 0n]], [0n, 0n], pub)
        .then((tx) => tx.wait());
    }
    for (let i = 0; i < ids.length - 1; i++) {
      await registry.addDependency(ids[i], ids[i + 1], DID).then((tx) => tx.wait());
    }
    const r = await measure(`revokeCascade depth ${depth}`, () =>
      registry.revokeCascade(ids[0], DID, "depth measurement"));
    const last = await registry.isRevoked(ids[ids.length - 1]);
    console.log("  last descendant revoked:", last);
    if (!last) throw new Error(`Depth ${depth}: cascade incomplete (see continueCascade).`);
  }
}

async function main() {
  const [signer] = await ethers.getSigners();
  const bal0 = await ethers.provider.getBalance(signer.address);
  const net = await ethers.provider.getNetwork();
  console.log("network :", network.name, "(chainId", net.chainId.toString() + ")");
  console.log("signer  :", signer.address);
  console.log("balance :", ethers.formatEther(bal0), "ETH");
  console.log("DID     :", DID, "  PART:", PART);

  if (PART.includes("A")) await partA(signer);
  if (PART.includes("B")) await partB(signer);

  const bal1 = await ethers.provider.getBalance(signer.address);
  console.log("\nETH spent by signer (incl. unrecorded setup txs):", ethers.formatEther(bal0 - bal1));

  fs.mkdirSync(OUT, { recursive: true });
  const file = path.join(OUT, `measure_${network.name}_${Date.now()}.json`);
  fs.writeFileSync(file, JSON.stringify({
    network: network.name, chainId: net.chainId.toString(), signer: signer.address,
    part: PART, did: DID, registryAddress: process.env.REGISTRY_ADDRESS || null,
    records,
  }, null, 2));
  console.log("results written to", file);
}

main().catch((e) => { console.error(e); process.exit(1); });
