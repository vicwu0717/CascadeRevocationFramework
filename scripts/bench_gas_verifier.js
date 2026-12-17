/**
 * bench_gas_verifier.js
 * Minimal Hardhat script: deploy Groth16Verifier, call verifyProof with
 * real calldata, report gas.  Does NOT load snarkjs.
 *
 * Run: npx hardhat run scripts/bench_gas_verifier.js --network hardhat
 */
"use strict";

const hre  = require("hardhat");
const path = require("path");
const fs   = require("fs");

async function main() {
  // ── Load real calldata from proof_poc.json + public_poc.json ──────────────
  const BUILD      = path.join(__dirname, "../circuits/build");
  const proof      = JSON.parse(fs.readFileSync(path.join(BUILD, "proof_poc.json"), "utf8"));
  const publicSigs = JSON.parse(fs.readFileSync(path.join(BUILD, "public_poc.json"), "utf8"));

  // Convert proof fields to Solidity call format (uint[2], uint[2][2], uint[2], uint[2])
  function toBig(v) { return BigInt(v); }

  const pA = [toBig(proof.pi_a[0]), toBig(proof.pi_a[1])];
  const pB = [
    [toBig(proof.pi_b[0][1]), toBig(proof.pi_b[0][0])],  // snarkjs uses reversed order for G2
    [toBig(proof.pi_b[1][1]), toBig(proof.pi_b[1][0])],
  ];
  const pC = [toBig(proof.pi_c[0]), toBig(proof.pi_c[1])];
  const pubSignals = publicSigs.map(s => toBig(s));

  console.log("certID (public signal):", pubSignals[0].toString());

  // ── Deploy Groth16Verifier ────────────────────────────────────────────────
  process.stdout.write("Deploying Groth16Verifier ... ");
  const Verifier = await hre.ethers.getContractFactory("Groth16Verifier");
  const verifier = await Verifier.deploy();
  await verifier.waitForDeployment();
  console.log("deployed at:", await verifier.getAddress());

  // ── Call verifyProof (static call) and measure gas ────────────────────────
  // 1. estimateGas
  const gasEst = await verifier.verifyProof.estimateGas(pA, pB, pC, pubSignals);
  console.log(`estimateGas(verifyProof):  ${gasEst.toString()} gas`);

  // 2. Send as a real tx to get actual gasUsed
  const [signer] = await hre.ethers.getSigners();
  // Wrap in a tiny helper contract or just call as a view — verifyProof is view so use callStatic
  const result = await verifier.verifyProof.staticCall(pA, pB, pC, pubSignals);
  console.log(`verifyProof returns:       ${result}`);

  // 3. Real transaction (sendTransaction to the view function) -> receipt.gasUsed
  const data = verifier.interface.encodeFunctionData("verifyProof", [pA, pB, pC, pubSignals]);
  const tx = await signer.sendTransaction({ to: await verifier.getAddress(), data });
  const rc = await tx.wait();
  let intrinsic = 21000;
  for (const b of Buffer.from(data.slice(2), "hex")) intrinsic += (b === 0 ? 4 : 16);
  const execGas = Number(rc.gasUsed) - intrinsic;
  console.log(`receipt.gasUsed (tx):      ${rc.gasUsed} gas`);
  console.log(`intrinsic (21000+calldata): ${intrinsic} gas`);
  console.log(`execution gas (verifier):  ${execGas} gas`);

  // ── Output ────────────────────────────────────────────────────────────────
  const out = {
    timestamp:       new Date().toISOString(),
    verifyProof_gas: gasEst.toString(),
    verifyProof_receipt_gasUsed: rc.gasUsed.toString(),
    intrinsic_gas: intrinsic,
    verifyProof_execution_gas: execGas,
    verifyProof_result: result,
    certID:          pubSignals[0].toString(),
  };
  const outPath = path.join(BUILD, "bench_gas_results.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log(`\nSaved → ${outPath}`);
}

main().catch(e => { console.error(e); process.exit(1); });
