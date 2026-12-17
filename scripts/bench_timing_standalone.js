/**
 * bench_timing_standalone.js  (v4 — manual curve_bn128 cache trick)
 * Run with: node scripts/bench_timing_standalone.js
 *
 * Trick: call getCurveFromName('bn128', {singleThread:true}) to get a
 *   singleThread curve, then store it in globalThis.curve_bn128 so that
 *   groth16.verify reuses it without spawning worker threads.
 */
"use strict";

const snarkjs           = require("snarkjs");
const { buildPoseidon } = require("circomlibjs");
const { execFileSync }  = require("child_process");
const path  = require("path");
const fs    = require("fs");
const os    = require("os");

// ── Paths ─────────────────────────────────────────────────────────────────────
const BUILD   = path.resolve(__dirname, "../circuits/build");
const WASM    = path.join(BUILD, "certificate_verifier_js/certificate_verifier.wasm");
const GEN_WIT = path.join(BUILD, "certificate_verifier_js/generate_witness.js");
const ZKEY    = path.join(BUILD, "zkey_final.zkey");
const VK      = path.join(BUILD, "vk.json");
const TMP     = os.tmpdir();

const DEPTH    = 20;
const N_ATTR   = 5;
const N_TRIALS = Number(process.env.N_TRIALS || 5);
const WARMUP   = 1;
const CERT_ID  = 789012;

function poseidonHash(poseidon, values) {
  return poseidon.F.toObject(poseidon(values));
}
function buildMerkleTree(poseidon, leaf, levels = 20) {
  const pathElements = [], pathIndices = [];
  let current = leaf;
  for (let i = 0; i < levels; i++) {
    pathElements.push("0"); pathIndices.push("0");
    current = poseidonHash(poseidon, [current, 0n]);
  }
  return { root: current.toString(), pathElements, pathIndices };
}
async function buildInput(poseidon, certId) {
  const certID       = BigInt(certId);
  const attributes   = [1n, 2n, 3n, 4n, 5n];
  const issuerSecret = 0xDEADBEEFn;
  const leaf = poseidonHash(poseidon, [certID, ...attributes, issuerSecret]);
  const { root, pathElements, pathIndices } = buildMerkleTree(poseidon, leaf);
  return {
    certID: certID.toString(),
    attributes: attributes.map(a => a.toString()),
    issuerSecret: issuerSecret.toString(),
    merkleRoot: root, pathElements, pathIndices,
  };
}

function hrMs() { const [s, ns] = process.hrtime(); return s * 1000 + ns / 1e6; }
function stats(arr) {
  const sorted = [...arr].sort((a, b) => a - b);
  const mean   = arr.reduce((s, x) => s + x, 0) / arr.length;
  const med    = arr.length % 2 === 0
    ? (sorted[arr.length/2-1] + sorted[arr.length/2]) / 2
    : sorted[Math.floor(arr.length/2)];
  return { mean: +mean.toFixed(1), median: +med.toFixed(1),
           min: +sorted[0].toFixed(1), max: +sorted[sorted.length-1].toFixed(1),
           raw: arr.map(v => +v.toFixed(1)) };
}

(async () => {
  console.log("=== Proof Generation & Verification Benchmark (v4) ===");
  console.log(`Circuit: CertificateVerifier(${DEPTH},${N_ATTR})  |  Trials: ${N_TRIALS} + ${WARMUP} warm-up\n`);

  for (const p of [WASM, GEN_WIT, ZKEY, VK]) {
    if (!fs.existsSync(p)) { console.error("MISSING:", p); process.exit(1); }
  }

  // ── Pre-warm: build BN128 in singleThread mode, manually cache it ─────────
  process.stdout.write("Pre-building BN128 curve (singleThread) ... ");
  const curve = await snarkjs.curves.getCurveFromName("bn128", { singleThread: true });
  // Store in globalThis so groth16.verify's internal buildBn128(false) picks it up
  globalThis.curve_bn128 = curve;
  console.log("done.\n");

  const poseidon = await buildPoseidon();
  const vKey     = JSON.parse(fs.readFileSync(VK, "utf8"));
  const input    = await buildInput(poseidon, CERT_ID);

  const inPath   = path.join(TMP, `bench_input_${CERT_ID}.json`);
  const wtnsPath = path.join(TMP, `bench_witness_${CERT_ID}.wtns`);
  fs.writeFileSync(inPath, JSON.stringify(input));

  const witnessMs = [], proveMs = [], verifyMs = [];
  let proofSizeBytes = 0, calldataBytes = 0;

  for (let i = 0; i < WARMUP + N_TRIALS; i++) {
    const isWarmup = i < WARMUP;
    const label    = isWarmup ? "[warm-up]" : `[trial ${i-WARMUP+1}/${N_TRIALS}]`;

    // Witness generation
    const tw0 = hrMs();
    execFileSync(process.execPath, [GEN_WIT, WASM, inPath, wtnsPath], { stdio: "pipe" });
    const dtW = hrMs() - tw0;

    // Proof generation (singleThread)
    const tp0 = hrMs();
    const { proof, publicSignals } = await snarkjs.groth16.prove(ZKEY, wtnsPath, null, { singleThread: true });
    const dtP = hrMs() - tp0;

    // Off-chain verify (reuses globalThis.curve_bn128 — no new worker spawned)
    const tv0 = hrMs();
    const valid = await snarkjs.groth16.verify(vKey, publicSignals, proof);
    const dtV = hrMs() - tv0;

    if (!valid) { console.error("Proof FAILED verification!"); process.exit(1); }

    console.log(`  ${label}  witness=${dtW.toFixed(0)} ms  prove=${dtP.toFixed(0)} ms  verify=${dtV.toFixed(2)} ms`);

    if (!isWarmup) {
      witnessMs.push(dtW);
      proveMs.push(dtP);
      verifyMs.push(dtV);
      if (i === WARMUP) {
        proofSizeBytes = Buffer.byteLength(JSON.stringify(proof, null, 2), "utf8");
        const cd    = await snarkjs.groth16.exportSolidityCallData(proof, publicSignals);
        const arr   = JSON.parse("[" + cd + "]");
        const words = [arr[0], arr[1].flat(), arr[2], arr[3]].flat().length;
        calldataBytes = words * 32;
      }
    }
  }

  try { fs.unlinkSync(inPath); fs.unlinkSync(wtnsPath); } catch {}

  const sw = stats(witnessMs);
  const sp = stats(proveMs);
  const st = stats(witnessMs.map((w,i) => w + proveMs[i]));
  const sv = stats(verifyMs);

  console.log("\n=== Results ===");
  console.log(`Witness generation  : mean=${sw.mean} ms  median=${sw.median} ms  min=${sw.min} ms  max=${sw.max} ms`);
  console.log(`Proof generation    : mean=${sp.mean} ms  median=${sp.median} ms  min=${sp.min} ms  max=${sp.max} ms`);
  console.log(`Total (wit+prove)   : mean=${st.mean} ms  median=${st.median} ms  min=${st.min} ms  max=${st.max} ms`);
  console.log(`Off-chain verify    : mean=${sv.mean} ms  median=${sv.median} ms  min=${sv.min} ms  max=${sv.max} ms`);
  console.log(`Proof JSON size     : ${proofSizeBytes} bytes`);
  console.log(`Calldata ABI bytes  : ${calldataBytes} bytes  (${calldataBytes/32} × 32-byte words)`);

  const out = {
    timestamp:  new Date().toISOString(),
    platform:   `Node.js ${process.version}, ${os.type()} ${os.arch()}`,
    cpu:        `${os.cpus()[0].model}, ${os.cpus().length} logical CPUs`,
    total_mem_gib: +(os.totalmem()/2**30).toFixed(1),
    kernel:     os.release(),
    circuit:    { name: `CertificateVerifier(${DEPTH},${N_ATTR})`, constraints: 5221, variables: 5249, public_inputs: 2, private_inputs: 46 },
    n_trials:   N_TRIALS,
    witness_gen_ms:     sw,
    proof_gen_ms:       sp,
    total_prove_ms:     st,
    offchain_verify_ms: sv,
    proof_json_bytes:   proofSizeBytes,
    calldata_abi_bytes: calldataBytes,
  };
  const outPath = path.join(BUILD, "bench_results.json");
  fs.writeFileSync(outPath, JSON.stringify(out, null, 2));
  console.log(`\nResults saved → ${outPath}`);
  process.exit(0);
})().catch(e => { console.error(e); process.exit(1); });
