/**
 * gen_poc_single_proof.js — regenerate circuits/build/{witness_poc.wtns,proof_poc.json,public_poc.json}
 * from circuits/build/input_poc.json (used by scripts/bench_gas_verifier.js).
 * Run: node scripts/gen_poc_single_proof.js
 */
"use strict";
const snarkjs = require("snarkjs");
const { execFileSync } = require("child_process");
const path = require("path");
const fs = require("fs");
const BUILD = path.join(__dirname, "../circuits/build");
(async () => {
  const curve = await snarkjs.curves.getCurveFromName("bn128", { singleThread: true });
  globalThis.curve_bn128 = curve;
  const wasm = path.join(BUILD, "certificate_verifier_js/certificate_verifier.wasm");
  const gen  = path.join(BUILD, "certificate_verifier_js/generate_witness.js");
  const wtns = path.join(BUILD, "witness_poc.wtns");
  execFileSync(process.execPath, [gen, wasm, path.join(BUILD, "input_poc.json"), wtns], { stdio: "pipe" });
  const { proof, publicSignals } = await snarkjs.groth16.prove(path.join(BUILD, "zkey_final.zkey"), wtns, null, { singleThread: true });
  const vk = JSON.parse(fs.readFileSync(path.join(BUILD, "vk.json"), "utf8"));
  const ok = await snarkjs.groth16.verify(vk, publicSignals, proof);
  fs.writeFileSync(path.join(BUILD, "proof_poc.json"), JSON.stringify(proof, null, 2));
  fs.writeFileSync(path.join(BUILD, "public_poc.json"), JSON.stringify(publicSignals));
  console.log("public signals:", publicSignals.length, "verify:", ok);
  process.exit(ok ? 0 : 1);
})().catch(e => { console.error(e); process.exit(1); });
