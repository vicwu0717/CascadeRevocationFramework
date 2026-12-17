/**
 * circuit_pathindices.test.js
 *
 * Circuit-level tests for the Merkle-path index constraint
 *   pathIndices[i] * (pathIndices[i] - 1) === 0
 * in circuits/certificate_verifier.circom (second circuit version, 5,221 constraints).
 *
 * The tests use the compiled WebAssembly witness generator in circuits/build/.
 * A witness is only produced when every R1CS constraint is satisfied, so a
 * rejected witness means the input violates the circuit.
 *
 *  - honest input                          -> witness, Groth16 proof, verification OK
 *  - index 2 at one level                  -> witness generation fails
 *  - forged leaf + non-boolean index       -> witness generation fails
 *    (the same input produced a verifying proof under the first circuit version
 *     without the constraint; see scripts/demo_pathindices_forgery.js)
 */
const { expect } = require("chai");
const { buildPoseidon } = require("circomlibjs");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

const BUILD = path.join(__dirname, "../circuits/build");
const WASM = path.join(BUILD, "certificate_verifier_js/certificate_verifier.wasm");
const GEN = path.join(BUILD, "certificate_verifier_js/generate_witness.js");
const ZKEY = path.join(BUILD, "zkey_final.zkey");
const P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const mod = (x) => ((x % P) + P) % P;
function inv(a) {
  let [r0, r1, s0, s1] = [P, mod(a), 0n, 1n];
  while (r1 !== 0n) { const q = r0 / r1; [r0, r1] = [r1, r0 - q * r1]; [s0, s1] = [s1, s0 - q * s1]; }
  return mod(s0);
}

describe("17. Circuit: Merkle path indices must be boolean", function () {
  this.timeout(120000);
  let H, tmp, honest, root, leaf;

  before(async function () {
    if (!fs.existsSync(WASM) || !fs.existsSync(ZKEY)) this.skip();
    const poseidon = await buildPoseidon();
    H = (xs) => poseidon.F.toObject(poseidon(xs));
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pidx-"));
    const secret = 0xDEADBEEFn, attrs = [1n, 2n, 3n, 4n, 5n];
    leaf = H([111n, ...attrs, secret]);
    root = leaf;
    for (let i = 0; i < 20; i++) root = H([root, 0n]);
    honest = {
      certID: "111", attributes: attrs.map(String), issuerSecret: secret.toString(),
      merkleRoot: root.toString(),
      pathElements: Array(20).fill("0"), pathIndices: Array(20).fill("0"),
    };
  });
  after(() => { if (tmp) fs.rmSync(tmp, { recursive: true, force: true }); });

  // The generated witness calculator runs in a child process; it exits non-zero when a
  // constraint (assert) fails, which keeps a failing witness from affecting the test process.
  const calc = async (input) => {
    const inP = path.join(tmp, "input.json");
    fs.writeFileSync(inP, JSON.stringify(input));
    execFileSync(process.execPath, [GEN, WASM, inP, path.join(tmp, "w.wtns")], { stdio: "pipe" });
  };

  it("accepts an honest witness and the Groth16 proof verifies", async function () {
    await calc(honest);
    // prove and verify in a child process (snarkjs starts worker threads that are not needed here)
    const script = `
      const snarkjs = require("snarkjs"); const fs = require("fs");
      (async () => {
        // build the BN128 curve once in single-thread mode; groth16.verify then reuses it instead of
        // starting one worker thread per CPU core (which can exhaust memory on machines with many cores)
        globalThis.curve_bn128 = await snarkjs.curves.getCurveFromName("bn128", { singleThread: true });
        const { proof, publicSignals } = await snarkjs.groth16.prove(process.argv[1], process.argv[2], null, { singleThread: true });
        const vk = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
        const ok = await snarkjs.groth16.verify(vk, publicSignals, proof);
        console.log(JSON.stringify({ ok, publicSignals })); process.exit(0);
      })();`;
    const out = execFileSync(process.execPath, ["-e", script, ZKEY, path.join(tmp, "w.wtns"), path.join(BUILD, "vk.json")],
      { cwd: path.join(__dirname, ".."), stdio: "pipe" }).toString().trim().split("\n").pop();
    const res = JSON.parse(out);
    expect(res.publicSignals).to.deep.equal(["111", root.toString()]);
    expect(res.ok).to.equal(true);
  });

  it("rejects a path index equal to 2", async function () {
    const bad = { ...honest, pathIndices: honest.pathIndices.slice() };
    bad.pathIndices[3] = "2";
    let failed = false;
    try { await calc(bad); } catch (e) { failed = true; }
    expect(failed).to.equal(true);
  });

  it("rejects the forged leaf with a non-boolean index that reaches the honest root", async function () {
    const forgedAttrs = [7n, 7n, 7n, 7n, 7n], forgedSecret = 12345n;
    const f = H([999n, ...forgedAttrs, forgedSecret]);
    const L = leaf, R = 0n;
    const s = mod(L + R - f);
    const k = mod((L - f) * inv(L + R - 2n * f));
    expect(k !== 0n && k !== 1n).to.equal(true);
    // the swap relation without the boolean constraint: left = f + k(s-f) = L, right = s - k(s-f) = R
    expect(mod(f + k * (s - f))).to.equal(L);
    expect(mod(s - k * (s - f))).to.equal(R);
    const forged = {
      certID: "999", attributes: forgedAttrs.map(String), issuerSecret: forgedSecret.toString(),
      merkleRoot: root.toString(),
      pathElements: ["0", ...Array(19).fill("0")], pathIndices: Array(20).fill("0"),
    };
    forged.pathElements[0] = s.toString();
    forged.pathIndices[0] = k.toString();
    let failed = false;
    try { await calc(forged); } catch (e) { failed = true; }
    expect(failed).to.equal(true);
  });
});
