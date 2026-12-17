// Multi-topology cascade benchmark.
//   FAMILY=chain|star|tree|dag|diamond  REPS=5  [OUT_DIR=results] [STAR_SIZES=428,429]  npx hardhat run --no-compile scripts/bench_topologies.js
// For each topology and repetition a fresh registry is deployed, the graph is built
// (single issuer, MockVerifier so that proof cost is excluded), and the root is revoked.
// Reported per repetition: gas / success / wall-clock of the FIRST revokeCascade transaction,
// the revoked fraction after it, the continueCascade transactions needed to finish, and --
// when the single transaction fails -- a fallback (partitioned or bottom-up revocation).
const { ethers, network } = require("hardhat");
const fs = require("fs");

const FAMILY = process.env.FAMILY || "chain";
const REPS = parseInt(process.env.REPS || "5", 10);
const TX_GAS_LIMIT = 16777216n;
const MR = ethers.zeroPadValue("0x01", 32);
const DID = "did:example:issuer-A";
const id = (n) => ethers.zeroPadValue(ethers.toBeHex(n), 32);

// ---------- topology generators: {name, V, edges:[[p,c]], levels:[[ids]]} ----------
function chain(d) {
  const levels = []; const edges = [];
  for (let i = 0; i <= d; i++) { levels.push([i + 1]); if (i) edges.push([i, i + 1]); }
  return { name: `chain depth ${d}`, V: d + 1, edges, levels };
}
function star(n) {
  const kids = []; const edges = [];
  for (let i = 0; i < n; i++) { kids.push(i + 2); edges.push([1, i + 2]); }
  return { name: `star fan-out ${n}`, V: n + 1, edges, levels: [[1], kids] };
}
function ktree(k, h) {
  const levels = [[1]]; const edges = []; let next = 2;
  for (let l = 1; l <= h; l++) {
    const cur = [];
    for (const p of levels[l - 1]) for (let j = 0; j < k; j++) { edges.push([p, next]); cur.push(next++); }
    levels.push(cur);
  }
  return { name: `${k}-ary tree h=${h}`, V: next - 1, edges, levels };
}
// layered DAG: root, then `L` layers of width w; every node of layer >=2 has m distinct parents in the previous layer
function layered(L, w, m, label) {
  const levels = [[1]]; const edges = []; let next = 2;
  for (let l = 1; l <= L; l++) {
    const cur = [];
    for (let j = 0; j < w; j++) cur.push(next++);
    levels.push(cur);
    for (let j = 0; j < w; j++) {
      if (l === 1) edges.push([1, cur[j]]);
      else {
        const s = Math.max(1, Math.floor(w / m));
        for (let t = 0; t < m; t++) edges.push([levels[l - 1][(j + t * s) % w], cur[j]]);
      }
    }
  }
  return { name: label || `layered DAG L=${L} w=${w} m=${m}`, V: next - 1, edges, levels };
}
function diamonds(n) {
  const levels = []; const edges = []; let next = 1;
  let top = next++; levels.push([top]);
  for (let i = 0; i < n; i++) {
    const m1 = next++, m2 = next++, bot = next++;
    levels.push([m1, m2]); levels.push([bot]);
    edges.push([top, m1], [top, m2], [m1, bot], [m2, bot]);
    top = bot;
  }
  return { name: `diamond chain x${n} (depth ${2 * n})`, V: next - 1, edges, levels };
}

const FAMILIES = {
  chain:   () => [5, 10, 20, 32, 40].map(chain),
  star:    () => (process.env.STAR_SIZES ? process.env.STAR_SIZES.split(",").map((v) => parseInt(v, 10)) : [64, 128, 256, 400, 512]).map(star),
  tree:    () => [[2, 7], [3, 4], [3, 5], [5, 3], [5, 4], [10, 3], [2, 9], [2, 10]].map(([k, h]) => ktree(k, h)),
  dag:     () => [layered(4, 8, 2), layered(6, 16, 3), layered(5, 32, 4), layered(3, 16, 16, "complete-bipartite DAG L=3 w=16")],
  diamond: () => [8, 16, 17].map(diamonds),
};

// ---------- helpers ----------
async function deploy() {
  const [owner, issuer] = await ethers.getSigners();
  const v = await (await ethers.getContractFactory("MockVerifier")).deploy(true); await v.waitForDeployment();
  const r = await (await ethers.getContractFactory("RevocationRegistry")).deploy(owner.address, await v.getAddress());
  await r.waitForDeployment();
  await r.connect(owner).authorizeIssuer(issuer.address, DID);
  return r.connect(issuer);
}
async function build(r, topo) {
  for (let n = 1; n <= topo.V; n++)
    await (await r.registerCertificate(id(n), MR, DID, [0n, 0n], [[0n, 0n], [0n, 0n]], [0n, 0n], [BigInt(id(n)), BigInt(MR)])).wait();
  for (const [p, c] of topo.edges) await (await r.addDependency(id(p), id(c), DID)).wait();
}
async function lastReceipt() {
  const b = await ethers.provider.getBlock("latest");
  return ethers.provider.getTransactionReceipt(b.transactions[b.transactions.length - 1]);
}
// send a tx with the fixed gas limit; return {ok, gas, err, receipt}
async function send(fn) {
  try {
    const tx = await fn({ gasLimit: TX_GAS_LIMIT });
    const rc = await tx.wait();
    return { ok: true, gas: rc.gasUsed, receipt: rc };
  } catch (e) {
    const msg = String(e.message || e);
    let err = "revert";
    if (/CascadeDepthExceeded/.test(msg)) err = "CascadeDepthExceeded";
    let rc = null; try { rc = await lastReceipt(); } catch (_) {}
    if (err === "revert" && rc && rc.gasUsed >= TX_GAS_LIMIT - 1000n) err = "out-of-gas";
    return { ok: false, gas: rc ? rc.gasUsed : 0n, err, receipt: rc };
  }
}
function countRevoked(r, receipt) {
  if (!receipt) return 0;
  let n = 1; // the root itself
  for (const l of receipt.logs) { try { const p = r.interface.parseLog(l); if (p && p.name === "CascadeRevoked") n++; } catch (_) {} }
  return n;
}
// revokeCascade(node) followed by continueCascade until the frontier is empty
async function revokeAndDrain(r, node) {
  const first = await send((o) => r.revokeCascade(id(node), DID, "bench", o));
  if (!first.ok) return { ok: false, txs: 1, gas: first.gas, first };
  let txs = 1, gas = first.gas;
  while ((await r.pendingCascadeCount(id(node))) > 0n) {
    const c = await send((o) => r.continueCascade(id(node), o));
    txs++; gas += c.gas;
    if (!c.ok) return { ok: false, txs, gas, first };
  }
  return { ok: true, txs, gas, first };
}
async function revokedFraction(r, topo) {
  let n = 0;
  for (let i = 1; i <= topo.V; i++) if ((await r.anchors(id(i))).revoked) n++;
  return n / topo.V;
}
async function isRevoked(r, n) { return (await r.anchors(id(n))).revoked; }

// Fallback 1: top-down partition. Revoke every node of cut level c (each with its own cascade), then the root.
async function partitionAttempt(r, topo, c) {
  let txs = 0, gas = 0n;
  for (const n of topo.levels[c]) {
    if (await isRevoked(r, n)) continue;
    const x = await revokeAndDrain(r, n); txs += x.txs; gas += x.gas; if (!x.ok) return { ok: false };
  }
  const x = await revokeAndDrain(r, 1); txs += x.txs; gas += x.gas;
  return { ok: x.ok, txs, gas, cut: c };
}
// Fallback 2: bottom-up. Revoke whole layers from the deepest one upward until the root cascade becomes feasible.
async function bottomUp(r, topo) {
  let txs = 0, gas = 0n;
  for (let l = topo.levels.length - 1; l >= 1; l--) {
    for (const n of topo.levels[l]) {
      if (await isRevoked(r, n)) continue;
      const x = await revokeAndDrain(r, n); txs += x.txs; gas += x.gas; if (!x.ok) return { ok: false };
    }
    let feasible = true;
    try { await r.revokeCascade.staticCall(id(1), DID, "bench", { gasLimit: TX_GAS_LIMIT }); } catch (_) { feasible = false; }
    if (feasible) break;
  }
  const x = await revokeAndDrain(r, 1); txs += x.txs; gas += x.gas;
  return { ok: x.ok, txs, gas, cut: "bottom-up" };
}

async function runOne(topo) {
  const r = await deploy();
  await build(r, topo);
  const t0 = process.hrtime.bigint();
  const first = await send((o) => r.revokeCascade(id(1), DID, "bench", o));
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  const rec = { firstOk: first.ok, firstGas: Number(first.gas), firstErr: first.ok ? null : first.err, firstMs: ms };
  if (first.ok) {
    rec.revokedAfterFirst = countRevoked(r, first.receipt) / topo.V;
    rec.pendingAfterFirst = Number(await r.pendingCascadeCount(id(1)));
    let txs = 1, gas = first.gas;
    while ((await r.pendingCascadeCount(id(1))) > 0n) {
      const c = await send((o) => r.continueCascade(id(1), o)); txs++; gas += c.gas;
      if (!c.ok) break;
    }
    rec.strategy = rec.pendingAfterFirst > 0 ? "revokeCascade + continueCascade" : "single revokeCascade";
    rec.totalTxs = txs; rec.totalGas = Number(gas);
  } else {
    rec.revokedAfterFirst = 0; rec.pendingAfterFirst = 0;
    // fallback: partitioned revocation, then bottom-up
    let done = null;
    const maxCut = Math.min(topo.levels.length - 1, 12);
    for (let c = 1; c <= maxCut && !done; c++) {
      const snap = await network.provider.send("evm_snapshot");
      const res = await partitionAttempt(r, topo, c);
      if (res.ok) { done = { ...res, strategy: `partitioned (cut level ${c})` }; }
      else await network.provider.send("evm_revert", [snap]);
    }
    if (!done) {
      const snap = await network.provider.send("evm_snapshot");
      const res = await bottomUp(r, topo);
      if (res.ok) done = { ...res, strategy: "bottom-up layers" };
      else await network.provider.send("evm_revert", [snap]);
    }
    if (done) { rec.strategy = done.strategy; rec.totalTxs = done.txs + 1; rec.totalGas = Number(done.gas + first.gas); rec.fallbackTxs = done.txs; rec.fallbackGas = Number(done.gas); }
    else { rec.strategy = "none (limit)"; rec.totalTxs = 1; rec.totalGas = Number(first.gas); }
  }
  rec.finalCompletion = await revokedFraction(r, topo);
  return rec;
}

async function main() {
  let topos = FAMILIES[FAMILY]();
  // IDX=4 or IDX=6,7 restricts the run to some topologies of the family; TAG names the output file
  // (heavy topologies are run one repetition per process to keep the in-process EVM within memory).
  if (process.env.IDX) topos = process.env.IDX.split(",").map((i) => topos[parseInt(i, 10)]);
  const out = []; const outDir = process.env.OUT_DIR || "results"; fs.mkdirSync(outDir, { recursive: true });
  const file = `${outDir}/results_topo_${FAMILY}${process.env.TAG ? "_" + process.env.TAG : ""}.json`;
  for (const topo of topos) {
    const reps = [];
    for (let i = 0; i < REPS; i++) {
      const t = Date.now();
      reps.push(await runOne(topo));
      console.log(`[${FAMILY}] ${topo.name} rep ${i + 1}/${REPS}: first ${reps[i].firstOk ? "ok" : reps[i].firstErr} gas=${reps[i].firstGas} strat=${reps[i].strategy} completion=${reps[i].finalCompletion} (${((Date.now() - t) / 1000).toFixed(1)} s)`);
    }
    out.push({ family: FAMILY, name: topo.name, V: topo.V, E: topo.edges.length, levels: topo.levels.length - 1, reps });
    fs.writeFileSync(file, JSON.stringify(out, null, 1));
  }
  console.log("done", FAMILY);
}
main().catch((e) => { console.error(e); process.exit(1); });
