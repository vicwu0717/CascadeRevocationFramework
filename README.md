# zk-cascade-revocation

Reference implementation and reproducibility package for the manuscript

> **A Privacy-Preserving and Cascading Revocation Framework for Supply Chain Compliance Certificates Using zk-SNARKs and Smart Contracts**

The repository contains the Solidity smart contracts, the Circom circuit, the Groth16 setup scripts, the Hardhat test suite, the benchmark scripts and the raw benchmark outputs used in the paper.

> **Status: research proof of concept. The code has not been audited and must not be used to protect real assets.**
> The Groth16 trusted setup shipped here was produced locally for experimentation (single-party Powers of Tau of size 2^13 with a fixed public beacon). It provides **no** setup-security guarantee and must be replaced by a multi-party ceremony before any production use.

- Source repository: <https://github.com/vicwu0717/CascadeRevocationFramework>
- Archived release (Zenodo): [10.5281/zenodo.25314813](https://doi.org/10.5281/zenodo.25314813)
- License: MIT (see `LICENSE`)

## What the framework does (short summary)

- A certificate is anchored on-chain as a commitment plus a Merkle root. Submission requires a Groth16 proof (BN254, Poseidon hash, Merkle depth 20, 5 attributes) that the holder knows a certificate whose leaf is included in the committed tree. Only `certID` and `merkleRoot` are public signals.
- Issuers are authorised by the registry owner and bound to a DID string (`authorizedIssuers`, `onlyAuthorized(claimedDID)`).
- Certificates can declare parent-to-child dependency edges (all edges are treated alike; edge types such as alternative or conditional dependencies, and their different cascade semantics, are not implemented). Revoking a certificate with `revokeCascade` propagates the revocation to its dependents on-chain, bounded by `MAX_CASCADE_DEPTH = 32` and a queue capacity of 256. Large cascades are finished with `continueCascade` in batches of 128.
- No revocation accumulator, revocation root or zero-knowledge non-membership proof is implemented; these are listed as future work in the paper.

## Repository layout

```
contracts/
  RevocationRegistry.sol        main registry (anchoring, dependencies, cascading revocation)
  Groth16Verifier.sol           verifier exported by snarkjs for the circuit below
  interfaces/IGroth16Verifier.sol
  test/MockVerifier.sol         test double used to isolate revocation logic from proof cost
  test/ReentrantVerifier.sol    malicious verifier used by the re-entrancy test
circuits/
  certificate_verifier.circom   CertificateVerifier(20, 5), Poseidon + Merkle inclusion
  run_prepare.js, run_phase2.js Groth16 phase-2 preparation / zkey generation (SnarkJS API)
  scripts/1_compile.sh          circom compilation command
  build/                        compiled circuit and keys used for the reported results (see circuits/README.md)
scripts/
  gen_poc_proofs.js             pre-generates proofs for certID 111/222/333 -> scripts/poc_proofs.json
  gen_poc_single_proof.js       regenerates circuits/build/{proof_poc,public_poc}.json
  poc_demo.js                   end-to-end demo on the local Hardhat network
  bench_gas_verifier.js         gas of Groth16Verifier.verifyProof with a real proof
  bench_timing_standalone.js    witness / proof / verification timing (paper Table 4, Figure 2)
  bench_topologies.js           25 dependency topologies x 5 repetitions (paper Supplementary Table S1)
  bench_adddep.js               gas of addDependency
  measure_consent_gas.js        gas of the child-issuer consent mechanism for cross-issuer edges (paper Supplementary Table S3)
  bench_revstatus_worst.js      worst-case revocationStatus
  deploy.js                     deployment script (local or public testnet)
  demo_pathindices_forgery.js   shows that a non-boolean path index lets a forged leaf reach an honest root (first circuit version) and that it is rejected now
test/RevocationRegistry.test.js Hardhat test suite (127 tests) incl. the revokeCascade gas benchmark
test/circuit_pathindices.test.js circuit-level tests of the pathIndices boolean constraint (3 tests)
results/pathindices_forgery_*.json   output of the forgery demonstration on the first (v1) and the corrected (v2) circuit
results/results_topo_all.json   raw output of the 25-topology benchmark
results/results_topo_star_boundary.json   raw output of the star boundary probe (428 and 429 dependents, five repetitions)
figures/plot_figures.py         gas-versus-depth chart (local measurements only; paper Figure 3 also shows the Sepolia run) and proof-timing chart (same data as paper Figure 2)
```

## Requirements

| Component | Version used for the reported results |
|---|---|
| Node.js | v26.13.0 (other recent LTS versions are expected to work but were not tested) |
| Hardhat | 2.29.1 (`@nomicfoundation/hardhat-toolbox` ^3.0.0) |
| Solidity | 0.8.19 (optimizer on, 200 runs, `viaIR`) |
| OpenZeppelin Contracts | 4.9.x |
| SnarkJS | 0.7.6 |
| Circom | 2.1.9 (only needed to recompile the circuit) |
| Python 3 + numpy + matplotlib | only for `figures/plot_figures.py` |

The reported measurements were taken on a KVM virtual machine (Ubuntu 22.04.5, Linux 6.1.190, 48 logical CPUs of an AMD EPYC 9R14, 92 GB RAM, no GPU). SnarkJS ran single-threaded.

## Quick start

```bash
npm ci                         # install pinned dependencies
npx hardhat compile            # compile the contracts
npx hardhat test               # expected: 130 passing (127 contract tests + 3 circuit tests)
REPORT_GAS=true npx hardhat test   # optional: gas report
```

The test suite reads the pre-generated proofs in `scripts/poc_proofs.json`, so neither Circom nor a trusted setup is needed to run it.

## Reproducing the paper's measurements

| Paper item | Command | Output |
|---|---|---|
| On-chain proof verification gas (verifyProof) | `npx hardhat run scripts/bench_gas_verifier.js --network hardhat` | console and `circuits/build/bench_gas_results.json` |
| Proof-generation and off-chain verification timing (Table 4, Figure 2) | `N_TRIALS=10 node scripts/bench_timing_standalone.js` | `circuits/build/bench_results.json` (overwrites the shipped file) |
| `revokeCascade` gas versus chain depth (Table 3; local part of Figure 3) | `npx hardhat test` (section "10. Gas: revokeCascade benchmark" prints the table) | console |
| Multi-topology cascade benchmark (Supplementary Table S1) | `FAMILY=chain REPS=5 npx hardhat run --no-compile scripts/bench_topologies.js` (also `star`, `tree`, `dag`, `diamond`; `IDX` and `TAG` select single topologies) | `results/results_topo_<family>.json` (directory set by `OUT_DIR`) |
| Star boundary probe (rows marked with a dagger in Supplementary Table S1) | `FAMILY=star REPS=5 TAG=boundary STAR_SIZES=428,429 npx hardhat run --no-compile scripts/bench_topologies.js` | `results/results_topo_star_boundary.json` |
| Gas of the child-issuer consent mechanism (Supplementary Table S3) | `npx hardhat run scripts/measure_consent_gas.js` | console (JSON) |
| `addDependency` gas / worst-case `revocationStatus` | `npx hardhat run scripts/bench_adddep.js` / `scripts/bench_revstatus_worst.js` | console |
| Gas-versus-depth and proof-timing charts (basis of Figures 3 and 2) | `python3 figures/plot_figures.py` | `figures/*.png` |

Notes:

- Timings depend on the host. The raw per-trial values used for Table 4 and Figure 2 are in `circuits/build/bench_results.json`; the raw topology results are in `results/results_topo_all.json`.
- The heaviest topologies (512-dependent star, 2-ary trees of height 9 and 10) were run as one repetition per process (`IDX`, `TAG`) because a single process exhausted the memory of the in-process EVM.
- `bench_topologies.js` uses a mock verifier and an explicit transaction gas limit of 16,777,216 (2^24).
- `STAR_SIZES` replaces the default star sizes (64, 128, 256, 400, 512). The shipped probe with 428 and 429 dependents is not part of the 25 topologies: 428 dependents are revoked by the first transaction (16,757,808 gas, 172 entries deferred), 429 dependents exceed the gas limit.

## Rebuilding the circuit and the proving key

See `circuits/README.md`. In short:

```bash
cd circuits && npm ci
bash scripts/1_compile.sh       # circom -> build/certificate_verifier.{r1cs,sym}, build/certificate_verifier_js/
node run_phase2.js              # zkey, vk.json and contracts/Groth16Verifier.sol export
cd .. && node scripts/gen_poc_proofs.js
npx hardhat test
```

Recompiling with Circom 2.1.9 reproduces the shipped `certificate_verifier.r1cs` and WebAssembly witness generator byte for byte, and re-running `node circuits/run_phase2.js` on the shipped `pot13_final.ptau` reproduces `zkey_final.zkey`, `vk.json` and `contracts/Groth16Verifier.sol` byte for byte (5,221 constraints, 5,249 wires, 2 public and 46 private inputs). The first circuit version had 5,201 constraints and did not constrain `pathIndices` to {0,1}; see `circuits/README.md` and `scripts/demo_pathindices_forgery.js`.

## Deploying to a public testnet (optional)

```bash
export SEPOLIA_RPC_URL=...            # RPC endpoint
export DEPLOYER_PRIVATE_KEY=0x...     # funded test account; never commit keys
export OWNER_ADDRESS=0x...            # optional, defaults to the deployer
npx hardhat run scripts/deploy.js --network sepolia
```

The `sepolia` network is registered in `hardhat.config.js` only when both `SEPOLIA_RPC_URL` and `DEPLOYER_PRIVATE_KEY` are set. The main results reported in the paper were obtained on the in-process Hardhat network. Both Sepolia parts reported in the paper were run with the corrected circuit (version 2, 5,221 constraints). **Part A** (authorize one issuer, register three certificates with real Groth16 proofs, add two dependency edges, revoke the root with a cascade of depth 2) used the registry `0x564e8f4B2566838e7eB47239BA19f7042dE33707` and the verifier `0x440004F1F63198C29fc6dE1F1c8DAF1150b63c01`; the runtime bytecode deployed at the verifier address is identical to the locally compiled `contracts/Groth16Verifier.sol`. Raw output: `results_sepolia/measure_sepolia_1797472416995.json`. Measured gas: `authorizeIssuer` 242,259; `registerCertificate` 789,120 / 789,096 / 789,132 for certID 111 / 222 / 333; `addDependency` 475,750 / 475,762; `revokeCascade` (depth 2) 390,751; confirmation times about 2 to 13 s. **Part B** (`MockVerifier` measurement registry `0x95980D2DFd27B3Fa44F8d6C7eDC6A7d027872B08`, cascade depths 5, 10, 20 and 32) gave `revokeCascade` gas of 749,857 / 1,348,387 / 2,545,447 / 3,981,907 (confirmation about 10 to 25 s); raw output: `results_sepolia/measure_sepolia_1797474638119.json`. In this file `registryAddress` is `null`; the registry address above was read from the `to` field of the Part B transactions on a public Sepolia RPC endpoint. Gas on a public network depends on the network's gas schedule and is not expected to equal the local values; each operation was executed once. **Earlier runs (superseded):** `results_sepolia/measure_sepolia_1797175982030.json` (Part A, registry `0x97af02d3c1D725505368BeA4DDFA02a623002D6A`) was taken with the verifier of the first circuit version (without the `pathIndices` boolean constraint, 5,201 constraints) and `results_sepolia/measure_sepolia_1797178069583.json` (Part B, registry `0x49cdaa1c535c1f31c72e2078834d42016421b5e9`) was an earlier Part B run; in that file `registryAddress` repeats the Part A registry because the script recorded the `REGISTRY_ADDRESS` environment variable. Both files are kept unchanged for transparency and are not used in the paper. The cascade gas of Part B is the same in both runs (it does not depend on the verifier).

Optional on-chain measurement with a single funded key (owner and issuer are the same account):

```bash
# local dry run
PART=AB DEPTHS=5,10 npx hardhat run scripts/sepolia_measure.js
# public testnet: Part A uses the registry deployed above and the real Groth16 verifier
REGISTRY_ADDRESS=0x... npx hardhat run scripts/sepolia_measure.js --network sepolia
# Part B: revokeCascade versus depth on a separate registry with MockVerifier (measurement only)
PART=B DEPTHS=5,10 npx hardhat run scripts/sepolia_measure.js --network sepolia
```

Part A registers certID 111, 222, 333 with the shipped proofs, adds two edges and revokes 111; it can be completed once per registry. Part B deploys its own measurement registry with `MockVerifier`, which accepts any proof and must never be used as a trust anchor. Results are written to `results_sepolia/`.

## Example outputs (Sepolia terminal screenshots)

The screenshots below show the terminal output of the Sepolia runs described above. They are illustrative only; the JSON files in `results_sepolia/` are the authoritative records of the measurements reported in the paper. In the first screenshot the RPC endpoint URL (which contains a provider API key) has been masked; no private key is displayed.

**1. Deployment of `Groth16Verifier` and `RevocationRegistry` on Sepolia** (`npm run deploy:sepolia`). The addresses are the Part A addresses given above.

![Sepolia deployment](docs/screenshots/01_sepolia_deployment.png)

**2. Part A: real Groth16 proofs on Sepolia** (authorize one issuer, register three certificates, add two dependency edges, revoke the root with a cascade of depth 2). Raw output: `results_sepolia/measure_sepolia_1797472416995.json`.

![Sepolia Part A](docs/screenshots/02_sepolia_part_a_real_proofs.png)

**3. Part B: `revokeCascade` versus depth with `MockVerifier`** (depths 5, 10, 20 and 32; measurement only, not a trust anchor). Raw output: `results_sepolia/measure_sepolia_1797474638119.json`.

![Sepolia Part B](docs/screenshots/03_sepolia_part_b_depth_sweep.png)

## Limitations

- Proof of concept, not audited.
- The issuer secret in the circuit is not cryptographically bound to the issuer DID; issuer authenticity relies on the on-chain issuer authorisation and DID binding.
- Cascading revocation is bounded (depth 32, queue capacity 256) and may need several `continueCascade` transactions for large graphs.
- Local trusted setup only; see the status note above.

## Citation

Please cite the archived release (DOI: [10.5281/zenodo.25314813](https://doi.org/10.5281/zenodo.25314813); see also `CITATION.cff`) and the paper:

Chen, Y.-W. and Wu, H.-Y. *A Privacy-Preserving and Cascading Revocation Framework for Supply Chain Compliance Certificates Using zk-SNARKs and Smart Contracts.* Scientific Reports (under revision).

## License

MIT. See `LICENSE`.
