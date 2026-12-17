# Circuit and Groth16 setup

`certificate_verifier.circom` defines `CertificateVerifier(20, 5)`: a Groth16/BN254 circuit that proves knowledge of a certificate (five attributes and an issuer secret) whose Poseidon leaf hash is included in a depth-20 Poseidon Merkle tree with a given root.

| Item | Value |
|---|---|
| Public signals | `certID`, `merkleRoot` (`pubSignals[0]`, `pubSignals[1]`) |
| Private signals | `attributes[5]`, `issuerSecret`, `pathElements[20]`, `pathIndices[20]` (46 private inputs) |
| Size | 5,221 non-linear constraints, 5,249 wires, 0 linear constraints (5,201 + 20 boolean constraints on `pathIndices`) |
| Hash | Poseidon (circomlib) |
| Curve / proof system | BN254 / Groth16 |
| Compiler | Circom 2.1.9 (`pragma circom 2.1.6`) |
| Powers of Tau | local file of size 2^13 (`build/pot13_final.ptau`) |
| Proving key | `build/zkey_final.zkey` (3,454,783 bytes) |

The `issuerSecret` input is a private value hashed into the leaf; it is **not** cryptographically bound to an issuer DID. Issuer authenticity in the framework comes from the on-chain issuer authorisation and DID binding in `RevocationRegistry`.

## Merkle path index constraint (circuit version 2)

Each level of `MerkleProof` constrains its direction bit with `pathIndices[i] * (pathIndices[i] - 1) === 0`, i.e. `pathIndices[i] ∈ {0,1}`. The first circuit version (5,201 constraints, as submitted) lacked this constraint. Without it, `left = node + idx*(sibling-node)` and `right = sibling - idx*(sibling-node)` can be made to equal any pair on the line `left + right = node + sibling` by a non-boolean `idx`, so a prover who knows one honest `(left, right)` pair under a root can place an arbitrary leaf into that tree. `scripts/demo_pathindices_forgery.js` reproduces this: with the first version a Groth16 proof for a forged `certID` 999 verifies under the honest root of `certID` 111; with the current version witness generation fails. `test/circuit_pathindices.test.js` covers the honest case and both rejections. Proving key, `vk.json`, `contracts/Groth16Verifier.sol` and the proofs in `scripts/poc_proofs.json` were regenerated for version 2; a deployment of the first-version verifier must be replaced.

## Security notice

The Powers of Tau file and the phase-2 contribution in `build/` were generated locally with a fixed public beacon (`0102...1f20`, 10 iterations) so that all results are deterministic and reproducible. This is **not** a secure ceremony. Do not use these keys outside experiments.

## Files

```
certificate_verifier.circom   circuit source
scripts/1_compile.sh          compile to R1CS, sym file and WebAssembly witness generator
run_prepare.js                (optional) preparePhase2: pot13_beacon.ptau -> pot13_final.ptau
run_phase2.js                 newZKey -> beacon contribution -> zkey_final.zkey, vk.json, ../contracts/Groth16Verifier.sol
build/                        artefacts used for the paper (R1CS, WASM, zkey, vk, example proof/input, benchmark outputs)
```

`build/pot13_final.ptau` is shipped, so `run_prepare.js` (which needs the earlier `pot13_beacon.ptau`, not shipped) does not have to be run.

## Rebuild

```bash
cd circuits
npm ci
bash scripts/1_compile.sh     # needs circom >= 2.1.6 in PATH (results were produced with 2.1.9)
node run_phase2.js            # overwrites build/zkey_final.zkey, build/vk.json and ../contracts/Groth16Verifier.sol
```

Both steps are deterministic: on the machine used for the paper they reproduce the shipped `certificate_verifier.r1cs`, `certificate_verifier.wasm`, `zkey_final.zkey`, `vk.json` and `Groth16Verifier.sol` byte for byte.

Afterwards regenerate the example proofs from the repository root:

```bash
node scripts/gen_poc_proofs.js          # scripts/poc_proofs.json (certID 111, 222, 333)
node scripts/gen_poc_single_proof.js    # build/proof_poc.json, build/public_poc.json
```

## Notes

- Compilation uses `-l circuits/node_modules` so that `include "../node_modules/circomlib/circuits/poseidon.circom"` resolves to the circomlib package installed by `npm ci`.
- `build/bench_results.json` and `build/bench_gas_results.json` are the raw benchmark outputs behind the proof-timing table and figure and the on-chain verification gas. Re-running the benchmark scripts overwrites them.
