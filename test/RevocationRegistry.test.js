/**
 * RevocationRegistry.test.js
 *
 * Hardhat / Mocha / Chai test suite for RevocationRegistry.sol.
 * Uses a MockVerifier so tests do NOT require real zk-SNARK proofs.
 *
 * Test groups
 * ──────────────────────────────────────────────────────────────────
 *  1. Deployment
 *  2. authorizeIssuer / revokeIssuerAuthorization
 *  3. onlyAuthorized modifier (boundary cases)
 *  4. registerCertificate  (happy path + all revert paths)
 *  5. revokeCertificate    (happy path + all revert paths)
 *  6. revokeCascade        (linear chain, branching, edge cases)
 *  7. addDependency
 *  8. setVerifier / pause / unpause  (admin functions)
 *  9. view functions: isRevoked, verifyCertificate, verifyCascade
 * 10. Gas: revokeCascade benchmark
 * 11. Real Groth16 verifier: merkleRoot public-input binding (negative tests)
 * 12. continueCascade / CascadeIncomplete: queue-capacity (256) overflow
 * 13. verifyAnchoredCertificate: ancestor revocation (mock + real Groth16, fail-closed)
 * 14. Child-issuer consent for cross-issuer dependency edges
 * 15. Re-entrancy: adversarial verifier, static-call boundary, no ether handling
 *
 * Run:  npx hardhat test
 */

const { ethers }  = require("hardhat");
const { expect }  = require("chai");
const { loadFixture } = require("@nomicfoundation/hardhat-toolbox/network-helpers");
const { anyValue } = require("@nomicfoundation/hardhat-chai-matchers/withArgs");

// ─── Shared helpers ──────────────────────────────────────────────────────────

/** Zero-value proof params accepted by MockVerifier (values don't matter). */
const ZERO_PROOF = {
  pA: [0n, 0n],
  pB: [[0n, 0n], [0n, 0n]],
  pC: [0n, 0n],
};

const MERKLE_ROOT = ethers.zeroPadValue("0x01", 32);

/**
 * Build a certID (bytes32) from an arbitrary integer seed and derive
 * the matching _pubSignals = [uint256(certID), uint256(MERKLE_ROOT)].
 */
function makeCert(seed) {
  const certID = ethers.zeroPadValue(ethers.toBeHex(seed), 32);
  const pubSig  = [BigInt(certID), BigInt(MERKLE_ROOT)];
  return { certID, pubSig };
}
const DID_A       = "did:example:issuer-A";
const DID_B       = "did:example:issuer-B";

// ─── Base fixture: deploy MockVerifier + Registry ────────────────────────────

async function deployFixture() {
  const [owner, issuerA, issuerB, stranger] = await ethers.getSigners();

  const MockVerifier = await ethers.getContractFactory("MockVerifier");
  const verifier = await MockVerifier.deploy(true); // starts passing
  await verifier.waitForDeployment();

  const Registry = await ethers.getContractFactory("RevocationRegistry");
  const registry = await Registry.deploy(owner.address, await verifier.getAddress());
  await registry.waitForDeployment();

  return { registry, verifier, owner, issuerA, issuerB, stranger };
}

// ─── Fixture: registry with issuerA already authorized ───────────────────────

async function authorizedFixture() {
  const base = await deployFixture();
  const { registry, owner, issuerA } = base;
  await registry.connect(owner).authorizeIssuer(issuerA.address, DID_A);
  return base;
}

// ─── Fixture: one cert registered by issuerA ─────────────────────────────────

async function oneCertFixture() {
  const base = await authorizedFixture();
  const { registry, issuerA } = base;
  const { certID, pubSig } = makeCert(1);
  await registry.connect(issuerA).registerCertificate(
    certID, MERKLE_ROOT, DID_A,
    ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
  );
  return { ...base, certID, pubSig };
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. Deployment
// ─────────────────────────────────────────────────────────────────────────────

describe("1. Deployment", function () {
  it("sets the correct owner", async function () {
    const { registry, owner } = await loadFixture(deployFixture);
    expect(await registry.owner()).to.equal(owner.address);
  });

  it("sets the correct verifier address", async function () {
    const { registry, verifier } = await loadFixture(deployFixture);
    expect(await registry.verifier()).to.equal(await verifier.getAddress());
  });

  it("reverts with ZeroAddress when owner is zero", async function () {
    const { verifier } = await loadFixture(deployFixture);
    const Registry = await ethers.getContractFactory("RevocationRegistry");
    await expect(
      Registry.deploy(ethers.ZeroAddress, await verifier.getAddress())
    ).to.be.revertedWithCustomError(Registry, "ZeroAddress");
  });

  it("reverts with ZeroAddress when verifier is zero", async function () {
    const [owner] = await ethers.getSigners();
    const Registry = await ethers.getContractFactory("RevocationRegistry");
    await expect(
      Registry.deploy(owner.address, ethers.ZeroAddress)
    ).to.be.revertedWithCustomError(Registry, "ZeroAddress");
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 2. authorizeIssuer / revokeIssuerAuthorization
// ─────────────────────────────────────────────────────────────────────────────

describe("2. authorizeIssuer / revokeIssuerAuthorization", function () {
  it("owner can authorize a new issuer and emits IssuerAuthorized", async function () {
    const { registry, owner, issuerA } = await loadFixture(deployFixture);
    await expect(
      registry.connect(owner).authorizeIssuer(issuerA.address, DID_A)
    )
      .to.emit(registry, "IssuerAuthorized")
      .withArgs(issuerA.address, DID_A);

    const rec = await registry.authorizedIssuers(issuerA.address);
    expect(rec.did).to.equal(DID_A);
    expect(rec.active).to.be.true;
  });

  it("non-owner cannot authorize — reverts OwnableUnauthorizedAccount", async function () {
    const { registry, issuerA, stranger } = await loadFixture(deployFixture);
    await expect(
      registry.connect(stranger).authorizeIssuer(issuerA.address, DID_A)
    ).to.be.reverted; // OZ v4 uses string revert for Ownable
  });

  it("rejects zero address issuer with ZeroAddress", async function () {
    const { registry, owner } = await loadFixture(deployFixture);
    await expect(
      registry.connect(owner).authorizeIssuer(ethers.ZeroAddress, DID_A)
    ).to.be.revertedWithCustomError(registry, "ZeroAddress");
  });

  it("rejects empty DID string with EmptyDID", async function () {
    const { registry, owner, issuerA } = await loadFixture(deployFixture);
    await expect(
      registry.connect(owner).authorizeIssuer(issuerA.address, "")
    ).to.be.revertedWithCustomError(registry, "EmptyDID");
  });

  it("owner can revoke issuer authorization and emits event", async function () {
    const { registry, owner, issuerA } = await loadFixture(authorizedFixture);
    await expect(
      registry.connect(owner).revokeIssuerAuthorization(issuerA.address)
    )
      .to.emit(registry, "IssuerAuthorizationRevoked")
      .withArgs(issuerA.address);

    const rec = await registry.authorizedIssuers(issuerA.address);
    expect(rec.active).to.be.false;
  });

  it("re-authorizing updates the DID", async function () {
    const { registry, owner, issuerA } = await loadFixture(authorizedFixture);
    await registry.connect(owner).authorizeIssuer(issuerA.address, DID_B);
    const rec = await registry.authorizedIssuers(issuerA.address);
    expect(rec.did).to.equal(DID_B);
    expect(rec.active).to.be.true;
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 3. onlyAuthorized modifier — boundary cases
// ─────────────────────────────────────────────────────────────────────────────

describe("3. onlyAuthorized modifier", function () {
  /**
   * Helper: attempt registerCertificate from signer with a given DID.
   * Returns the tx promise so callers can assert revert / success.
   */
  async function tryRegister(registry, signer, claimedDID, certID, pubSig) {
    return registry.connect(signer).registerCertificate(
      certID, MERKLE_ROOT, claimedDID,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
  }

  it("stranger (not in mapping) → NotAuthorized", async function () {
    const { registry, stranger } = await loadFixture(authorizedFixture);
    const { certID, pubSig } = makeCert(100);
    await expect(
      tryRegister(registry, stranger, DID_A, certID, pubSig)
    ).to.be.revertedWithCustomError(registry, "NotAuthorized");
  });

  it("authorized address with wrong DID → DIDMismatch", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    // issuerA is registered with DID_A, but claims DID_B
    const { certID, pubSig } = makeCert(101);
    await expect(
      tryRegister(registry, issuerA, DID_B, certID, pubSig)
    ).to.be.revertedWithCustomError(registry, "DIDMismatch");
  });

  it("previously authorized then revoked → NotAuthorized", async function () {
    const { registry, owner, issuerA } = await loadFixture(authorizedFixture);
    await registry.connect(owner).revokeIssuerAuthorization(issuerA.address);
    const { certID, pubSig } = makeCert(102);
    await expect(
      tryRegister(registry, issuerA, DID_A, certID, pubSig)
    ).to.be.revertedWithCustomError(registry, "NotAuthorized");
  });

  it("correct address + correct DID → passes modifier", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const { certID, pubSig } = makeCert(103);
    // Should not revert (MockVerifier returns true)
    await expect(
      tryRegister(registry, issuerA, DID_A, certID, pubSig)
    ).to.not.be.reverted;
  });

  it("two different issuers cannot use each other's DID", async function () {
    const { registry, owner, issuerA, issuerB } = await loadFixture(authorizedFixture);
    await registry.connect(owner).authorizeIssuer(issuerB.address, DID_B);

    // issuerB tries to claim DID_A
    const { certID, pubSig } = makeCert(104);
    await expect(
      tryRegister(registry, issuerB, DID_A, certID, pubSig)
    ).to.be.revertedWithCustomError(registry, "DIDMismatch");
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 4. registerCertificate
// ─────────────────────────────────────────────────────────────────────────────

describe("4. registerCertificate", function () {
  it("happy path: stores anchor correctly and emits CertificateRegistered", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const { certID, pubSig } = makeCert(10);

    const tx = registry.connect(issuerA).registerCertificate(
      certID, MERKLE_ROOT, DID_A,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
    await expect(tx)
      .to.emit(registry, "CertificateRegistered")
      .withArgs(certID, issuerA.address, DID_A, MERKLE_ROOT, anyValue);

    const anchor = await registry.anchors(certID);
    expect(anchor.commitment).to.equal(certID);
    expect(anchor.merkleRoot).to.equal(MERKLE_ROOT);
    expect(anchor.submitter).to.equal(issuerA.address);
    expect(anchor.issuer_did).to.equal(DID_A);
    expect(anchor.revoked).to.be.false;
    expect(anchor.timestamp).to.be.gt(0n);
  });

  it("pubSignals[0] ≠ uint256(certID) → InvalidProof", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const { certID } = makeCert(11);
    const wrongPubSig = [BigInt(makeCert(999).certID), BigInt(MERKLE_ROOT)]; // deliberate certID mismatch
    await expect(
      registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, wrongPubSig
      )
    ).to.be.revertedWithCustomError(registry, "InvalidProof");
  });

  it("pubSignals[1] ≠ uint256(merkleRoot) → InvalidProof", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const { certID } = makeCert(16);
    const wrongRootSig = [BigInt(certID), BigInt(ethers.zeroPadValue("0x02", 32))]; // root mismatch
    await expect(
      registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, wrongRootSig
      )
    ).to.be.revertedWithCustomError(registry, "InvalidProof");
  });

  it("verifier returns false → InvalidProof", async function () {
    const { registry, verifier, issuerA } = await loadFixture(authorizedFixture);
    await verifier.setShouldPass(false); // make verifier fail
    const { certID, pubSig } = makeCert(12);
    await expect(
      registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      )
    ).to.be.revertedWithCustomError(registry, "InvalidProof");
    await verifier.setShouldPass(true); // restore
  });

  it("duplicate certID → CertAlreadyExists", async function () {
    const { registry, certID, pubSig, issuerA } = await loadFixture(oneCertFixture);
    await expect(
      registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      )
    ).to.be.revertedWithCustomError(registry, "CertAlreadyExists");
  });

  it("paused contract → reverts (Pausable)", async function () {
    const { registry, owner, issuerA } = await loadFixture(authorizedFixture);
    await registry.connect(owner).pause();
    const { certID, pubSig } = makeCert(13);
    await expect(
      registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      )
    ).to.be.reverted; // OZ v4 Pausable uses string "Pausable: paused"
  });

  it("two different issuers can each register their own certs", async function () {
    const { registry, owner, issuerA, issuerB } = await loadFixture(authorizedFixture);
    await registry.connect(owner).authorizeIssuer(issuerB.address, DID_B);

    const { certID: cA, pubSig: sA } = makeCert(14);
    const { certID: cB, pubSig: sB } = makeCert(15);

    await registry.connect(issuerA).registerCertificate(
      cA, MERKLE_ROOT, DID_A, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, sA
    );
    await registry.connect(issuerB).registerCertificate(
      cB, MERKLE_ROOT, DID_B, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, sB
    );

    expect((await registry.anchors(cA)).issuer_did).to.equal(DID_A);
    expect((await registry.anchors(cB)).issuer_did).to.equal(DID_B);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 5. revokeCertificate
// ─────────────────────────────────────────────────────────────────────────────

describe("5. revokeCertificate", function () {
  it("happy path: sets revoked=true and emits CertificateRevoked", async function () {
    const { registry, issuerA, certID } = await loadFixture(oneCertFixture);
    await expect(
      registry.connect(issuerA).revokeCertificate(certID, DID_A, "expired")
    )
      .to.emit(registry, "CertificateRevoked")
      .withArgs(certID, issuerA.address, "expired", anyValue);

    expect(await registry.isRevoked(certID)).to.be.true;
  });

  it("unknown certID → CertNotFound", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const unknown = makeCert(999).certID;
    await expect(
      registry.connect(issuerA).revokeCertificate(unknown, DID_A, "reason")
    ).to.be.revertedWithCustomError(registry, "CertNotFound");
  });

  it("already revoked → CertAlreadyRevoked", async function () {
    const { registry, issuerA, certID } = await loadFixture(oneCertFixture);
    await registry.connect(issuerA).revokeCertificate(certID, DID_A, "once");
    await expect(
      registry.connect(issuerA).revokeCertificate(certID, DID_A, "twice")
    ).to.be.revertedWithCustomError(registry, "CertAlreadyRevoked");
  });

  it("cert registered by issuerA cannot be revoked with issuerB's DID", async function () {
    const { registry, owner, issuerB, certID } = await loadFixture(oneCertFixture);
    await registry.connect(owner).authorizeIssuer(issuerB.address, DID_B);
    await expect(
      registry.connect(issuerB).revokeCertificate(certID, DID_B, "steal")
    ).to.be.revertedWithCustomError(registry, "AnchorDIDMismatch");
  });

  it("unauthorized caller → NotAuthorized", async function () {
    const { registry, stranger, certID } = await loadFixture(oneCertFixture);
    await expect(
      registry.connect(stranger).revokeCertificate(certID, DID_A, "reason")
    ).to.be.revertedWithCustomError(registry, "NotAuthorized");
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 6. revokeCascade
// ─────────────────────────────────────────────────────────────────────────────

describe("6. revokeCascade", function () {

  /**
   * Helper: register a list of certs and wire them into a chain:
   *   certIDs[0] → certIDs[1] → certIDs[2] → ...
   */
  async function buildChain(registry, issuer, did, seeds) {
    const certs = seeds.map(makeCert);

    for (const { certID, pubSig } of certs) {
      await registry.connect(issuer).registerCertificate(
        certID, MERKLE_ROOT, did,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      );
    }

    for (let i = 0; i < certs.length - 1; i++) {
      await registry.connect(issuer).addDependency(
        certs[i].certID, certs[i + 1].certID, did
      );
    }

    return certs.map(c => c.certID);
  }

  it("no deps: revokes only the root cert", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const [root] = await buildChain(registry, issuerA, DID_A, [50]);

    await registry.connect(issuerA).revokeCascade(root, DID_A, "root only");

    expect(await registry.isRevoked(root)).to.be.true;
  });

  it("linear chain root→child→grandchild: all three revoked", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const [root, child, grand] = await buildChain(
      registry, issuerA, DID_A, [60, 61, 62]
    );

    const tx = registry.connect(issuerA).revokeCascade(root, DID_A, "chain");
    await expect(tx)
      .to.emit(registry, "CertificateRevoked")
      .withArgs(root, issuerA.address, "chain", anyValue);
    await (await tx);

    expect(await registry.isRevoked(root)).to.be.true;
    expect(await registry.isRevoked(child)).to.be.true;
    expect(await registry.isRevoked(grand)).to.be.true;
  });

  it("emits CascadeRevoked for each dependent (not the root)", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const [root, child, grand] = await buildChain(
      registry, issuerA, DID_A, [70, 71, 72]
    );

    const tx = await registry.connect(issuerA).revokeCascade(root, DID_A, "cascade");
    const receipt = await tx.wait();
    const cascadeEvents = receipt.logs
      .map(log => {
        try { return registry.interface.parseLog(log); } catch { return null; }
      })
      .filter(e => e && e.name === "CascadeRevoked");

    expect(cascadeEvents.length).to.equal(2); // child + grand
    const childEvt = cascadeEvents.find(e => e.args.childCertID === child);
    const grandEvt = cascadeEvents.find(e => e.args.childCertID === grand);
    expect(childEvt.args.depth).to.equal(1n);
    expect(grandEvt.args.depth).to.equal(2n);
  });

  it("branching tree: root→[child1, child2], child1→grandchild — all revoked", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const seeds   = [80, 81, 82, 83];
    const certs   = seeds.map(makeCert);
    for (const { certID, pubSig } of certs) {
      await registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      );
    }
    const [root, child1, child2, grand] = certs.map(c => c.certID);
    await registry.connect(issuerA).addDependency(root,   child1, DID_A);
    await registry.connect(issuerA).addDependency(root,   child2, DID_A);
    await registry.connect(issuerA).addDependency(child1, grand,  DID_A);

    await registry.connect(issuerA).revokeCascade(root, DID_A, "branch");

    expect(await registry.isRevoked(root)).to.be.true;
    expect(await registry.isRevoked(child1)).to.be.true;
    expect(await registry.isRevoked(child2)).to.be.true;
    expect(await registry.isRevoked(grand)).to.be.true;
  });

  it("already-revoked child is silently skipped (no revert)", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const [root, child] = await buildChain(registry, issuerA, DID_A, [90, 91]);
    // Pre-revoke child
    await registry.connect(issuerA).revokeCertificate(child, DID_A, "pre");

    // Cascade from root must not revert
    await expect(
      registry.connect(issuerA).revokeCascade(root, DID_A, "cascade")
    ).to.not.be.reverted;

    expect(await registry.isRevoked(root)).to.be.true;
    expect(await registry.isRevoked(child)).to.be.true; // was already revoked
  });

  it("root not found → CertNotFound", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const ghost = makeCert(999).certID;
    await expect(
      registry.connect(issuerA).revokeCascade(ghost, DID_A, "ghost")
    ).to.be.revertedWithCustomError(registry, "CertNotFound");
  });

  it("root already revoked → CertAlreadyRevoked", async function () {
    const { registry, issuerA, certID } = await loadFixture(oneCertFixture);
    await registry.connect(issuerA).revokeCertificate(certID, DID_A, "first");
    await expect(
      registry.connect(issuerA).revokeCascade(certID, DID_A, "second")
    ).to.be.revertedWithCustomError(registry, "CertAlreadyRevoked");
  });

  it("wrong DID for root → AnchorDIDMismatch", async function () {
    const { registry, owner, issuerA, issuerB, certID } = await loadFixture(oneCertFixture); // cert belongs to DID_A
    await registry.connect(owner).authorizeIssuer(issuerB.address, DID_B);
    await expect(
      registry.connect(issuerB).revokeCascade(certID, DID_B, "steal")
    ).to.be.revertedWithCustomError(registry, "AnchorDIDMismatch");
  });

  it("unauthorized caller → NotAuthorized", async function () {
    const { registry, stranger, certID } = await loadFixture(oneCertFixture);
    await expect(
      registry.connect(stranger).revokeCascade(certID, DID_A, "steal")
    ).to.be.revertedWithCustomError(registry, "NotAuthorized");
  });

  it("cascade on cert with no registered deps only revokes root", async function () {
    // deps entry simply doesn't exist — cascade should complete cleanly
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const { certID, pubSig } = makeCert(95);
    await registry.connect(issuerA).registerCertificate(
      certID, MERKLE_ROOT, DID_A,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
    await expect(
      registry.connect(issuerA).revokeCascade(certID, DID_A, "leaf only")
    ).to.not.be.reverted;
    expect(await registry.isRevoked(certID)).to.be.true;
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 7. addDependency
// ─────────────────────────────────────────────────────────────────────────────

describe("7. addDependency", function () {
  it("happy path: adds dependency and can be verified via verifyCascade", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const [root, child] = await Promise.all([makeCert(200), makeCert(201)]);
    for (const { certID, pubSig } of [root, child]) {
      await registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      );
    }
    await registry.connect(issuerA).addDependency(root.certID, child.certID, DID_A);

    const [maxDepth, total] = await registry.verifyCascade(root.certID);
    expect(maxDepth).to.equal(1n);
    expect(total).to.equal(1n);
  });

  it("parent not registered → CertNotFound", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const { certID: child, pubSig } = makeCert(202);
    await registry.connect(issuerA).registerCertificate(
      child, MERKLE_ROOT, DID_A,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
    const ghostParent = makeCert(998).certID;
    await expect(
      registry.connect(issuerA).addDependency(ghostParent, child, DID_A)
    ).to.be.revertedWithCustomError(registry, "CertNotFound");
  });

  it("child not registered → CertNotFound", async function () {
    const { registry, issuerA, certID: parent } = await loadFixture(oneCertFixture);
    const ghostChild = makeCert(997).certID;
    await expect(
      registry.connect(issuerA).addDependency(parent, ghostChild, DID_A)
    ).to.be.revertedWithCustomError(registry, "CertNotFound");
  });

  it("duplicate dependency → DependencyAlreadyExists", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const [p, c] = [makeCert(210), makeCert(211)];
    for (const { certID, pubSig } of [p, c]) {
      await registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      );
    }
    await registry.connect(issuerA).addDependency(p.certID, c.certID, DID_A);
    await expect(
      registry.connect(issuerA).addDependency(p.certID, c.certID, DID_A)
    ).to.be.revertedWithCustomError(registry, "DependencyAlreadyExists");
  });

  it("non-issuer of parent cannot add dependency → AnchorDIDMismatch", async function () {
    const { registry, owner, issuerA, issuerB } = await loadFixture(authorizedFixture);
    await registry.connect(owner).authorizeIssuer(issuerB.address, DID_B);

    // Register parent under DID_A (issuerA), child under DID_B (issuerB)
    const { certID: parentA, pubSig: psA } = makeCert(213);
    const { certID: childB,  pubSig: psB } = makeCert(214);
    await registry.connect(issuerA).registerCertificate(
      parentA, MERKLE_ROOT, DID_A,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, psA
    );
    await registry.connect(issuerB).registerCertificate(
      childB, MERKLE_ROOT, DID_B,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, psB
    );

    // issuerB (DID_B) tries to add a dependency on parentA (owned by DID_A)
    await expect(
      registry.connect(issuerB).addDependency(parentA, childB, DID_B)
    ).to.be.revertedWithCustomError(registry, "AnchorDIDMismatch");
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 8. Admin functions: setVerifier, pause / unpause
// ─────────────────────────────────────────────────────────────────────────────

describe("8. Admin functions", function () {
  it("setVerifier: owner can replace verifier and emits VerifierUpdated", async function () {
    const { registry, verifier, owner } = await loadFixture(deployFixture);
    const MockVerifier = await ethers.getContractFactory("MockVerifier");
    const newVerifier  = await MockVerifier.deploy(true);
    await newVerifier.waitForDeployment();

    await expect(
      registry.connect(owner).setVerifier(await newVerifier.getAddress())
    )
      .to.emit(registry, "VerifierUpdated")
      .withArgs(
        await verifier.getAddress(),
        await newVerifier.getAddress()
      );

    expect(await registry.verifier()).to.equal(await newVerifier.getAddress());
  });

  it("setVerifier: non-owner → reverts", async function () {
    const { registry, stranger } = await loadFixture(deployFixture);
    const MockVerifier = await ethers.getContractFactory("MockVerifier");
    const nv = await MockVerifier.deploy(true);
    await nv.waitForDeployment();
    await expect(
      registry.connect(stranger).setVerifier(await nv.getAddress())
    ).to.be.reverted;
  });

  it("setVerifier: zero address → ZeroAddress", async function () {
    const { registry, owner } = await loadFixture(deployFixture);
    await expect(
      registry.connect(owner).setVerifier(ethers.ZeroAddress)
    ).to.be.revertedWithCustomError(registry, "ZeroAddress");
  });

  it("pause blocks registerCertificate; unpause re-enables it", async function () {
    const { registry, owner, issuerA } = await loadFixture(authorizedFixture);

    await registry.connect(owner).pause();
    const { certID, pubSig } = makeCert(300);
    await expect(
      registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      )
    ).to.be.reverted; // Pausable: paused

    await registry.connect(owner).unpause();
    await expect(
      registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      )
    ).to.not.be.reverted;
  });

  it("pause / unpause: non-owner cannot pause", async function () {
    const { registry, stranger } = await loadFixture(deployFixture);
    await expect(registry.connect(stranger).pause()).to.be.reverted;
  });

  it("Ownable2Step: ownership transfer requires acceptance", async function () {
    const { registry, owner, stranger } = await loadFixture(deployFixture);
    await registry.connect(owner).transferOwnership(stranger.address);
    // pendingOwner set but not yet owner
    expect(await registry.owner()).to.equal(owner.address);
    expect(await registry.pendingOwner()).to.equal(stranger.address);

    await registry.connect(stranger).acceptOwnership();
    expect(await registry.owner()).to.equal(stranger.address);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 9. View functions: isRevoked, verifyCertificate, verifyCascade
// ─────────────────────────────────────────────────────────────────────────────

describe("9. View functions", function () {
  it("isRevoked returns false for active cert and true after revocation", async function () {
    const { registry, issuerA, certID } = await loadFixture(oneCertFixture);
    expect(await registry.isRevoked(certID)).to.be.false;
    await registry.connect(issuerA).revokeCertificate(certID, DID_A, "test");
    expect(await registry.isRevoked(certID)).to.be.true;
  });

  it("isRevoked returns false for unknown certID (no revert)", async function () {
    const { registry } = await loadFixture(deployFixture);
    const ghost = makeCert(9999).certID;
    expect(await registry.isRevoked(ghost)).to.be.false;
  });

  it("verifyCertificate delegates to verifier — returns true when verifier passes", async function () {
    const { registry } = await loadFixture(deployFixture);
    const { pubSig } = makeCert(400);
    const result = await registry.verifyCertificate(
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
    expect(result).to.be.true;
  });

  it("verifyCertificate returns false when verifier fails", async function () {
    const { registry, verifier } = await loadFixture(deployFixture);
    await verifier.setShouldPass(false);
    const { pubSig } = makeCert(401);
    const result = await registry.verifyCertificate(
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
    expect(result).to.be.false;
    await verifier.setShouldPass(true);
  });

  it("verifyCascade: returns (0,0) for cert with no deps", async function () {
    const { registry, certID } = await loadFixture(oneCertFixture);
    const [maxDepth, total] = await registry.verifyCascade(certID);
    expect(maxDepth).to.equal(0n);
    expect(total).to.equal(0n);
  });

  it("verifyCascade: 2-level linear chain → maxDepth=2, total=2", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const certs = [makeCert(500), makeCert(501), makeCert(502)];
    for (const { certID, pubSig } of certs) {
      await registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      );
    }
    await registry.connect(issuerA).addDependency(certs[0].certID, certs[1].certID, DID_A);
    await registry.connect(issuerA).addDependency(certs[1].certID, certs[2].certID, DID_A);

    const [maxDepth, total] = await registry.verifyCascade(certs[0].certID);
    expect(maxDepth).to.equal(2n);
    expect(total).to.equal(2n);
  });
});

// (anyValue is imported from @nomicfoundation/hardhat-chai-matchers/withArgs)

// ─────────────────────────────────────────────────────────────────────────────
// 10. Gas benchmark: revokeCascade across topology & depth
// ─────────────────────────────────────────────────────────────────────────────

describe("10. Gas: revokeCascade benchmark", function () {

  /**
   * Shared results table collected by each benchmark `it` block.
   * Printed and validated in the `after` hook.
   *
   * Record shape:
   *   { label, topology, depth, nodes, gasUsed, gasPerNode }
   */
  const gasReport = [];

  // ── Helpers ────────────────────────────────────────────────────────────────

  /**
   * Register `depth + 1` certs (root + depth dependents) and wire them
   * into a single linear chain:  root → dep1 → dep2 → … → depN
   *
   * Seed layout: seedBase, seedBase+1, …, seedBase+depth
   * Returns: array of certIDs in chain order (index 0 = root).
   */
  async function buildLinearChain(registry, issuer, did, seedBase, depth) {
    const certs = Array.from({ length: depth + 1 }, (_, i) => makeCert(seedBase + i));
    for (const { certID, pubSig } of certs) {
      await registry.connect(issuer).registerCertificate(
        certID, MERKLE_ROOT, did,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      );
    }
    for (let i = 0; i < certs.length - 1; i++) {
      await registry.connect(issuer).addDependency(
        certs[i].certID, certs[i + 1].certID, did
      );
    }
    return certs.map(c => c.certID);
  }

  /**
   * Register a star topology: one root with `fanOut` direct children,
   * no grandchildren (BFS depth = 1).
   *
   * Seed layout: seedBase = root, seedBase+1..seedBase+fanOut = children.
   * Returns: [root, child1, child2, …, childN]
   */
  async function buildStar(registry, issuer, did, seedBase, fanOut) {
    const root = makeCert(seedBase);
    await registry.connect(issuer).registerCertificate(
      root.certID, MERKLE_ROOT, did,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, root.pubSig
    );
    const children = [];
    for (let i = 1; i <= fanOut; i++) {
      const c = makeCert(seedBase + i);
      await registry.connect(issuer).registerCertificate(
        c.certID, MERKLE_ROOT, did,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, c.pubSig
      );
      await registry.connect(issuer).addDependency(root.certID, c.certID, did);
      children.push(c.certID);
    }
    return [root.certID, ...children];
  }

  /**
   * Register a balanced k-ary tree of the given depth.
   * Total nodes = (k^(depth+1) − 1) / (k − 1)
   *
   * Seeds are allocated sequentially starting at seedBase (BFS order).
   * Returns: all certIDs in BFS order (index 0 = root).
   */
  async function buildBalancedTree(registry, issuer, did, seedBase, fanOut, depth) {
    // Allocate seeds BFS-order
    const total = Math.round((Math.pow(fanOut, depth + 1) - 1) / (fanOut - 1));
    const certs = Array.from({ length: total }, (_, i) => makeCert(seedBase + i));

    for (const { certID, pubSig } of certs) {
      await registry.connect(issuer).registerCertificate(
        certID, MERKLE_ROOT, did,
        ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
      );
    }
    // Wire edges: parent at index i has children at i*fanOut+1 … i*fanOut+fanOut
    for (let parent = 0; parent < total; parent++) {
      for (let k = 1; k <= fanOut; k++) {
        const child = parent * fanOut + k;
        if (child < total) {
          await registry.connect(issuer).addDependency(
            certs[parent].certID, certs[child].certID, did
          );
        }
      }
    }
    return certs.map(c => c.certID);
  }

  // ── Benchmark helper: run cascade, collect gas ─────────────────────────────

  /**
   * Execute revokeCascade and return { gasUsed, gasPerNode }.
   * Also asserts every cert in `allCertIDs` is revoked afterwards.
   */
  async function measureCascade(registry, issuer, did, rootCertID, allCertIDs) {
    const tx      = await registry.connect(issuer).revokeCascade(rootCertID, did, "gas-bench");
    const receipt = await tx.wait();
    const gasUsed   = Number(receipt.gasUsed);
    const gasPerNode = Math.round(gasUsed / allCertIDs.length);

    for (const id of allCertIDs) {
      expect(await registry.isRevoked(id)).to.be.true;
    }
    return { gasUsed, gasPerNode };
  }

  // ── Linear chain benchmarks ────────────────────────────────────────────────

  it("linear depth  5  (6 nodes, seeds 1001-1006)", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const ids = await buildLinearChain(registry, issuerA, DID_A, 1001, 5);
    const { gasUsed, gasPerNode } = await measureCascade(
      registry, issuerA, DID_A, ids[0], ids
    );
    gasReport.push({ label: "Linear  5", topology: "linear", depth: 5, nodes: ids.length, gasUsed, gasPerNode });

    // Upper-bound guard: must finish well within a single block
    expect(gasUsed).to.be.lt(5_000_000, "depth-5 cascade exceeded 5 M gas");
  });

  it("linear depth 10 (11 nodes, seeds 1101-1111)", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const ids = await buildLinearChain(registry, issuerA, DID_A, 1101, 10);
    const { gasUsed, gasPerNode } = await measureCascade(
      registry, issuerA, DID_A, ids[0], ids
    );
    gasReport.push({ label: "Linear 10", topology: "linear", depth: 10, nodes: ids.length, gasUsed, gasPerNode });

    expect(gasUsed).to.be.lt(5_000_000, "depth-10 cascade exceeded 5 M gas");
  });

  it("linear depth 20 (21 nodes, seeds 1201-1221)", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const ids = await buildLinearChain(registry, issuerA, DID_A, 1201, 20);
    const { gasUsed, gasPerNode } = await measureCascade(
      registry, issuerA, DID_A, ids[0], ids
    );
    gasReport.push({ label: "Linear 20", topology: "linear", depth: 20, nodes: ids.length, gasUsed, gasPerNode });

    expect(gasUsed).to.be.lt(8_000_000, "depth-20 cascade exceeded 8 M gas");
  });

  it("linear depth 32 (33 nodes, seeds 1301-1333) -- MAX_CASCADE_DEPTH", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const ids = await buildLinearChain(registry, issuerA, DID_A, 1301, 32);
    const { gasUsed, gasPerNode } = await measureCascade(
      registry, issuerA, DID_A, ids[0], ids
    );
    gasReport.push({ label: "Linear 32", topology: "linear", depth: 32, nodes: ids.length, gasUsed, gasPerNode });

    expect(gasUsed).to.be.lt(30_000_000, "depth-32 cascade exceeded block gas limit");
  });

  // ── Star topology (depth=1, high fan-out) ─────────────────────────────────

  it("star  depth  1  (11 nodes, fan-out 10, seeds 1301-1311)", async function () {
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    // 1 root + 10 direct children = 11 nodes, same count as linear-10
    const ids = await buildStar(registry, issuerA, DID_A, 1301, 10);
    const { gasUsed, gasPerNode } = await measureCascade(
      registry, issuerA, DID_A, ids[0], ids
    );
    gasReport.push({ label: "Star   10", topology: "star",   depth: 1,  nodes: ids.length, gasUsed, gasPerNode });

    expect(gasUsed).to.be.lt(5_000_000, "star-10 cascade exceeded 5 M gas");
  });

  // ── Balanced ternary tree (branching factor 3, depth 2) ───────────────────

  it("balanced tree  fan-out=3, depth=2  (13 nodes, seeds 1400-1412)", async function () {
    // Nodes: 1 root + 3 children + 9 grandchildren = 13
    const { registry, issuerA } = await loadFixture(authorizedFixture);
    const ids = await buildBalancedTree(registry, issuerA, DID_A, 1400, 3, 2);
    expect(ids.length).to.equal(13);
    const { gasUsed, gasPerNode } = await measureCascade(
      registry, issuerA, DID_A, ids[0], ids
    );
    gasReport.push({ label: "Tree 3×2 ", topology: "tree-3-2", depth: 2,  nodes: 13, gasUsed, gasPerNode });

    expect(gasUsed).to.be.lt(5_000_000, "tree-3×2 cascade exceeded 5 M gas");
  });

  // ── Cross-run analysis tests ───────────────────────────────────────────────

  it("linear gas grows monotonically with depth", function () {
    const linear = gasReport
      .filter(r => r.topology === "linear")
      .sort((a, b) => a.depth - b.depth);
    if (linear.length < 2) return this.skip();
    for (let i = 1; i < linear.length; i++) {
      expect(linear[i].gasUsed).to.be.gt(
        linear[i - 1].gasUsed,
        `gas(depth=${linear[i].depth}) should exceed gas(depth=${linear[i - 1].depth})`
      );
    }
  });

  it("gas growth is linear, not exponential (Δgas/level within 50% variance)", function () {
    const linear = gasReport
      .filter(r => r.topology === "linear")
      .sort((a, b) => a.depth - b.depth);
    if (linear.length < 3) return this.skip();

    const [r5, r10, r20] = linear;
    const gasPerLevel_5_to_10  = (r10.gasUsed - r5.gasUsed)  / (r10.depth - r5.depth);
    const gasPerLevel_10_to_20 = (r20.gasUsed - r10.gasUsed) / (r20.depth - r10.depth);

    const ratio = Math.max(gasPerLevel_5_to_10, gasPerLevel_10_to_20) /
                  Math.min(gasPerLevel_5_to_10, gasPerLevel_10_to_20);

    expect(ratio).to.be.lt(
      1.5,
      `gas/level ratio=${ratio.toFixed(2)} exceeds 1.5 — growth may be non-linear`
    );
  });

  it("star revokes same node-count as linear-10 with less or comparable gas", function () {
    const linear10 = gasReport.find(r => r.topology === "linear" && r.depth === 10);
    const star10   = gasReport.find(r => r.topology === "star");
    if (!linear10 || !star10) return this.skip();

    // Both handle 11 nodes; star should be <= linear because BFS depth is 1
    // (all children are warm-loaded in a single level vs. 10 sequential SLOAD walks).
    // Allow up to +20% headroom for any BFS bookkeeping overhead differences.
    expect(star10.gasUsed).to.be.lte(
      Math.round(linear10.gasUsed * 1.20),
      `star(${star10.gasUsed}) should be ≤ 120% of linear-10(${linear10.gasUsed})`
    );
  });

  // ── Summary table (printed after all benchmarks) ──────────────────────────

  after(function () {
    if (gasReport.length === 0) return;

    const COL = { label: 14, depth: 7, nodes: 7, gas: 13, perNode: 11 };
    const pad  = (s, n) => String(s).padStart(n);
    const lpad = (s, n) => String(s).padEnd(n);
    const sep  = (c1, fill, c2, c3) =>
      c1 + fill.repeat(COL.label + 2) + c3 +
      fill.repeat(COL.depth  + 2) + c3 +
      fill.repeat(COL.nodes  + 2) + c3 +
      fill.repeat(COL.gas    + 2) + c3 +
      fill.repeat(COL.perNode + 2) + c2;

    const row  = (label, depth, nodes, gasUsed, perNode) =>
      "  │ " + lpad(label,   COL.label) +
      " │ " + pad(depth,    COL.depth)  +
      " │ " + pad(nodes,    COL.nodes)  +
      " │ " + pad(gasUsed.toLocaleString(), COL.gas) +
      " │ " + pad(perNode.toLocaleString(), COL.perNode) + " │";

    console.log("\n  " + sep("╔", "═", "╗", "╦"));
    console.log("  ║" + " revokeCascade Gas Benchmark".padEnd(
      COL.label + COL.depth + COL.nodes + COL.gas + COL.perNode + 14
    ) + "║");
    console.log("  " + sep("╠", "═", "╣", "╬"));
    console.log("  │ " +
      lpad("Topology",     COL.label) + " │ " +
      pad("Depth",         COL.depth) + " │ " +
      pad("Nodes",         COL.nodes) + " │ " +
      pad("gasUsed",       COL.gas)   + " │ " +
      pad("gas/node",      COL.perNode) + " │"
    );
    console.log("  " + sep("╠", "═", "╣", "╬"));
    for (const r of gasReport) {
      console.log(row(r.label, r.depth, r.nodes, r.gasUsed, r.gasPerNode));
    }
    console.log("  " + sep("╚", "═", "╝", "╩"));

    // Δgas per additional level for linear topology
    const linear = gasReport
      .filter(r => r.topology === "linear")
      .sort((a, b) => a.depth - b.depth);
    if (linear.length >= 2) {
      console.log("\n  Δ gas per additional level (linear topology):");
      for (let i = 1; i < linear.length; i++) {
        const depthDiff = linear[i].depth - linear[i - 1].depth;
        const gasDiff   = linear[i].gasUsed - linear[i - 1].gasUsed;
        const perLevel  = Math.round(gasDiff / depthDiff);
        console.log(
          `    depth ${linear[i-1].depth.toString().padStart(2)} → ${linear[i].depth.toString().padStart(2)} : ` +
          `Δ ${gasDiff.toLocaleString()} gas over ${depthDiff} levels ` +
          `(≈ ${perLevel.toLocaleString()} gas/level)`
        );
      }
    }
    console.log();
  });
});



// ─────────────────────────────────────────────────────────────────────────────
// 11. Real Groth16 verifier — merkleRoot is a public input bound to the Anchor
//     (uses scripts/poc_proofs.json generated by scripts/gen_poc_proofs.js)
// ─────────────────────────────────────────────────────────────────────────────

describe("11. Real Groth16 verifier: merkleRoot binding", function () {
  const fs   = require("fs");
  const path = require("path");
  const proofs = JSON.parse(
    fs.readFileSync(path.join(__dirname, "../scripts/poc_proofs.json"), "utf8")
  );
  const toB32 = (x) => ethers.zeroPadValue(ethers.toBeHex(BigInt(x)), 32);

  async function realFixture() {
    const [owner, issuerA] = await ethers.getSigners();
    const V = await ethers.getContractFactory("Groth16Verifier");
    const verifier = await V.deploy();
    await verifier.waitForDeployment();
    const Registry = await ethers.getContractFactory("RevocationRegistry");
    const registry = await Registry.deploy(owner.address, await verifier.getAddress());
    await registry.waitForDeployment();
    await registry.connect(owner).authorizeIssuer(issuerA.address, DID_A);
    return { registry, verifier, issuerA };
  }

  const honest = proofs["111"];
  const other  = proofs["111_otherRoot"];

  it("honest proof (certID, merkleRoot) registers successfully", async function () {
    const { registry, issuerA } = await loadFixture(realFixture);
    await registry.connect(issuerA).registerCertificate(
      toB32(111), toB32(honest.merkleRoot), DID_A,
      honest.pA, honest.pB, honest.pC, honest.pubSignals
    );
    expect((await registry.anchors(toB32(111))).merkleRoot).to.equal(toB32(honest.merkleRoot));
  });

  it("public signals are exactly [certID, merkleRoot]", async function () {
    expect(honest.pubSignals.length).to.equal(2);
    expect(BigInt(honest.pubSignals[0])).to.equal(111n);
    expect(BigInt(honest.pubSignals[1])).to.equal(BigInt(honest.merkleRoot));
  });

  it("valid proof for a DIFFERENT root cannot be registered under the claimed root", async function () {
    const { registry, issuerA } = await loadFixture(realFixture);
    // proof is valid for other.merkleRoot, but the caller claims honest.merkleRoot
    await expect(
      registry.connect(issuerA).registerCertificate(
        toB32(111), toB32(honest.merkleRoot), DID_A,
        other.pA, other.pB, other.pC, other.pubSignals
      )
    ).to.be.revertedWithCustomError(registry, "InvalidProof");
  });

  it("proof for root R cannot be replayed with public signals rewritten to root R'", async function () {
    const { registry, issuerA } = await loadFixture(realFixture);
    // attacker rewrites pubSignals[1] to claim a different root: Groth16 check fails
    const tampered = [honest.pubSignals[0], other.pubSignals[1]];
    await expect(
      registry.connect(issuerA).registerCertificate(
        toB32(111), toB32(other.merkleRoot), DID_A,
        honest.pA, honest.pB, honest.pC, tampered
      )
    ).to.be.revertedWithCustomError(registry, "InvalidProof");
  });

  it("proof for certID 111 cannot register certID 222", async function () {
    const { registry, issuerA } = await loadFixture(realFixture);
    await expect(
      registry.connect(issuerA).registerCertificate(
        toB32(222), toB32(honest.merkleRoot), DID_A,
        honest.pA, honest.pB, honest.pC, honest.pubSignals
      )
    ).to.be.revertedWithCustomError(registry, "InvalidProof");
  });

  it("verifyAnchoredCertificate: true for the anchored root", async function () {
    const { registry, issuerA } = await loadFixture(realFixture);
    await registry.connect(issuerA).registerCertificate(
      toB32(111), toB32(honest.merkleRoot), DID_A,
      honest.pA, honest.pB, honest.pC, honest.pubSignals
    );
    expect(await registry.verifyAnchoredCertificate(
      toB32(111), honest.pA, honest.pB, honest.pC, honest.pubSignals
    )).to.be.true;
  });

  it("verifyAnchoredCertificate: false for a valid proof of a different root", async function () {
    const { registry, issuerA } = await loadFixture(realFixture);
    await registry.connect(issuerA).registerCertificate(
      toB32(111), toB32(honest.merkleRoot), DID_A,
      honest.pA, honest.pB, honest.pC, honest.pubSignals
    );
    // verifyCertificate alone (pure proof check) accepts the other-root proof ...
    expect(await registry.verifyCertificate(other.pA, other.pB, other.pC, other.pubSignals)).to.be.true;
    // ... but the anchor-bound check rejects it
    expect(await registry.verifyAnchoredCertificate(
      toB32(111), other.pA, other.pB, other.pC, other.pubSignals
    )).to.be.false;
  });

  it("verifyAnchoredCertificate: false when no anchor exists", async function () {
    const { registry } = await loadFixture(realFixture);
    expect(await registry.verifyAnchoredCertificate(
      toB32(111), honest.pA, honest.pB, honest.pC, honest.pubSignals
    )).to.be.false;
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 12. continueCascade / CascadeIncomplete  (queue capacity = 256)
// ─────────────────────────────────────────────────────────────────────────────

describe("12. continueCascade: queue-capacity overflow", function () {

  const CAP = 256;   // CASCADE_QUEUE_CAPACITY
  const BATCH = 128; // CONTINUE_BATCH

  async function reg(registry, issuer, seed) {
    const { certID, pubSig } = makeCert(seed);
    await registry.connect(issuer).registerCertificate(
      certID, MERKLE_ROOT, DID_A,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
    return certID;
  }
  async function edge(registry, issuer, p, c) {
    await registry.connect(issuer).addDependency(p, c, DID_A);
  }
  /** star: root + fanOut direct children */
  async function buildStar(base, seedBase, fanOut) {
    const { registry, issuerA } = base;
    const root = await reg(registry, issuerA, seedBase);
    const kids = [];
    for (let i = 1; i <= fanOut; i++) {
      const c = await reg(registry, issuerA, seedBase + i);
      await edge(registry, issuerA, root, c);
      kids.push(c);
    }
    return { ...base, root, kids };
  }
  async function star10Fixture()  { return buildStar(await authorizedFixture(), 6000, 10); }
  async function star256Fixture() { return buildStar(await authorizedFixture(), 6100, 256); }
  async function star257Fixture() { return buildStar(await authorizedFixture(), 6400, 257); }
  async function star400Fixture() { return buildStar(await authorizedFixture(), 6800, 400); }
  /** two-level tree: root → 20 children → 20 grandchildren each (421 nodes) */
  async function tree20Fixture() {
    const base = await authorizedFixture();
    const { registry, issuerA } = base;
    const root = await reg(registry, issuerA, 7500);
    const all = [root];
    let seed = 7501;
    for (let i = 0; i < 20; i++) {
      const mid = await reg(registry, issuerA, seed++);
      await edge(registry, issuerA, root, mid);
      all.push(mid);
      for (let k = 0; k < 20; k++) {
        const leaf = await reg(registry, issuerA, seed++);
        await edge(registry, issuerA, mid, leaf);
        all.push(leaf);
      }
    }
    return { ...base, root, all };
  }

  async function countRevoked(registry, ids) {
    let n = 0;
    for (const id of ids) if (await registry.isRevoked(id)) n++;
    return n;
  }

  it("constants: capacity 256, batch 128", async function () {
    const { registry } = await loadFixture(authorizedFixture);
    expect(await registry.CASCADE_QUEUE_CAPACITY()).to.equal(CAP);
    expect(await registry.CONTINUE_BATCH()).to.equal(BATCH);
  });

  it("within capacity (fan-out 10): no CascadeIncomplete, nothing pending", async function () {
    const { registry, issuerA, root, kids } = await loadFixture(star10Fixture);
    const tx = registry.connect(issuerA).revokeCascade(root, DID_A, "x");
    await expect(tx).to.not.emit(registry, "CascadeIncomplete");
    expect(await registry.pendingCascadeCount(root)).to.equal(0);
    expect(await registry.isCascadeComplete(root)).to.be.true;
    expect(await countRevoked(registry, kids)).to.equal(10);
    const [, total, truncated] = await registry.verifyCascade(root);
    expect(total).to.equal(10); expect(truncated).to.be.false;
  });

  it("exactly at capacity (fan-out 256): all revoked in one call, no spill", async function () {
    const { registry, issuerA, root, kids } = await loadFixture(star256Fixture);
    await expect(registry.connect(issuerA).revokeCascade(root, DID_A, "x"))
      .to.not.emit(registry, "CascadeIncomplete");
    expect(await registry.pendingCascadeCount(root)).to.equal(0);
    expect(await countRevoked(registry, kids)).to.equal(256);
  });

  it("one over capacity (fan-out 257): CascadeIncomplete(root,1); 256 revoked, 1 pending", async function () {
    const { registry, issuerA, root, kids } = await loadFixture(star257Fixture);
    await expect(registry.connect(issuerA).revokeCascade(root, DID_A, "x"))
      .to.emit(registry, "CascadeIncomplete").withArgs(root, 1);
    expect(await registry.isRevoked(root)).to.be.true;
    expect(await countRevoked(registry, kids)).to.equal(256);
    expect(await registry.pendingCascadeCount(root)).to.equal(1);
    expect(await registry.isCascadeComplete(root)).to.be.false;
    // the dropped-in-the-old-design child is the last one
    expect(await registry.isRevoked(kids[256])).to.be.false;
  });

  it("verifyCascade reports truncation when the graph exceeds the queue (fan-out 257)", async function () {
    const { registry, root } = await loadFixture(star257Fixture);
    const [maxDepth, total, truncated] = await registry.verifyCascade(root);
    expect(total).to.equal(256); expect(maxDepth).to.equal(1);
    expect(truncated).to.be.true;
  });

  it("continueCascade (called by a stranger) finishes fan-out 257 and emits Continued + Completed", async function () {
    const { registry, issuerA, stranger, root, kids } = await loadFixture(star257Fixture);
    await registry.connect(issuerA).revokeCascade(root, DID_A, "x");
    await expect(registry.connect(stranger).continueCascade(root))
      .to.emit(registry, "CascadeContinued").withArgs(root, stranger.address, 1, 0)
      .and.to.emit(registry, "CascadeCompleted").withArgs(root)
      .and.to.emit(registry, "CascadeRevoked").withArgs(root, kids[256], 1);
    expect(await countRevoked(registry, kids)).to.equal(257);
    expect(await registry.pendingCascadeCount(root)).to.equal(0);
    expect(await registry.isCascadeComplete(root)).to.be.true;
  });

  it("second continueCascade after completion → NoPendingCascade", async function () {
    const { registry, issuerA, root } = await loadFixture(star257Fixture);
    await registry.connect(issuerA).revokeCascade(root, DID_A, "x");
    await registry.continueCascade(root);
    await expect(registry.continueCascade(root))
      .to.be.revertedWithCustomError(registry, "NoPendingCascade");
  });

  it("continueCascade on a root without pending work (or unknown root) → NoPendingCascade", async function () {
    const { registry, issuerA, root } = await loadFixture(star10Fixture);
    await registry.connect(issuerA).revokeCascade(root, DID_A, "x");
    await expect(registry.continueCascade(root))
      .to.be.revertedWithCustomError(registry, "NoPendingCascade");
    await expect(registry.continueCascade(ethers.zeroPadValue("0x99", 32)))
      .to.be.revertedWithCustomError(registry, "NoPendingCascade");
  });

  it("continueCascade is blocked while the contract is paused", async function () {
    const { registry, owner, issuerA, root } = await loadFixture(star257Fixture);
    await registry.connect(issuerA).revokeCascade(root, DID_A, "x");
    await registry.connect(owner).pause();
    await expect(registry.continueCascade(root)).to.be.reverted;
    await registry.connect(owner).unpause();
    await registry.continueCascade(root);
    expect(await registry.isCascadeComplete(root)).to.be.true;
  });

  it("a child that was already revoked individually is not spilled", async function () {
    const { registry, issuerA, root, kids } = await loadFixture(star257Fixture);
    await registry.connect(issuerA).revokeCertificate(kids[256], DID_A, "pre-revoked");
    await expect(registry.connect(issuerA).revokeCascade(root, DID_A, "x"))
      .to.not.emit(registry, "CascadeIncomplete");
    expect(await registry.pendingCascadeCount(root)).to.equal(0);
    expect(await registry.isCascadeComplete(root)).to.be.true;
  });

  it("fan-out 400 needs two continue calls (128 then 16); every child revoked exactly once", async function () {
    const { registry, issuerA, root, kids } = await loadFixture(star400Fixture);
    await expect(registry.connect(issuerA).revokeCascade(root, DID_A, "x"))
      .to.emit(registry, "CascadeIncomplete").withArgs(root, 144);

    await expect(registry.continueCascade(root))
      .to.emit(registry, "CascadeContinued").withArgs(root, anyValue, 128, 16)
      .and.to.not.emit(registry, "CascadeCompleted");
    expect(await registry.pendingCascadeCount(root)).to.equal(16);

    await expect(registry.continueCascade(root))
      .to.emit(registry, "CascadeContinued").withArgs(root, anyValue, 16, 0)
      .and.to.emit(registry, "CascadeCompleted").withArgs(root);

    expect(await countRevoked(registry, kids)).to.equal(400);
    const evs = await registry.queryFilter(registry.filters.CascadeRevoked(root));
    const seen = new Set(evs.map(e => e.args.childCertID));
    expect(evs.length).to.equal(400);
    expect(seen.size).to.equal(400);
  });

  it("two-level tree 20×20 (421 nodes): complete after revokeCascade + continue calls, no duplicates", async function () {
    const { registry, issuerA, root, all } = await loadFixture(tree20Fixture);
    await expect(registry.connect(issuerA).revokeCascade(root, DID_A, "x"))
      .to.emit(registry, "CascadeIncomplete");
    let calls = 0;
    while ((await registry.pendingCascadeCount(root)) > 0n) {
      await registry.continueCascade(root);
      expect(++calls).to.be.lessThan(10);
    }
    expect(await countRevoked(registry, all)).to.equal(421);
    const evs = await registry.queryFilter(registry.filters.CascadeRevoked(root));
    expect(evs.length).to.equal(420);
    expect(new Set(evs.map(e => e.args.childCertID)).size).to.equal(420);
    expect(await registry.isCascadeComplete(root)).to.be.true;
  });

  it("gas: continueCascade on fan-out 257 (1 entry) and 400 (128 entries)", async function () {
    const f1 = await loadFixture(star257Fixture);
    await f1.registry.connect(f1.issuerA).revokeCascade(f1.root, DID_A, "x");
    const r1 = await (await f1.registry.continueCascade(f1.root)).wait();
    const f2 = await loadFixture(star400Fixture);
    const rc = await (await f2.registry.connect(f2.issuerA).revokeCascade(f2.root, DID_A, "x")).wait();
    const r2 = await (await f2.registry.continueCascade(f2.root)).wait();
    const f3 = await loadFixture(star256Fixture);
    const r3 = await (await f3.registry.connect(f3.issuerA).revokeCascade(f3.root, DID_A, "x")).wait();
    console.log("      revokeCascade fan-out 256 (no spill, 257 nodes):", r3.gasUsed.toString());
    console.log("      revokeCascade fan-out 400 (256 revoked + 144 spilled):", rc.gasUsed.toString());
    console.log("      continueCascade, 1 entry :", r1.gasUsed.toString());
    console.log("      continueCascade, 128 entries:", r2.gasUsed.toString());
    expect(r2.gasUsed).to.be.greaterThan(r1.gasUsed);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 13. verifyAnchoredCertificate: ancestor revocation (fail-closed)
// ─────────────────────────────────────────────────────────────────────────────
describe("13. verifyAnchoredCertificate checks ancestor revocation", function () {

  async function reg(registry, issuer, seed) {
    const { certID, pubSig } = makeCert(seed);
    await registry.connect(issuer).registerCertificate(
      certID, MERKLE_ROOT, DID_A,
      ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
    return certID;
  }
  async function edge(registry, issuer, p, c) {
    await registry.connect(issuer).addDependency(p, c, DID_A);
  }
  async function anchored(registry, certID) {
    const pubSig = [BigInt(certID), BigInt(MERKLE_ROOT)];
    return registry.verifyAnchoredCertificate(
      certID, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    );
  }
  /** linear chain of n nodes: c[0] → c[1] → … → c[n-1] */
  async function chain(base, seedBase, n) {
    const { registry, issuerA } = base;
    const c = [];
    for (let i = 0; i < n; i++) {
      c.push(await reg(registry, issuerA, seedBase + i));
      if (i > 0) await edge(registry, issuerA, c[i - 1], c[i]);
    }
    return { ...base, c };
  }
  async function chain3Fixture() { return chain(await authorizedFixture(), 9000, 3); }

  it("parents index: addDependency records the reverse edge", async function () {
    const { registry, c } = await loadFixture(chain3Fixture);
    expect(await registry.parents(c[1], 0)).to.equal(c[0]);
    expect(await registry.parents(c[2], 0)).to.equal(c[1]);
    await expect(registry.parents(c[0], 0)).to.be.reverted;   // root has no parent
  });

  it("no revocation anywhere: all certificates verify", async function () {
    const { registry, c } = await loadFixture(chain3Fixture);
    for (const id of c) expect(await anchored(registry, id)).to.be.true;
    const [rev, trunc] = await registry.revocationStatus(c[2]);
    expect(rev).to.be.false;
    expect(trunc).to.be.false;
  });

  it("own revoked flag: verifyAnchoredCertificate is false", async function () {
    const { registry, issuerA, c } = await loadFixture(chain3Fixture);
    await registry.connect(issuerA).revokeCertificate(c[2], DID_A, "own");
    expect(await anchored(registry, c[2])).to.be.false;
    expect(await anchored(registry, c[1])).to.be.true;   // ancestors unaffected
    const [rev] = await registry.revocationStatus(c[2]);
    expect(rev).to.be.true;
  });

  it("single revokeCertificate on the root invalidates descendants lazily", async function () {
    const { registry, issuerA, c } = await loadFixture(chain3Fixture);
    await registry.connect(issuerA).revokeCertificate(c[0], DID_A, "root only");
    expect(await registry.isRevoked(c[1])).to.be.false;   // flag not written ...
    expect(await registry.isRevoked(c[2])).to.be.false;
    expect(await anchored(registry, c[1])).to.be.false;   // ... but verification fails
    expect(await anchored(registry, c[2])).to.be.false;
  });

  it("after revokeCascade: descendants fail verification, siblings of the chain do not", async function () {
    const base = await authorizedFixture();
    const { registry, issuerA } = base;
    const a = await reg(registry, issuerA, 9100);
    const b = await reg(registry, issuerA, 9101);
    const x = await reg(registry, issuerA, 9102);   // unrelated
    await edge(registry, issuerA, a, b);
    await registry.connect(issuerA).revokeCascade(a, DID_A, "cascade");
    expect(await anchored(registry, a)).to.be.false;
    expect(await anchored(registry, b)).to.be.false;
    expect(await anchored(registry, x)).to.be.true;
  });

  it("revoking a descendant does NOT invalidate its ancestors", async function () {
    const { registry, issuerA, c } = await loadFixture(chain3Fixture);
    await registry.connect(issuerA).revokeCertificate(c[2], DID_A, "leaf");
    expect(await anchored(registry, c[0])).to.be.true;
    expect(await anchored(registry, c[1])).to.be.true;
  });

  it("DAG: one revoked parent of a shared child is enough", async function () {
    const base = await authorizedFixture();
    const { registry, issuerA } = base;
    const r1 = await reg(registry, issuerA, 9200);
    const r2 = await reg(registry, issuerA, 9201);
    const m  = await reg(registry, issuerA, 9202);
    const l  = await reg(registry, issuerA, 9203);
    await edge(registry, issuerA, r1, m);
    await edge(registry, issuerA, r2, m);
    await edge(registry, issuerA, m, l);
    expect(await anchored(registry, l)).to.be.true;
    await registry.connect(issuerA).revokeCertificate(r2, DID_A, "one parent");
    expect(await anchored(registry, m)).to.be.false;
    expect(await anchored(registry, l)).to.be.false;
    expect(await anchored(registry, r1)).to.be.true;
  });

  it("unrelated revoked certificate does not affect verification", async function () {
    const base = await chain3Fixture().then(async () => loadFixture(chain3Fixture));
    const { registry, issuerA, c } = base;
    const x = await reg(registry, issuerA, 9300);
    await registry.connect(issuerA).revokeCertificate(x, DID_A, "unrelated");
    expect(await anchored(registry, c[2])).to.be.true;
  });

  it("proof/anchor mismatches still return false (cheap checks unchanged)", async function () {
    const { registry, c } = await loadFixture(chain3Fixture);
    const bad = [BigInt(c[2]), 12345n];
    expect(await registry.verifyAnchoredCertificate(
      c[2], ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, bad)).to.be.false;
  });

  it("verifier rejection still yields false for a non-revoked chain", async function () {
    const { registry, verifier, c } = await loadFixture(chain3Fixture);
    await verifier.setShouldPass(false);
    expect(await anchored(registry, c[2])).to.be.false;
  });

  it("cyclic dependency graph: revocationStatus terminates", async function () {
    const base = await authorizedFixture();
    const { registry, issuerA } = base;
    const a = await reg(registry, issuerA, 9400);
    const b = await reg(registry, issuerA, 9401);
    await edge(registry, issuerA, a, b);
    await edge(registry, issuerA, b, a);
    let [rev, trunc] = await registry.revocationStatus(a);
    expect(rev).to.be.false;
    expect(trunc).to.be.false;
    await registry.connect(issuerA).revokeCertificate(b, DID_A, "cycle");
    [rev] = await registry.revocationStatus(a);
    expect(rev).to.be.true;
  });

  it("depth bound: ancestor at distance 32 is detected; at distance 33 → fail-closed", async function () {
    const base = await chain(await authorizedFixture(), 9500, 34);   // c0 … c33
    const { registry, issuerA, c } = base;
    await registry.connect(issuerA).revokeCertificate(c[0], DID_A, "deep root");

    // c32 is 32 levels below c0 → found
    let [rev, trunc] = await registry.revocationStatus(c[32]);
    expect(rev).to.be.true;
    expect(trunc).to.be.false;
    expect(await anchored(registry, c[32])).to.be.false;

    // c33 is 33 levels below c0 → search truncated, treated as unverifiable
    [rev, trunc] = await registry.revocationStatus(c[33]);
    expect(rev).to.be.false;
    expect(trunc).to.be.true;
    expect(await anchored(registry, c[33])).to.be.false;
  });

  it("depth bound: a 33-node chain (max distance 32) with no revocation verifies", async function () {
    const { registry, c } = await chain(await authorizedFixture(), 9600, 33);
    const [rev, trunc] = await registry.revocationStatus(c[32]);
    expect(rev).to.be.false;
    expect(trunc).to.be.false;
    expect(await anchored(registry, c[32])).to.be.true;
  });

  it("spill window: a deferred child is invalid immediately, before continueCascade", async function () {
    const base = await authorizedFixture();
    const { registry, issuerA } = base;
    const root = await reg(registry, issuerA, 9700);
    const kids = [];
    for (let i = 1; i <= 300; i++) {
      const k = await reg(registry, issuerA, 9700 + i);
      await edge(registry, issuerA, root, k);
      kids.push(k);
    }
    await registry.connect(issuerA).revokeCascade(root, DID_A, "fan-out 300");
    expect(await registry.pendingCascadeCount(root)).to.be.greaterThan(0n);

    let deferred = 0;
    for (const k of kids) {
      if (!(await registry.isRevoked(k))) {
        deferred++;
        expect(await anchored(registry, k)).to.be.false;           // fail-closed now
        const [rev, trunc] = await registry.revocationStatus(k);
        expect(rev).to.be.true;
        expect(trunc).to.be.false;
      }
    }
    expect(deferred).to.be.greaterThan(0);

    while ((await registry.pendingCascadeCount(root)) > 0n) {
      await registry.continueCascade(root);
    }
    for (const k of kids) expect(await registry.isRevoked(k)).to.be.true;
  });

  it("gas: addDependency with reverse index, and revocationStatus (eth_call estimate)", async function () {
    const base = await chain3Fixture().then(async () => loadFixture(chain3Fixture));
    const { registry, issuerA, c } = base;
    const x = await reg(registry, issuerA, 9800);
    const y = await reg(registry, issuerA, 9801);
    const rcpt = await (await registry.connect(issuerA).addDependency(x, y, DID_A)).wait();
    const est  = await registry.revocationStatus.estimateGas(c[2]);
    console.log("      addDependency (first edge of parent x, first parent of y):", rcpt.gasUsed.toString());
    console.log("      revocationStatus gas, depth-2 chain:", est.toString());
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 13b. Real Groth16 verifier: ancestor revocation
// ─────────────────────────────────────────────────────────────────────────────
describe("13b. Real Groth16 verifier: ancestor revocation", function () {
  const fs   = require("fs");
  const path = require("path");
  const proofs = JSON.parse(
    fs.readFileSync(path.join(__dirname, "../scripts/poc_proofs.json"), "utf8")
  );
  const toB32 = (x) => ethers.zeroPadValue(ethers.toBeHex(BigInt(x)), 32);

  async function realChainFixture() {
    const [owner, issuerA] = await ethers.getSigners();
    const V = await ethers.getContractFactory("Groth16Verifier");
    const verifier = await V.deploy();
    await verifier.waitForDeployment();
    const Registry = await ethers.getContractFactory("RevocationRegistry");
    const registry = await Registry.deploy(owner.address, await verifier.getAddress());
    await registry.waitForDeployment();
    await registry.connect(owner).authorizeIssuer(issuerA.address, DID_A);
    for (const k of ["111", "222", "333"]) {
      const p = proofs[k];
      await registry.connect(issuerA).registerCertificate(
        toB32(k), toB32(p.merkleRoot), DID_A, p.pA, p.pB, p.pC, p.pubSignals
      );
    }
    await registry.connect(issuerA).addDependency(toB32(111), toB32(222), DID_A);
    await registry.connect(issuerA).addDependency(toB32(222), toB32(333), DID_A);
    return { registry, issuerA };
  }
  const ver = (registry, k) => {
    const p = proofs[k];
    return registry.verifyAnchoredCertificate(toB32(k), p.pA, p.pB, p.pC, p.pubSignals);
  };

  it("all three real proofs verify while nothing is revoked", async function () {
    const { registry } = await loadFixture(realChainFixture);
    for (const k of ["111", "222", "333"]) expect(await ver(registry, k)).to.be.true;
  });

  it("revoking 111 (single call) makes the genuine proofs of 222 and 333 fail", async function () {
    const { registry, issuerA } = await loadFixture(realChainFixture);
    await registry.connect(issuerA).revokeCertificate(toB32(111), DID_A, "root");
    expect(await ver(registry, "111")).to.be.false;
    expect(await ver(registry, "222")).to.be.false;
    expect(await ver(registry, "333")).to.be.false;
  });

  it("revoking only 333 leaves the proofs of 111 and 222 valid", async function () {
    const { registry, issuerA } = await loadFixture(realChainFixture);
    await registry.connect(issuerA).revokeCertificate(toB32(333), DID_A, "leaf");
    expect(await ver(registry, "111")).to.be.true;
    expect(await ver(registry, "222")).to.be.true;
    expect(await ver(registry, "333")).to.be.false;
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 14. Child-issuer consent for cross-issuer dependency edges
// ─────────────────────────────────────────────────────────────────────────────
describe("14. Cross-issuer dependency edges require child-issuer consent", function () {

  async function twoIssuerFixture() {
    const base = await authorizedFixture();
    const { registry, owner, issuerB } = base;
    await registry.connect(owner).authorizeIssuer(issuerB.address, DID_B);
    const regAs = async (issuer, did, seed) => {
      const { certID, pubSig } = makeCert(seed);
      await registry.connect(issuer).registerCertificate(
        certID, MERKLE_ROOT, did, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig);
      return certID;
    };
    const pA  = await regAs(base.issuerA, DID_A, 14001);   // parent, issuer A
    const pA2 = await regAs(base.issuerA, DID_A, 14002);   // second parent, issuer A
    const cB  = await regAs(issuerB,      DID_B, 14003);   // child, issuer B
    const cA  = await regAs(base.issuerA, DID_A, 14004);   // child, issuer A
    return { ...base, pA, pA2, cB, cA };
  }
  const anchoredOk = (registry, id) => registry.verifyAnchoredCertificate(
    id, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, [BigInt(id), BigInt(MERKLE_ROOT)]);

  it("same-issuer edge needs no approval", async function () {
    const { registry, issuerA, pA, cA } = await loadFixture(twoIssuerFixture);
    await registry.connect(issuerA).addDependency(pA, cA, DID_A);
    expect(await registry.parents(cA, 0)).to.equal(pA);
  });

  it("cross-issuer edge without approval reverts with ChildConsentRequired", async function () {
    const { registry, issuerA, pA, cB } = await loadFixture(twoIssuerFixture);
    await expect(registry.connect(issuerA).addDependency(pA, cB, DID_A))
      .to.be.revertedWithCustomError(registry, "ChildConsentRequired").withArgs(pA, cB);
    await expect(registry.parents(cB, 0)).to.be.reverted;
  });

  it("approval by the child issuer enables the edge and is consumed", async function () {
    const { registry, issuerA, issuerB, pA, cB } = await loadFixture(twoIssuerFixture);
    await expect(registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, true))
      .to.emit(registry, "DependencyApprovalSet").withArgs(pA, cB, issuerB.address, true);
    expect(await registry.dependencyApproval(pA, cB)).to.equal(true);
    await registry.connect(issuerA).addDependency(pA, cB, DID_A);
    expect(await registry.parents(cB, 0)).to.equal(pA);
    expect(await registry.dependencyApproval(pA, cB)).to.equal(false);
  });

  it("a consumed approval cannot be reused for another edge", async function () {
    const { registry, issuerA, issuerB, pA, pA2, cB } = await loadFixture(twoIssuerFixture);
    await registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, true);
    await registry.connect(issuerA).addDependency(pA, cB, DID_A);
    await expect(registry.connect(issuerA).addDependency(pA2, cB, DID_A))
      .to.be.revertedWithCustomError(registry, "ChildConsentRequired");
  });

  it("approval is specific to the (parent, child) pair", async function () {
    const { registry, issuerA, issuerB, pA, pA2, cB } = await loadFixture(twoIssuerFixture);
    await registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, true);
    await expect(registry.connect(issuerA).addDependency(pA2, cB, DID_A))
      .to.be.revertedWithCustomError(registry, "ChildConsentRequired");
  });

  it("withdrawn approval blocks the edge", async function () {
    const { registry, issuerA, issuerB, pA, cB } = await loadFixture(twoIssuerFixture);
    await registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, true);
    await expect(registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, false))
      .to.emit(registry, "DependencyApprovalSet").withArgs(pA, cB, issuerB.address, false);
    await expect(registry.connect(issuerA).addDependency(pA, cB, DID_A))
      .to.be.revertedWithCustomError(registry, "ChildConsentRequired");
  });

  it("only the child's issuer can approve (parent issuer is rejected)", async function () {
    const { registry, issuerA, pA, cB } = await loadFixture(twoIssuerFixture);
    await expect(registry.connect(issuerA).setDependencyApproval(pA, cB, DID_A, true))
      .to.be.revertedWithCustomError(registry, "NotChildIssuer");
  });

  it("approval enforces dual-layer authorization and existence checks", async function () {
    const { registry, issuerB, stranger, pA, cB } = await loadFixture(twoIssuerFixture);
    await expect(registry.connect(stranger).setDependencyApproval(pA, cB, DID_B, true))
      .to.be.revertedWithCustomError(registry, "NotAuthorized");
    await expect(registry.connect(issuerB).setDependencyApproval(pA, cB, DID_A, true))
      .to.be.revertedWithCustomError(registry, "DIDMismatch");
    const ghost = ethers.zeroPadValue("0xdead", 32);
    await expect(registry.connect(issuerB).setDependencyApproval(ghost, cB, DID_B, true))
      .to.be.revertedWithCustomError(registry, "CertNotFound");
    await expect(registry.connect(issuerB).setDependencyApproval(pA, ghost, DID_B, true))
      .to.be.revertedWithCustomError(registry, "CertNotFound");
  });

  it("approval cannot be set while the registry is paused", async function () {
    const { registry, owner, issuerB, pA, cB } = await loadFixture(twoIssuerFixture);
    await registry.connect(owner).pause();
    await expect(registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, true)).to.be.reverted;
  });

  it("griefing is blocked: an unapproved parent cannot truncate or invalidate a foreign child", async function () {
    const { registry, issuerA, pA, cB } = await loadFixture(twoIssuerFixture);
    await expect(registry.connect(issuerA).addDependency(pA, cB, DID_A))
      .to.be.revertedWithCustomError(registry, "ChildConsentRequired");
    await registry.connect(issuerA).revokeCertificate(pA, DID_A, "malicious revocation");
    expect(await anchoredOk(registry, cB)).to.be.true;      // child unaffected
  });

  it("an approved cross-issuer edge makes the child fail verification after parent revocation", async function () {
    const { registry, issuerA, issuerB, pA, cB } = await loadFixture(twoIssuerFixture);
    await registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, true);
    await registry.connect(issuerA).addDependency(pA, cB, DID_A);
    expect(await anchoredOk(registry, cB)).to.be.true;
    await registry.connect(issuerA).revokeCascade(pA, DID_A, "upstream withdrawn");
    expect(await registry.isRevoked(cB)).to.equal(true);
    expect(await anchoredOk(registry, cB)).to.be.false;
  });

  it("gas: setDependencyApproval and approved cross-issuer addDependency", async function () {
    const { registry, issuerA, issuerB, pA, cB } = await loadFixture(twoIssuerFixture);
    const r1 = await (await registry.connect(issuerB).setDependencyApproval(pA, cB, DID_B, true)).wait();
    const r2 = await (await registry.connect(issuerA).addDependency(pA, cB, DID_A)).wait();
    console.log("      setDependencyApproval (new approval):", r1.gasUsed.toString());
    console.log("      addDependency (approved cross-issuer edge):", r2.gasUsed.toString());
  });
});


// ─────────────────────────────────────────────────────────────────────────────
// 15. Re-entrancy analysis
// ─────────────────────────────────────────────────────────────────────────────
//
// The only external call made by RevocationRegistry is verifier.verifyProof,
// declared `view` in IGroth16Verifier and therefore executed with STATICCALL.
// ReentrantVerifier is an adversarial verifier (authorized as an issuer, i.e.
// the strongest attacker) that re-enters the registry with a regular CALL.

describe("15. Re-entrancy through the verifier call", function () {
  const DID_V = "did:example:malicious-verifier";

  async function reentrancyFixture() {
    const [owner, issuerA] = await ethers.getSigners();
    const RV = await ethers.getContractFactory("ReentrantVerifier");
    const rv = await RV.deploy();
    await rv.waitForDeployment();
    const Registry = await ethers.getContractFactory("RevocationRegistry");
    const registry = await Registry.deploy(owner.address, await rv.getAddress());
    await registry.waitForDeployment();
    await registry.connect(owner).authorizeIssuer(issuerA.address, DID_A);
    await registry.connect(owner).authorizeIssuer(await rv.getAddress(), DID_V);
    await rv.configure(await registry.getAddress(), "0x", false);
    return { registry, rv, owner, issuerA };
  }

  const enc = (registry, fn, args) => registry.interface.encodeFunctionData(fn, args);
  const regArgs = (n) => {
    const { certID, pubSig } = makeCert(n);
    return [certID, MERKLE_ROOT, DID_V, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig];
  };

  // Registers certificates n..m under DID_V by calling the registry from the
  // attacker contract itself (attack mode off, so its verifyProof returns true).
  async function seedByAttacker(registry, rv, ids) {
    for (const n of ids) {
      expect(await rv.fire.staticCall(enc(registry, "registerCertificate", regArgs(n)))).to.equal(true);
      await rv.fire(enc(registry, "registerCertificate", regArgs(n)));
    }
  }

  // Each scenario: [name, builder(idA, idB) -> calldata, effect check]
  const scenarios = [
    ["revokeCertificate", (r, a)    => enc(r, "revokeCertificate", [makeCert(a).certID, DID_V, "x"]),
      async (r, a) => expect(await r.isRevoked(makeCert(a).certID)).to.equal(true), 
      async (r, a) => expect(await r.isRevoked(makeCert(a).certID)).to.equal(false)],
    ["revokeCascade",     (r, a)    => enc(r, "revokeCascade",     [makeCert(a).certID, DID_V, "x"]),
      async (r, a) => expect(await r.isRevoked(makeCert(a).certID)).to.equal(true),
      async (r, a) => expect(await r.isRevoked(makeCert(a).certID)).to.equal(false)],
    ["addDependency",     (r, a, b) => enc(r, "addDependency",     [makeCert(a).certID, makeCert(b).certID, DID_V]),
      async (r, a, b) => expect(await r.dependencies(makeCert(a).certID, 0)).to.equal(makeCert(b).certID),
      async (r, a) => { await expect(r.dependencies(makeCert(a).certID, 0)).to.be.reverted; }],
    ["setDependencyApproval", (r, a, b) => enc(r, "setDependencyApproval", [makeCert(a).certID, makeCert(b).certID, DID_V, true]),
      async (r, a, b) => expect(await r.dependencyApproval(makeCert(a).certID, makeCert(b).certID)).to.equal(true),
      async (r, a, b) => expect(await r.dependencyApproval(makeCert(a).certID, makeCert(b).certID)).to.equal(false)],
  ];

  for (const [name, build, assertDone, assertNotDone] of scenarios) {
    it(`blocks re-entrant ${name} issued from inside verifyProof (control: same call succeeds outside)`, async function () {
      const { registry, rv, issuerA } = await loadFixture(reentrancyFixture);
      await seedByAttacker(registry, rv, [1, 2, 3, 4]);

      // Control: the identical call, sent by the attacker contract as an ordinary call, succeeds.
      expect(await rv.fire.staticCall(build(registry, 1, 2))).to.equal(true);
      await rv.fire(build(registry, 1, 2));
      await assertDone(registry, 1, 2);

      // Attack: the same call, now nested inside registerCertificate -> verifyProof.
      await rv.configure(await registry.getAddress(), build(registry, 3, 4), true);
      const { certID, pubSig } = makeCert(50);
      await registry.connect(issuerA).registerCertificate(
        certID, MERKLE_ROOT, DID_A, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig);
      // The outer registration completed (the nested call was rejected) ...
      expect((await registry.anchors(certID)).timestamp).to.not.equal(0n);
      // ... and the nested call left no trace.
      await assertNotDone(registry, 3, 4);
    });
  }

  it("blocks a re-entrant registerCertificate (guard held and static context)", async function () {
    const { registry, rv, issuerA } = await loadFixture(reentrancyFixture);
    // Control: registering certificate 60 as the attacker works outside a registration.
    await rv.fire(enc(registry, "registerCertificate", regArgs(60)));
    expect((await registry.anchors(makeCert(60).certID)).timestamp).to.not.equal(0n);
    // Attack: nested registration of certificate 61.
    await rv.configure(await registry.getAddress(), enc(registry, "registerCertificate", regArgs(61)), true);
    const { certID, pubSig } = makeCert(62);
    await registry.connect(issuerA).registerCertificate(
      certID, MERKLE_ROOT, DID_A, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig);
    expect((await registry.anchors(certID)).timestamp).to.not.equal(0n);
    expect((await registry.anchors(makeCert(61).certID)).timestamp).to.equal(0n);
  });

  it("blocks re-entry from verifyAnchoredCertificate and verifyCertificate too", async function () {
    const { registry, rv, issuerA } = await loadFixture(reentrancyFixture);
    await seedByAttacker(registry, rv, [70, 71]);
    await rv.configure(await registry.getAddress(),
      enc(registry, "revokeCertificate", [makeCert(70).certID, DID_V, "x"]), true);
    const { certID, pubSig } = makeCert(71);
    // Both view entry points return true only because the nested revocation was rejected.
    expect(await registry.verifyCertificate(ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig)).to.equal(true);
    expect(await registry.verifyAnchoredCertificate(certID, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig)).to.equal(true);
    expect(await registry.isRevoked(makeCert(70).certID)).to.equal(false);
  });

  it("read-only re-entry is possible but harmless (harness sanity check)", async function () {
    const { registry, rv, issuerA } = await loadFixture(reentrancyFixture);
    // A nested view call succeeds, so the adversarial verifier reports failure -> InvalidProof.
    await rv.configure(await registry.getAddress(),
      enc(registry, "isRevoked", [makeCert(80).certID]), true);
    const { certID, pubSig } = makeCert(80);
    await expect(registry.connect(issuerA).registerCertificate(
      certID, MERKLE_ROOT, DID_A, ZERO_PROOF.pA, ZERO_PROOF.pB, ZERO_PROOF.pC, pubSig
    )).to.be.revertedWithCustomError(registry, "InvalidProof");
    // During the call the anchor has not been written yet, so a nested read sees no certificate.
    expect((await registry.anchors(certID)).timestamp).to.equal(0n);
  });

  it("rejects plain ether transfers and payable-style calls (no ether is ever held)", async function () {
    const { registry, issuerA } = await loadFixture(reentrancyFixture);
    await expect(issuerA.sendTransaction({ to: await registry.getAddress(), value: 1n })).to.be.reverted;
    await expect(registry.connect(issuerA).revokeCertificate(
      makeCert(1).certID, DID_A, "x", { value: 1n })).to.be.reverted;
    expect(await ethers.provider.getBalance(await registry.getAddress())).to.equal(0n);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 16. Proof replay and registration front-running (documented limitations)
//     These tests document what the current design does NOT prevent: the proof
//     carries no nonce and is not bound to a holder key or to msg.sender / DID.
// ─────────────────────────────────────────────────────────────────────────────

describe("16. Proof replay and registration front-running", function () {
  const fs   = require("fs");
  const path = require("path");
  const proofs = JSON.parse(
    fs.readFileSync(path.join(__dirname, "../scripts/poc_proofs.json"), "utf8")
  );
  const toB32 = (x) => ethers.zeroPadValue(ethers.toBeHex(BigInt(x)), 32);
  const honest = proofs["111"];

  async function replayFixture() {
    const [owner, issuerA, issuerB, stranger] = await ethers.getSigners();
    const V = await ethers.getContractFactory("Groth16Verifier");
    const verifier = await V.deploy();
    await verifier.waitForDeployment();
    const Registry = await ethers.getContractFactory("RevocationRegistry");
    const registry = await Registry.deploy(owner.address, await verifier.getAddress());
    await registry.waitForDeployment();
    await registry.connect(owner).authorizeIssuer(issuerA.address, DID_A);
    await registry.connect(owner).authorizeIssuer(issuerB.address, DID_B);
    return { registry, issuerA, issuerB, stranger };
  }

  const register = (registry, signer, did) =>
    registry.connect(signer).registerCertificate(
      toB32(111), toB32(honest.merkleRoot), did,
      honest.pA, honest.pB, honest.pC, honest.pubSignals
    );

  it("a replayed proof is accepted from any caller while the anchor is valid (no holder binding)", async function () {
    const { registry, issuerA, stranger } = await loadFixture(replayFixture);
    await register(registry, issuerA, DID_A);
    expect(await registry.connect(stranger).verifyAnchoredCertificate(
      toB32(111), honest.pA, honest.pB, honest.pC, honest.pubSignals
    )).to.be.true;
  });

  it("a replayed proof is rejected once the certificate is revoked", async function () {
    const { registry, issuerA, stranger } = await loadFixture(replayFixture);
    await register(registry, issuerA, DID_A);
    await registry.connect(issuerA).revokeCertificate(toB32(111), DID_A, "revoked");
    expect(await registry.connect(stranger).verifyAnchoredCertificate(
      toB32(111), honest.pA, honest.pB, honest.pC, honest.pubSignals
    )).to.be.false;
  });

  it("re-submitting the same registration is rejected (CertAlreadyExists)", async function () {
    const { registry, issuerA } = await loadFixture(replayFixture);
    await register(registry, issuerA, DID_A);
    await expect(register(registry, issuerA, DID_A))
      .to.be.revertedWithCustomError(registry, "CertAlreadyExists");
  });

  it("a non-authorized account cannot replay a copied registration proof", async function () {
    const { registry, stranger } = await loadFixture(replayFixture);
    await expect(register(registry, stranger, DID_A))
      .to.be.revertedWithCustomError(registry, "NotAuthorized");
  });

  it("an authorized issuer that copies a pending proof can claim the certID under its own DID (front-running)", async function () {
    const { registry, issuerA, issuerB } = await loadFixture(replayFixture);
    // issuerB observes issuerA's pending transaction and submits the same proof first
    await register(registry, issuerB, DID_B);
    expect((await registry.anchors(toB32(111))).issuer_did).to.equal(DID_B);
    // the original transaction now fails and issuerA cannot revoke the anchor
    await expect(register(registry, issuerA, DID_A))
      .to.be.revertedWithCustomError(registry, "CertAlreadyExists");
    await expect(registry.connect(issuerA).revokeCertificate(toB32(111), DID_A, "x"))
      .to.be.revertedWithCustomError(registry, "AnchorDIDMismatch");
  });
});
