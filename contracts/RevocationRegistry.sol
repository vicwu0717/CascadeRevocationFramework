// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/Ownable2Step.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "./interfaces/IGroth16Verifier.sol";

/**
 * @title RevocationRegistry
 * @notice Privacy-preserving supply-chain certificate revocation registry.
 *
 *         Key properties:
 *  - Certificate identifiers and Merkle proofs are verified off-chain;
 *    only a zk-SNARK proof is submitted on-chain (zero knowledge).
 *  - Each anchor (certificate commitment) records the submitting address
 *    AND the issuer's DID so that both can be authenticated.
 *  - Cascading revocation propagates revocation to dependent certificates
 *    up to MAX_CASCADE_DEPTH levels deep (gas-bounded).
 *  - verifyAnchoredCertificate() is fail-closed with respect to revocation:
 *    a certificate whose own flag OR any ancestor's flag (within
 *    MAX_CASCADE_DEPTH levels) is set is rejected, so certificates whose
 *    cascade has not yet been written (spill) are already invalid.
 *  - A dependency edge whose child belongs to another issuer can only be
 *    created after that issuer has approved it (setDependencyApproval), so
 *    an issuer cannot unilaterally attach its certificates to foreign ones.
 *  - The Groth16 verifier is a separate deployed contract; upgrading the
 *    VK only requires redeploying Groth16Verifier and calling setVerifier().
 *
 *         Architecture:
 *  ┌──────────────────────┐        ┌──────────────────────┐
 *  │  RevocationRegistry  │──calls─▶  Groth16Verifier     │
 *  │  (OZ: Ownable2Step,  │        │  (IGroth16Verifier)  │
 *  │   Pausable,          │        └──────────────────────┘
 *  │   ReentrancyGuard)   │
 *  └──────────────────────┘
 *
 * @dev Toolchain: Solidity 0.8.19, OpenZeppelin v4.9.x, Hardhat.
 */
contract RevocationRegistry is Ownable2Step, Pausable, ReentrancyGuard {

    // ═══════════════════════════════════════════════════════════════
    // SECTION A: Types & state
    // ═══════════════════════════════════════════════════════════════

    /**
     * @notice Maximum cascading-revocation depth.
     *         Prevents unbounded gas usage in deep dependency trees.
     */
    uint256 public constant MAX_CASCADE_DEPTH = 32;

    /**
     * @notice In-memory BFS queue capacity of a single cascade transaction.
     *         Nodes beyond this capacity are NOT dropped: they are spilled
     *         to the per-root pending list and finished by continueCascade().
     */
    uint256 public constant CASCADE_QUEUE_CAPACITY = MAX_CASCADE_DEPTH * 8; // 256

    /// @notice Maximum pending entries resumed by one continueCascade() call.
    uint256 public constant CONTINUE_BATCH = CASCADE_QUEUE_CAPACITY / 2;    // 128

    /// @notice Frontier entry of an unfinished cascade.
    struct PendingNode {
        bytes32 certID;
        uint256 depth;   // depth relative to the original cascade root
    }

    /**
     * @notice Anchor record written for each registered certificate.
     * @param commitment  Poseidon hash of certificate attributes (leaf value).
     * @param merkleRoot  Merkle root of the issuer's certificate tree at
     *                    registration time.
     * @param submitter   msg.sender who called registerCertificate().
     * @param issuer_did  DID string of the issuing organisation, bound to
     *                    submitter via authorizedIssuers mapping.
     * @param timestamp   Block timestamp of registration.
     * @param revoked     True once the certificate has been revoked.
     */
    struct Anchor {
        bytes32 commitment;
        bytes32 merkleRoot;
        address submitter;
        string  issuer_did;
        uint256 timestamp;
        bool    revoked;
    }

    /**
     * @notice Issuer record stored per authorized address.
     * @param did      Canonical DID string for this issuer.
     * @param active   True if the issuer is currently authorized.
     */
    struct IssuerRecord {
        string  did;
        bool    active;
    }

    /// @notice certID → Anchor  (certID is the leaf commitment cast to bytes32)
    mapping(bytes32 => Anchor) public anchors;

    /// @notice address → IssuerRecord
    mapping(address => IssuerRecord) public authorizedIssuers;

    /// @notice certID → list of dependent certIDs (children in cascade graph)
    mapping(bytes32 => bytes32[]) public dependencies;
    /// @notice Reverse dependency index: child => parents (used by revocationStatus).
    mapping(bytes32 => bytes32[]) public parents;
    /// @notice Consent of a child's issuer to a cross-issuer edge: parent => child => approved.
    mapping(bytes32 => mapping(bytes32 => bool)) public dependencyApproval;

    /// @notice The deployed Groth16Verifier contract
    IGroth16Verifier public verifier;

    /// @dev rootCertID → frontier of an unfinished cascade (see continueCascade)
    mapping(bytes32 => PendingNode[]) private _pending;

    // ═══════════════════════════════════════════════════════════════
    // SECTION B: Events
    // ═══════════════════════════════════════════════════════════════

    event CertificateRegistered(
        bytes32 indexed certID,
        address indexed submitter,
        string          issuerDID,
        bytes32         merkleRoot,
        uint256         timestamp
    );
    event CertificateRevoked(
        bytes32 indexed certID,
        address indexed revoker,
        string          reason,
        uint256         timestamp
    );
    event CascadeRevoked(
        bytes32 indexed parentCertID,
        bytes32 indexed childCertID,
        uint256         depth
    );
    /// @notice Emitted when a cascade stopped at the queue capacity and
    ///         `pendingCount` descendants still await continueCascade().
    event CascadeIncomplete(bytes32 indexed rootCertID, uint256 pendingCount);
    /// @notice Emitted by every continueCascade() call.
    event CascadeContinued(
        bytes32 indexed rootCertID,
        address indexed caller,
        uint256         processed,
        uint256         remaining
    );
    /// @notice Emitted when the pending frontier of a cascade is drained.
    event CascadeCompleted(bytes32 indexed rootCertID);
    event DependencyApprovalSet(bytes32 indexed parent, bytes32 indexed child, address indexed approver, bool approved);
    event IssuerAuthorized(address indexed issuer, string did);
    event IssuerAuthorizationRevoked(address indexed issuer);
    event VerifierUpdated(address indexed oldVerifier, address indexed newVerifier);

    // ═══════════════════════════════════════════════════════════════
    // SECTION C: Custom errors  (cheaper than require strings)
    // ═══════════════════════════════════════════════════════════════

    error NotAuthorized(address caller, string claimedDID);
    error DIDMismatch(address caller, string claimedDID);
    error CertAlreadyExists(bytes32 certID);
    error CertNotFound(bytes32 certID);
    error CertAlreadyRevoked(bytes32 certID);
    error InvalidProof();
    error ZeroAddress();
    error EmptyDID();
    error DependencyAlreadyExists(bytes32 parent, bytes32 child);
    error ChildConsentRequired(bytes32 parent, bytes32 child);
    error NotChildIssuer(bytes32 child, string expected, string provided);
    error CascadeDepthExceeded(uint256 depth);
    error NoPendingCascade(bytes32 rootCertID);
    error AnchorDIDMismatch(bytes32 certID, string expected, string provided);

    // ═══════════════════════════════════════════════════════════════
    // SECTION D: Modifiers
    // ═══════════════════════════════════════════════════════════════

    /**
     * @notice Dual-layer authorization:
     *  (1) msg.sender must be in authorizedIssuers and be active.
     *  (2) The claimed DID must match the DID registered for msg.sender.
     */
    modifier onlyAuthorized(string calldata claimedDID) {
        IssuerRecord storage rec = authorizedIssuers[msg.sender];
        if (!rec.active)                           revert NotAuthorized(msg.sender, claimedDID);
        if (keccak256(bytes(rec.did)) !=
            keccak256(bytes(claimedDID)))          revert DIDMismatch(msg.sender, claimedDID);
        _;
    }

    // ═══════════════════════════════════════════════════════════════
    // SECTION E: Constructor
    // ═══════════════════════════════════════════════════════════════

    /**
     * @param _owner     Address that will own this contract (Ownable2Step).
     * @param _verifier  Address of the deployed Groth16Verifier contract.
     */
    constructor(address _owner, address _verifier) {
        if (_owner    == address(0)) revert ZeroAddress();
        if (_verifier == address(0)) revert ZeroAddress();
        // OZ v4 Ownable constructor sets owner to msg.sender by default;
        // override to _owner via _transferOwnership.
        _transferOwnership(_owner);
        verifier = IGroth16Verifier(_verifier);
    }

    // ═══════════════════════════════════════════════════════════════
    // SECTION F: Core certificate operations
    // ═══════════════════════════════════════════════════════════════

    /**
     * @notice Register a certificate on-chain after verifying the zk-SNARK.
     *
     * @param certID      Leaf commitment (bytes32) — the certificate's
     *                    on-chain identifier.
     * @param merkleRoot  Current Merkle root of the issuer's certificate tree.
     * @param claimedDID  DID string of the issuer (must match the authorized
     *                    record for msg.sender).
     * @param _pA         Proof element A.
     * @param _pB         Proof element B.
     * @param _pC         Proof element C.
     * @param _pubSignals Public inputs: [0] = certID as uint256,
     *                    [1] = merkleRoot as uint256.
     *
     * @dev Both public inputs are bound on-chain: _pubSignals[0] must equal
     *      certID and _pubSignals[1] must equal the merkleRoot that is about
     *      to be stored in the Anchor.  The Groth16 statement therefore proves
     *      knowledge of a witness whose leaf (derived from certID) is included
     *      in the very Merkle tree whose root is anchored.
     */
    function registerCertificate(
        bytes32             certID,
        bytes32             merkleRoot,
        string  calldata    claimedDID,
        uint256[2]    calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2]    calldata _pC,
        uint256[2]    calldata _pubSignals
    )
        external
        whenNotPaused
        nonReentrant
        onlyAuthorized(claimedDID)
    {
        if (anchors[certID].timestamp != 0) revert CertAlreadyExists(certID);

        // Verify zk-SNARK: both public inputs must match the values being anchored
        if (_pubSignals[0] != uint256(certID))     revert InvalidProof();
        if (_pubSignals[1] != uint256(merkleRoot)) revert InvalidProof();
        if (!verifier.verifyProof(_pA, _pB, _pC, _pubSignals)) revert InvalidProof();

        anchors[certID] = Anchor({
            commitment: certID,
            merkleRoot: merkleRoot,
            submitter:  msg.sender,
            issuer_did: claimedDID,
            timestamp:  block.timestamp,
            revoked:    false
        });

        emit CertificateRegistered(certID, msg.sender, claimedDID, merkleRoot, block.timestamp);
    }

    /**
     * @notice Revoke a single certificate (no cascade).
     *
     * @param certID     Certificate to revoke.
     * @param claimedDID DID of the caller (must match anchor.issuer_did).
     * @param reason     Human-readable revocation reason (e.g. "expired").
     */
    function revokeCertificate(
        bytes32          certID,
        string calldata  claimedDID,
        string calldata  reason
    )
        external
        whenNotPaused
        nonReentrant
        onlyAuthorized(claimedDID)
    {
        Anchor storage a = anchors[certID];
        if (a.timestamp == 0)  revert CertNotFound(certID);
        if (a.revoked)         revert CertAlreadyRevoked(certID);

        // Extra check: only the original issuer DID may revoke this cert
        if (keccak256(bytes(a.issuer_did)) != keccak256(bytes(claimedDID)))
            revert AnchorDIDMismatch(certID, a.issuer_did, claimedDID);

        a.revoked = true;
        emit CertificateRevoked(certID, msg.sender, reason, block.timestamp);
    }

    /**
     * @notice Revoke a certificate AND cascade revocation to all dependents.
     *
     * @param certID     Root certificate of the cascade.
     * @param claimedDID DID of the caller.
     * @param reason     Revocation reason (applied to root only).
     *
     * @dev Uses an iterative BFS up to MAX_CASCADE_DEPTH to avoid stack
     *      overflow and cap gas consumption.  Certificates already revoked
     *      are silently skipped.  At most CASCADE_QUEUE_CAPACITY (256) nodes
     *      are traversed per transaction; if the dependency graph is larger,
     *      the remaining descendants are stored in a pending list, the event
     *      CascadeIncomplete is emitted, and anyone can finish the revocation
     *      with continueCascade(certID).  No descendant is silently dropped.
     */
    function revokeCascade(
        bytes32          certID,
        string calldata  claimedDID,
        string calldata  reason
    )
        external
        whenNotPaused
        nonReentrant
        onlyAuthorized(claimedDID)
    {
        Anchor storage root = anchors[certID];
        if (root.timestamp == 0) revert CertNotFound(certID);
        if (root.revoked)        revert CertAlreadyRevoked(certID);

        if (keccak256(bytes(root.issuer_did)) != keccak256(bytes(claimedDID)))
            revert AnchorDIDMismatch(certID, root.issuer_did, claimedDID);

        // Revoke root
        root.revoked = true;
        emit CertificateRevoked(certID, msg.sender, reason, block.timestamp);

        // BFS cascade — bounded at MAX_CASCADE_DEPTH and CASCADE_QUEUE_CAPACITY
        bytes32[] memory queue = new bytes32[](CASCADE_QUEUE_CAPACITY);
        uint256[] memory depthTrack = new uint256[](CASCADE_QUEUE_CAPACITY);
        uint256 tail = 0;

        // Enqueue direct children (overflow is spilled, never dropped)
        bytes32[] storage rootDeps = dependencies[certID];
        uint256 spilled = 0;
        for (uint256 i = 0; i < rootDeps.length; i++) {
            bytes32 child = rootDeps[i];
            if (tail < CASCADE_QUEUE_CAPACITY) {
                queue[tail]      = child;
                depthTrack[tail] = 1;
                tail++;
            } else if (!anchors[child].revoked) {
                _pending[certID].push(PendingNode(child, 1));
                spilled++;
            }
        }

        (, uint256 spilledLater) = _runCascade(certID, queue, depthTrack, tail, true);
        spilled += spilledLater;

        if (spilled > 0) emit CascadeIncomplete(certID, _pending[certID].length);
    }

    /**
     * @notice Resume a cascade that stopped at the queue capacity.
     *
     * @param rootCertID Root certificate of the unfinished cascade.
     *
     * @dev Permissionless by design: it only revokes descendants that are
     *      already reachable from a revoked root, so it grants no new
     *      authority and anyone (issuer, verifier, relayer) may finish the
     *      revocation.  Each call resumes at most CONTINUE_BATCH pending
     *      entries and is bounded by CASCADE_QUEUE_CAPACITY nodes of work.
     *      The per-call depth cap is not re-applied (gas is bounded by the
     *      queue capacity), so a resumed cascade can always terminate.
     */
    function continueCascade(bytes32 rootCertID)
        external
        whenNotPaused
        nonReentrant
    {
        PendingNode[] storage pend = _pending[rootCertID];
        if (pend.length == 0) revert NoPendingCascade(rootCertID);

        bytes32[] memory queue = new bytes32[](CASCADE_QUEUE_CAPACITY);
        uint256[] memory depthTrack = new uint256[](CASCADE_QUEUE_CAPACITY);
        uint256 take = pend.length < CONTINUE_BATCH ? pend.length : CONTINUE_BATCH;
        for (uint256 i = 0; i < take; i++) {
            PendingNode storage pn = pend[pend.length - 1];
            queue[i]      = pn.certID;
            depthTrack[i] = pn.depth;
            pend.pop();
        }

        (uint256 processed, ) = _runCascade(rootCertID, queue, depthTrack, take, false);

        uint256 remaining = pend.length;
        emit CascadeContinued(rootCertID, msg.sender, processed, remaining);
        if (remaining == 0) emit CascadeCompleted(rootCertID);
    }

    /**
     * @dev Shared BFS loop of revokeCascade / continueCascade.  Children that
     *      do not fit in the memory queue and are still active are appended to
     *      the pending list of `rootID`.
     * @return processed Number of certificates newly revoked in this call.
     * @return spilled   Number of children appended to the pending list.
     */
    function _runCascade(
        bytes32          rootID,
        bytes32[] memory queue,
        uint256[] memory depthTrack,
        uint256          tail,
        bool             enforceDepth
    ) private returns (uint256 processed, uint256 spilled) {
        uint256 head = 0;
        while (head < tail) {
            bytes32 cur = queue[head];
            uint256 dep = depthTrack[head];
            head++;

            if (enforceDepth && dep > MAX_CASCADE_DEPTH) revert CascadeDepthExceeded(dep);

            Anchor storage ca = anchors[cur];
            if (ca.timestamp == 0 || ca.revoked) continue; // skip missing / already revoked

            ca.revoked = true;
            processed++;
            emit CascadeRevoked(rootID, cur, dep);

            bytes32[] storage childDeps = dependencies[cur];
            for (uint256 j = 0; j < childDeps.length; j++) {
                bytes32 child = childDeps[j];
                if (tail < CASCADE_QUEUE_CAPACITY) {
                    queue[tail]      = child;
                    depthTrack[tail] = dep + 1;
                    tail++;
                } else if (!anchors[child].revoked) {
                    _pending[rootID].push(PendingNode(child, dep + 1));
                    spilled++;
                }
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // SECTION G: Dependency management
    // ═══════════════════════════════════════════════════════════════

    /**
     * @notice Register a dependency edge: parent → child.
     *         The parent certificate's revocation will cascade to the child.
     *         An edge between certificates of the same issuer DID is created
     *         directly. An edge whose child belongs to a different issuer
     *         requires that issuer's prior consent (setDependencyApproval);
     *         the consent is consumed by this call.
     *
     * @param parent     Parent certificate ID.
     * @param child      Child (dependent) certificate ID.
     * @param claimedDID DID of the caller (must be issuer of the parent cert).
     */
    function addDependency(
        bytes32         parent,
        bytes32         child,
        string calldata claimedDID
    )
        external
        whenNotPaused
        onlyAuthorized(claimedDID)
    {
        if (anchors[parent].timestamp == 0) revert CertNotFound(parent);
        if (anchors[child].timestamp  == 0) revert CertNotFound(child);
        if (keccak256(bytes(anchors[parent].issuer_did)) != keccak256(bytes(claimedDID)))
            revert AnchorDIDMismatch(parent, anchors[parent].issuer_did, claimedDID);

        // Cross-issuer edge: the child's issuer must have consented in advance.
        if (keccak256(bytes(anchors[child].issuer_did)) != keccak256(bytes(claimedDID))) {
            if (!dependencyApproval[parent][child]) revert ChildConsentRequired(parent, child);
            delete dependencyApproval[parent][child];
        }

        // Deduplicate
        bytes32[] storage deps = dependencies[parent];
        for (uint256 i = 0; i < deps.length; i++) {
            if (deps[i] == child) revert DependencyAlreadyExists(parent, child);
        }
        deps.push(child);
        parents[child].push(parent);
    }

    /**
     * @notice Called by the issuer of `child` to approve (or withdraw approval
     *         of) a future edge parent → child owned by another issuer. A
     *         dependency edge makes the child fail verification whenever the
     *         parent is revoked, so it must not be creatable unilaterally.
     *
     * @param parent     Parent certificate ID (issued by any issuer).
     * @param child      Child certificate ID (must be issued by the caller).
     * @param claimedDID DID of the caller (must be issuer of the child cert).
     * @param approved   True to approve, false to withdraw.
     */
    function setDependencyApproval(
        bytes32         parent,
        bytes32         child,
        string calldata claimedDID,
        bool            approved
    )
        external
        whenNotPaused
        onlyAuthorized(claimedDID)
    {
        if (anchors[parent].timestamp == 0) revert CertNotFound(parent);
        if (anchors[child].timestamp  == 0) revert CertNotFound(child);
        if (keccak256(bytes(anchors[child].issuer_did)) != keccak256(bytes(claimedDID)))
            revert NotChildIssuer(child, anchors[child].issuer_did, claimedDID);
        dependencyApproval[parent][child] = approved;
        emit DependencyApprovalSet(parent, child, msg.sender, approved);
    }

    // ═══════════════════════════════════════════════════════════════
    // SECTION H: View functions
    // ═══════════════════════════════════════════════════════════════

    /**
     * @notice Check whether a certificate is revoked (privacy-neutral: no
     *         attribute data is exposed).
     */
    function isRevoked(bytes32 certID) external view returns (bool) {
        return anchors[certID].revoked;
    }

    /**
     * @notice Verify that a submitted proof is valid WITHOUT writing state.
     *         Useful for off-chain relayers to pre-validate before submitting.
     */
    function verifyCertificate(
        uint256[2]    calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2]    calldata _pC,
        uint256[2]    calldata _pubSignals
    ) external view returns (bool) {
        return verifier.verifyProof(_pA, _pB, _pC, _pubSignals);
    }

    /**
     * @notice Effective revocation status of a certificate, including
     *         ancestors.  Returns revoked = true if the certificate's own flag
     *         or the flag of any ancestor reachable within MAX_CASCADE_DEPTH
     *         dependency levels is set.  This closes the eventual-consistency
     *         window of a spilled cascade: descendants that have not yet been
     *         flagged by revokeCascade()/continueCascade() are already
     *         reported as revoked here.
     *
     *         `truncated` is true when the upward search was cut short (an
     *         ancestor chain longer than MAX_CASCADE_DEPTH, or more than
     *         CASCADE_QUEUE_CAPACITY distinct ancestors) and no revoked
     *         ancestor was found among the visited ones; callers must treat
     *         the status as unknown (fail-closed).
     *
     * @dev    Bounded BFS over the reverse index `parents`; visited ancestors
     *         are de-duplicated by a linear scan, which also makes cyclic
     *         graphs terminate.  Intended for eth_call; its worst-case cost
     *         is O(CASCADE_QUEUE_CAPACITY^2) memory reads.
     */
    function revocationStatus(bytes32 certID)
        public view returns (bool revoked, bool truncated)
    {
        if (anchors[certID].revoked) return (true, false);

        bytes32[] memory queue  = new bytes32[](CASCADE_QUEUE_CAPACITY);
        uint256[] memory depths = new uint256[](CASCADE_QUEUE_CAPACITY);
        uint256 head = 0;
        uint256 tail = 0;
        queue[tail]  = certID;
        depths[tail] = 0;
        tail++;

        while (head < tail) {
            bytes32 cur = queue[head];
            uint256 d   = depths[head];
            head++;

            bytes32[] storage ps = parents[cur];
            if (ps.length == 0) continue;
            if (d >= MAX_CASCADE_DEPTH) { truncated = true; continue; }

            for (uint256 i = 0; i < ps.length; i++) {
                bytes32 p = ps[i];
                if (anchors[p].revoked) return (true, false);

                bool seen = false;
                for (uint256 j = 0; j < tail; j++) {
                    if (queue[j] == p) { seen = true; break; }
                }
                if (seen) continue;
                if (tail == CASCADE_QUEUE_CAPACITY) { truncated = true; continue; }
                queue[tail]  = p;
                depths[tail] = d + 1;
                tail++;
            }
        }
        return (false, truncated);
    }

    /**
     * @notice Verify a proof AND bind it to the on-chain anchor of certID.
     *         Returns true only if (i) the anchor exists, (ii) the proof's
     *         public inputs equal (certID, Anchor.merkleRoot), (iii) neither
     *         the certificate nor any ancestor within MAX_CASCADE_DEPTH
     *         levels is revoked, and the ancestor search was not truncated
     *         (fail-closed), and (iv) the Groth16 proof verifies.
     */
    function verifyAnchoredCertificate(
        bytes32          certID,
        uint256[2]    calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2]    calldata _pC,
        uint256[2]    calldata _pubSignals
    ) external view returns (bool) {
        Anchor storage a = anchors[certID];
        if (a.timestamp == 0)                          return false;
        if (_pubSignals[0] != uint256(certID))         return false;
        if (_pubSignals[1] != uint256(a.merkleRoot))   return false;
        (bool revoked, bool truncated) = revocationStatus(certID);
        if (revoked || truncated)                      return false;
        return verifier.verifyProof(_pA, _pB, _pC, _pubSignals);
    }

    /**
     * @notice Return the cascade depth for a given root cert (read-only BFS).
     *         Returns 0 if the cert has no dependencies.  `truncated` is true
     *         when the graph exceeds CASCADE_QUEUE_CAPACITY, i.e. the counts
     *         are a lower bound (use pendingCascadeCount after a revocation).
     */
    function verifyCascade(bytes32 certID)
        external view returns (uint256 maxDepth, uint256 totalDescendants, bool truncated)
    {
        bytes32[] memory queue = new bytes32[](CASCADE_QUEUE_CAPACITY);
        uint256[] memory depths = new uint256[](CASCADE_QUEUE_CAPACITY);
        uint256 head = 0;
        uint256 tail = 0;

        bytes32[] storage rootDeps = dependencies[certID];
        for (uint256 i = 0; i < rootDeps.length; i++) {
            if (tail < queue.length) { queue[tail] = rootDeps[i]; depths[tail] = 1; tail++; }
            else truncated = true;
        }

        while (head < tail) {
            bytes32 cur = queue[head];
            uint256 d   = depths[head];
            head++;
            if (d > maxDepth) maxDepth = d;
            totalDescendants++;
            if (d >= MAX_CASCADE_DEPTH) continue;
            bytes32[] storage childDeps = dependencies[cur];
            for (uint256 j = 0; j < childDeps.length; j++) {
                if (tail < queue.length) { queue[tail] = childDeps[j]; depths[tail] = d+1; tail++; }
                else truncated = true;
            }
        }
    }

    /// @notice Number of descendants still awaiting continueCascade(rootCertID).
    function pendingCascadeCount(bytes32 rootCertID) external view returns (uint256) {
        return _pending[rootCertID].length;
    }

    /// @notice True iff the root is revoked and no cascade frontier is pending.
    function isCascadeComplete(bytes32 rootCertID) external view returns (bool) {
        return anchors[rootCertID].revoked && _pending[rootCertID].length == 0;
    }

    // ═══════════════════════════════════════════════════════════════
    // SECTION I: Admin functions (onlyOwner)
    // ═══════════════════════════════════════════════════════════════

    /**
     * @notice Add or update an authorized issuer.
     * @param issuer  Ethereum address of the issuer.
     * @param did     DID string to bind to this address.
     */
    function authorizeIssuer(address issuer, string calldata did) external onlyOwner {
        if (issuer == address(0)) revert ZeroAddress();
        if (bytes(did).length  == 0) revert EmptyDID();
        authorizedIssuers[issuer] = IssuerRecord({ did: did, active: true });
        emit IssuerAuthorized(issuer, did);
    }

    /**
     * @notice Remove an issuer's authorization.
     * @param issuer  Address to deauthorize.
     */
    function revokeIssuerAuthorization(address issuer) external onlyOwner {
        authorizedIssuers[issuer].active = false;
        emit IssuerAuthorizationRevoked(issuer);
    }

    /**
     * @notice Replace the Groth16 verifier contract (e.g. after a new ceremony).
     * @param _newVerifier  Address of the newly deployed Groth16Verifier.
     */
    function setVerifier(address _newVerifier) external onlyOwner {
        if (_newVerifier == address(0)) revert ZeroAddress();
        address old = address(verifier);
        verifier = IGroth16Verifier(_newVerifier);
        emit VerifierUpdated(old, _newVerifier);
    }

    /// @notice Pause all state-changing operations.
    function pause() external onlyOwner { _pause(); }

    /// @notice Unpause all operations.
    function unpause() external onlyOwner { _unpause(); }
}
