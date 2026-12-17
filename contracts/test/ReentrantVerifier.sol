// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title ReentrantVerifier
 * @notice Test-only adversarial verifier.  It deliberately does NOT inherit
 *         IGroth16Verifier, so verifyProof is a state-changing function in
 *         this contract; RevocationRegistry still reaches it through the
 *         `view` interface, i.e. with STATICCALL.  When attack mode is on,
 *         verifyProof tries to re-enter the registry with a regular CALL
 *         using attacker-chosen calldata and reports a valid proof only
 *         if the re-entrant call was rejected.  `fire` lets the same
 *         calldata be sent outside any registry call as a control.
 *         Never deploy on a live network.
 */
contract ReentrantVerifier {
    address public target;
    bytes   public attackData;
    bool    public attackEnabled;

    function configure(address _target, bytes calldata _data, bool _enabled) external {
        target = _target;
        attackData = _data;
        attackEnabled = _enabled;
    }

    function verifyProof(
        uint256[2]    calldata,
        uint256[2][2] calldata,
        uint256[2]    calldata,
        uint256[2]    calldata
    ) external returns (bool) {
        if (!attackEnabled) return true;
        (bool ok, ) = target.call(attackData);
        return !ok;
    }

    /// Control: send arbitrary calldata to the target as an ordinary call.
    function fire(bytes calldata data) external returns (bool ok) {
        (ok, ) = target.call(data);
    }
}
