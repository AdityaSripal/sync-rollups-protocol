// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IZKVerifier} from "../IZKVerifier.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

/// @title MultiSignerECDSAVerifier
/// @notice Variant of `tmpECDSAVerifier` that authorizes a SET of signers
///         instead of a single one. Used for experiments that simulate the
///         eventual ZK-prover model, where any party who can produce a valid
///         proof for a correct state transition is allowed to submit. With
///         ECDSA, "any party" is approximated by maintaining a small allow-list
///         of authorized builder keys.
///
/// @dev Same proof encoding as `tmpECDSAVerifier`: 65-byte signature
///      (r,s,v with v ∈ {27,28}). `publicInputsHash` is signed as a raw
///      bytes32 digest — no EIP-191 prefix.
///
///      DEVELOPMENT-ONLY. Production rollups should use a real ZK verifier.
contract MultiSignerECDSAVerifier is IZKVerifier, Ownable {
    /// @notice Whether `signer` is currently authorized to produce valid proofs.
    mapping(address => bool) public isAuthorizedSigner;

    event SignerAdded(address indexed signer);
    event SignerRemoved(address indexed signer);

    constructor(address initialOwner, address[] memory initialSigners) Ownable(initialOwner) {
        for (uint256 i = 0; i < initialSigners.length; i++) {
            isAuthorizedSigner[initialSigners[i]] = true;
            emit SignerAdded(initialSigners[i]);
        }
    }

    function addSigner(address signer) external onlyOwner {
        isAuthorizedSigner[signer] = true;
        emit SignerAdded(signer);
    }

    function removeSigner(address signer) external onlyOwner {
        isAuthorizedSigner[signer] = false;
        emit SignerRemoved(signer);
    }

    function verify(bytes calldata proof, bytes32 publicInputsHash) external view returns (bool) {
        address recovered = ECDSA.recover(publicInputsHash, proof);
        return isAuthorizedSigner[recovered];
    }
}
