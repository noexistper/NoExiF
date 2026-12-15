// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title NoExiF Audit Anchor
/// @notice Stores only opaque checkpoint IDs and cryptographic digests. Never store evidence or case details here.
contract NoExiFAuditAnchor {
    address public immutable owner;

    mapping(bytes32 => bytes32) private checkpointDigests;

    event CheckpointAnchored(
        bytes32 indexed anchorId,
        bytes32 indexed checkpointDigest,
        address indexed submitter,
        uint256 blockTimestamp
    );

    error NotOwner();
    error ZeroValue();
    error AlreadyAnchored();

    constructor() {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    function anchorCheckpoint(bytes32 anchorId, bytes32 checkpointDigest) external onlyOwner {
        if (anchorId == bytes32(0) || checkpointDigest == bytes32(0)) revert ZeroValue();
        if (checkpointDigests[anchorId] != bytes32(0)) revert AlreadyAnchored();
        checkpointDigests[anchorId] = checkpointDigest;
        emit CheckpointAnchored(anchorId, checkpointDigest, msg.sender, block.timestamp);
    }

    function getCheckpointDigest(bytes32 anchorId) external view returns (bytes32) {
        return checkpointDigests[anchorId];
    }
}
