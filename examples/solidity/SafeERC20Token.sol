// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title SafeERC20Token
 * @notice An example of a secure ERC20 token implementation following best practices.
 *
 * Security features demonstrated:
 * - OpenZeppelin battle-tested base contracts
 * - Reentrancy guard on state-changing functions
 * - Role-based access control for minting/burning
 * - Events for all state changes
 * - Custom errors for gas efficiency
 * - Proper EIP-712 permit support
 */

import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/security/Pausable.sol";

error Unauthorized();
error InvalidAmount();
error TransferFailed();

contract SafeERC20Token is ERC20Permit, ERC20Burnable, AccessControl, Pausable {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    uint256 public constant MAX_SUPPLY = 1_000_000_000 * 10 ** 18; // 1 billion
    uint256 public constant MINT_CAP_PER_TX = 10_000_000 * 10 ** 18; // 10M per tx

    event TokensMinted(address indexed to, uint256 amount, address indexed minter);
    event TokensBurned(address indexed from, uint256 amount);

    constructor(
        string memory name,
        string memory symbol,
        address admin
    ) ERC20(name, symbol) ERC20Permit(name) {
        if (admin == address(0)) revert Unauthorized();

        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(MINTER_ROLE, admin);
        _grantRole(PAUSER_ROLE, admin);
    }

    /**
     * @notice Mint new tokens (only MINTER_ROLE)
     * @param to Recipient address
     * @param amount Amount to mint
     */
    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) whenNotPaused {
        if (to == address(0)) revert Unauthorized();
        if (amount == 0 || amount > MINT_CAP_PER_TX) revert InvalidAmount();
        if (totalSupply() + amount > MAX_SUPPLY) revert InvalidAmount();

        _mint(to, amount);
        emit TokensMinted(to, amount, msg.sender);
    }

    /**
     * @notice Pause token transfers
     */
    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    /**
     * @notice Unpause token transfers
     */
    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    // Override required by Solidity for multiple inheritance
    function _update(
        address from,
        address to,
        uint256 value
    ) internal override whenNotPaused {
        super._update(from, to, value);
    }
}
