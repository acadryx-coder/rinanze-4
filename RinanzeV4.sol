// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/ERC20PausableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/Ownable2StepUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// @dev V4: adds a public metaURI field (IPFS CID pointing to token
/// metadata JSON — name/symbol/description/image/socials). Appended as the
/// LAST storage variable, after traderRestrictionActive, so existing
/// storage slots are untouched. Default value is "" until setMetaURI is
/// called post-upgrade — no reinitializer required.
contract RinanzeV4 is
    Initializable,
    ERC20Upgradeable,
    ERC20PausableUpgradeable,
    Ownable2StepUpgradeable,
    AccessControlUpgradeable,
    UUPSUpgradeable
{
    // Role identifiers
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant FREEZER_ROLE = keccak256("FREEZER_ROLE");
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
    bytes32 public constant TRADER_ROLE = keccak256("TRADER_ROLE");

    // Mutable name & symbol
    string private _name;
    string private _symbol;

    // Storage for frozen wallets
    mapping(address => bool) private _frozenWallets;

    // V2 storage (kept, unchanged — do not reorder or remove)
    bool public traderRestrictionActive;

    // V4 storage (new — appended last, do not reorder above this line)
    string public metaURI;

    // Events
    event WalletFrozen(address indexed account);
    event WalletUnfrozen(address indexed account);
    event Minted(address indexed to, uint256 amount);
    event Burned(address indexed from, uint256 amount);
    event NameChanged(string oldName, string newName);
    event SymbolChanged(string oldSymbol, string newSymbol);
    event TraderRestrictionUpdated(bool active);
    event MetaURIChanged(string oldURI, string newURI);

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(
        string calldata name_,
        string calldata symbol_
    ) external initializer {
        __ERC20_init(name_, symbol_);
        __ERC20Pausable_init();

        __Ownable_init(msg.sender);
        __Ownable2Step_init();

        __AccessControl_init();

        _name = name_;
        _symbol = symbol_;

        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(MINTER_ROLE, msg.sender);
        _grantRole(FREEZER_ROLE, msg.sender);
        _grantRole(PAUSER_ROLE, msg.sender);
    }

    function initializeV2() external reinitializer(2) {
        traderRestrictionActive = false;
    }

    // No initializeV4() — metaURI defaults to "" and is set via setMetaURI
    // after the upgrade completes, so nothing needs to run at upgrade time.

    // ----- Name & Symbol updaters (only owner) -----
    function setName(string calldata newName) external onlyOwner {
        string memory old = _name;
        _name = newName;
        emit NameChanged(old, newName);
    }

    function setSymbol(string calldata newSymbol) external onlyOwner {
        string memory old = _symbol;
        _symbol = newSymbol;
        emit SymbolChanged(old, newSymbol);
    }

    function name() public view virtual override returns (string memory) {
        return _name;
    }

    function symbol() public view virtual override returns (string memory) {
        return _symbol;
    }

    // ----- Metadata URI updater (only owner) -----
    function setMetaURI(string calldata newURI) external onlyOwner {
        string memory old = metaURI;
        metaURI = newURI;
        emit MetaURIChanged(old, newURI);
    }

    // ----- Admin / Role Functions -----
    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
        _mint(to, amount);
        emit Minted(to, amount);
    }

    /// @notice Burns `amount` tokens from the caller's own balance.
    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
        emit Burned(msg.sender, amount);
    }

    function freezeWallet(address account) external onlyRole(FREEZER_ROLE) {
        require(!_frozenWallets[account], "Already frozen");
        _frozenWallets[account] = true;
        emit WalletFrozen(account);
    }

    function unfreezeWallet(address account) external onlyRole(FREEZER_ROLE) {
        require(_frozenWallets[account], "Not frozen");
        _frozenWallets[account] = false;
        emit WalletUnfrozen(account);
    }

    function isFrozen(address account) external view returns (bool) {
        return _frozenWallets[account];
    }

    function pause() external onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(PAUSER_ROLE) {
        _unpause();
    }

    function setTraderRestriction(bool active) external onlyRole(DEFAULT_ADMIN_ROLE) {
        traderRestrictionActive = active;
        emit TraderRestrictionUpdated(active);
    }

    // ----- Internal Overrides -----
    function _update(address from, address to, uint256 value)
        internal
        override(ERC20Upgradeable, ERC20PausableUpgradeable)
    {
        require(!_frozenWallets[from] && !_frozenWallets[to], "Wallet is frozen");

        if (traderRestrictionActive && from != address(0) && to != address(0)) {
            require(hasRole(TRADER_ROLE, from), "Sender lacks TRADER_ROLE");

            if (!hasRole(TRADER_ROLE, to)) {
                require(balanceOf(to) == 0, "Receiver has balance but lacks TRADER_ROLE");
            }
        }

        super._update(from, to, value);
    }

    // ----- UUPS Upgrade Authorization (only owner) -----
    function _authorizeUpgrade(address newImplementation)
        internal
        override
        onlyOwner
    {}
}
