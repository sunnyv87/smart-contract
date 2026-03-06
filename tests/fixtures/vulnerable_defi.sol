// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

// INTENTIONALLY VULNERABLE DEFI CONTRACT FOR TESTING PURPOSES ONLY

interface IUniswapV2Pair {
    function getReserves() external view returns (uint112 r0, uint112 r1, uint32 t);
}

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address account) external view returns (uint256);
}

// VULNERABILITY: Flash loan price manipulation target
contract VulnerableLending {
    mapping(address => uint256) public collateral;
    mapping(address => uint256) public borrowed;

    IUniswapV2Pair public priceOracle;  // Spot price oracle - manipulable!
    IERC20 public token;

    uint256 public constant COLLATERAL_RATIO = 150; // 150%

    constructor(address _oracle, address _token) {
        priceOracle = IUniswapV2Pair(_oracle);
        token = IERC20(_token);
    }

    // VULNERABILITY 1: Uses spot price from DEX - manipulable by flash loan
    function getTokenPrice() public view returns (uint256) {
        (uint112 reserve0, uint112 reserve1, ) = priceOracle.getReserves();
        return (uint256(reserve1) * 1e18) / uint256(reserve0);
    }

    // VULNERABILITY 2: No flash loan protection
    function borrow(uint256 amount) external {
        uint256 price = getTokenPrice();  // Spot price can be manipulated
        uint256 collateralValue = collateral[msg.sender] * price / 1e18;
        uint256 maxBorrow = collateralValue * 100 / COLLATERAL_RATIO;

        require(borrowed[msg.sender] + amount <= maxBorrow, "Insufficient collateral");
        borrowed[msg.sender] += amount;
        token.transfer(msg.sender, amount);
    }

    function depositCollateral(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        collateral[msg.sender] += amount;
    }

    // VULNERABILITY 3: No slippage protection in swap
    function swap(uint256 amountIn) external returns (uint256 amountOut) {
        // No amountOutMin check - sandwich attack vulnerable
        (uint112 r0, uint112 r1, ) = priceOracle.getReserves();
        amountOut = amountIn * uint256(r1) / (uint256(r0) + amountIn);
        token.transferFrom(msg.sender, address(this), amountIn);
        token.transfer(msg.sender, amountOut);
    }

    // VULNERABILITY 4: Reentrancy in liquidation
    mapping(address => bool) public isLiquidating;

    function liquidate(address borrower) external {
        require(isUndercollateralized(borrower), "Not undercollateralized");
        uint256 col = collateral[borrower];
        collateral[borrower] = 0;
        // VULNERABILITY: External call before state cleared
        token.transfer(msg.sender, col);  // Can reenter
        borrowed[borrower] = 0;
    }

    function isUndercollateralized(address user) public view returns (bool) {
        uint256 price = getTokenPrice();
        uint256 colVal = collateral[user] * price / 1e18;
        return borrowed[user] * COLLATERAL_RATIO / 100 > colVal;
    }
}
