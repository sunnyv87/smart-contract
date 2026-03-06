// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

// INTENTIONALLY VULNERABLE CONTRACT FOR TESTING PURPOSES ONLY
// This contract demonstrates multiple security vulnerabilities

contract VulnerableToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    uint256 public totalSupply;
    string public name = "VulnerableToken";
    string public symbol = "VT";
    uint8 public decimals = 18;

    address public owner;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    constructor(uint256 _initialSupply) {
        owner = msg.sender;
        totalSupply = _initialSupply;
        balanceOf[msg.sender] = _initialSupply;
    }

    // VULNERABILITY 1: No SafeMath - Integer Overflow (Solidity < 0.8)
    function transfer(address _to, uint256 _value) public returns (bool) {
        require(balanceOf[msg.sender] >= _value);
        balanceOf[msg.sender] -= _value;  // underflow possible
        balanceOf[_to] += _value;          // overflow possible
        emit Transfer(msg.sender, _to, _value);
        return true;
    }

    // VULNERABILITY 2: No return value check + reentrancy risk
    function withdraw(uint256 _amount) public {
        require(balanceOf[msg.sender] >= _amount);
        // VULNERABILITY: State update AFTER external call (CEI violation)
        msg.sender.call{value: _amount}("");
        balanceOf[msg.sender] -= _amount;
    }

    // VULNERABILITY 3: Missing access control on mint
    function mint(address _to, uint256 _amount) public {
        // No onlyOwner modifier!
        totalSupply += _amount;
        balanceOf[_to] += _amount;
        emit Transfer(address(0), _to, _amount);
    }

    // VULNERABILITY 4: tx.origin for auth
    function adminTransfer(address _to, uint256 _amount) public {
        require(tx.origin == owner, "Not owner");  // tx.origin vulnerability
        balanceOf[owner] -= _amount;
        balanceOf[_to] += _amount;
    }

    // VULNERABILITY 5: Timestamp dependency
    function timeBasedReward() public {
        require(block.timestamp % 2 == 0, "Try again");  // Weak randomness
        balanceOf[msg.sender] += 100;
    }

    // VULNERABILITY 6: Approval race condition (no increaseAllowance)
    function approve(address _spender, uint256 _value) public returns (bool) {
        allowance[msg.sender][_spender] = _value;
        emit Approval(msg.sender, _spender, _value);
        return true;
    }

    function transferFrom(address _from, address _to, uint256 _value) public returns (bool) {
        require(balanceOf[_from] >= _value);
        require(allowance[_from][msg.sender] >= _value);
        balanceOf[_from] -= _value;
        balanceOf[_to] += _value;
        allowance[_from][msg.sender] -= _value;
        emit Transfer(_from, _to, _value);
        return true;
    }

    // VULNERABILITY 7: Selfdestruct without proper access control
    function destroy() public {
        selfdestruct(payable(msg.sender));  // Anyone can call!
    }

    receive() external payable {}
}
