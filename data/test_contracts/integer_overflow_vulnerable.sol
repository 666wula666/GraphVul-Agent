// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @title IntegerOverflowVulnerable
 * @dev 整数溢出漏洞示例合约
 * 
 * 漏洞：使用unchecked块禁用溢出检查，算术运算可能溢出
 */
contract IntegerOverflowVulnerable {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;
    
    // ❌ 漏洞：加法可能溢出
    function deposit() public payable {
        unchecked {
            balances[msg.sender] += msg.value;  // 可能溢出！
            totalSupply += msg.value;           // 可能溢出！
        }
    }
    
    // ❌ 漏洞：减法可能下溢
    function withdraw(uint256 amount) public {
        unchecked {
            balances[msg.sender] -= amount;     // 可能下溢！
            totalSupply -= amount;              // 可能下溢！
        }
        payable(msg.sender).transfer(amount);
    }
    
    // ❌ 漏洞：乘法可能溢出
    function calculateReward(uint256 multiplier) public view returns (uint256) {
        unchecked {
            return balances[msg.sender] * multiplier;  // 可能溢出！
        }
    }
    
    // 正确的实现应该移除unchecked块，使用0.8.0+的自动溢出检查
}
