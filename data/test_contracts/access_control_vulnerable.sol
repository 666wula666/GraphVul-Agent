// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @title AccessControlVulnerable
 * @dev 访问控制漏洞示例合约
 * 
 * 漏洞：transferOwnership函数缺少权限检查，任何人都可以成为owner
 */
contract AccessControlVulnerable {
    address public owner;
    mapping(address => uint256) public balances;
    
    constructor() {
        owner = msg.sender;
    }
    
    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }
    
    // ❌ 漏洞：缺少权限检查！
    function transferOwnership(address newOwner) public {
        owner = newOwner;  // 任何人都可以调用！
    }
    
    // ❌ 漏洞：缺少权限检查！
    function withdraw(uint256 amount) public {
        require(balances[address(this)] >= amount, "Insufficient balance");
        payable(msg.sender).transfer(amount);  // 任何人都可以提款！
    }
    
    // 正确的函数（有权限检查）
    function withdrawOwner(uint256 amount) public {
        require(msg.sender == owner, "Not owner");  // ✓ 有权限检查
        payable(msg.sender).transfer(amount);
    }
    
    receive() external payable {
        balances[address(this)] += msg.value;
    }
}
