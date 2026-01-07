// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * SmartBugs-Curated 完整漏洞类型测试合约
 * 
 * 包含所有9种漏洞类型:
 * 1. Reentrancy (重入攻击)
 * 2. Access Control (访问控制失败)
 * 3. Arithmetic (算术错误)
 * 4. Unchecked Low Level Calls (未检查的低级调用)
 * 5. Denial Of Service (拒绝服务)
 * 6. Bad Randomness (随机性不安全)
 * 7. Front Running (抢先交易)
 * 8. Time Manipulation (时间操控)
 * 9. Short Addresses (短地址攻击)
 */

contract VulnerableContract {
    mapping(address => uint256) public balances;
    address public owner;
    uint256 public totalSupply;
    uint256 public price;
    
    constructor() {
        owner = msg.sender;
    }
    
    // 1. Reentrancy (重入攻击)
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient balance");
        
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        
        balances[msg.sender] -= amount;
    }
    
    // 2. Access Control (访问控制失败)
    // 2.1 缺少权限检查
    function emergencyWithdraw() external {
        payable(msg.sender).transfer(address(this).balance);
    }
    
    // 2.2 错误使用tx.origin
    function transferOwnership(address newOwner) external {
        require(tx.origin == owner, "Not owner");
        owner = newOwner;
    }
    
    // 3. Arithmetic (算术错误)
    // 3.1 unchecked块中的溢出
    function unsafeAdd(uint256 a, uint256 b) external pure returns (uint256) {
        unchecked {
            return a + b;
        }
    }
    
    // 3.2 除零错误
    function divide(uint256 a, uint256 b) external pure returns (uint256) {
        return a / b;
    }
    
    // 4. Unchecked Low Level Calls (未检查的低级调用)
    function sendEther(address payable recipient, uint256 amount) external {
        recipient.call{value: amount}("");
    }
    
    function delegateCallExternal(address target, bytes memory data) external {
        target.delegatecall(data);
    }
    
    // 5. Denial Of Service (拒绝服务)
    address[] public users;
    
    function distributeRewards() external {
        for (uint256 i = 0; i < users.length; i++) {
            (bool success, ) = users[i].call{value: 1 ether}("");
            require(success, "Transfer failed");
        }
    }
    
    function addUser(address user) external {
        users.push(user);
    }
    
    // 6. Bad Randomness (随机性不安全)
    function randomWinner() external view returns (address) {
        uint256 randomIndex = uint256(keccak256(abi.encodePacked(block.timestamp, block.difficulty))) % users.length;
        return users[randomIndex];
    }
    
    function randomNumber() external view returns (uint256) {
        return uint256(blockhash(block.number - 1));
    }
    
    // 7. Front Running (抢先交易)
    function buyTokens() external payable {
        uint256 tokens = msg.value * price;
        balances[msg.sender] += tokens;
        totalSupply += tokens;
    }
    
    function updatePrice(uint256 newPrice) external {
        price = newPrice;
    }
    
    // 8. Time Manipulation (时间操控)
    uint256 public lockTime;
    
    function lockFunds(uint256 duration) external payable {
        lockTime = block.timestamp + duration;
    }
    
    function unlockFunds() external {
        require(block.timestamp >= lockTime, "Still locked");
        payable(msg.sender).transfer(address(this).balance);
    }
    
    function isExpired(uint256 deadline) external view returns (bool) {
        return block.number > deadline;
    }
    
    // 9. Short Addresses (短地址攻击)
    function transfer(address to, uint256 amount) external {
        balances[msg.sender] -= amount;
        balances[to] += amount;
    }
    
    receive() external payable {
        balances[msg.sender] += msg.value;
    }
}
