// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * 复杂DeFi合约 - 包含多种漏洞
 * 
 * 漏洞列表:
 * 1. 重入漏洞 - withdraw()函数
 * 2. 访问控制缺失 - emergencyWithdraw()函数
 * 3. 整数溢出 - deposit()函数(使用unchecked块)
 * 4. 跨函数重入 - claimRewards()调用内部函数
 */
contract ComplexDeFi {
    mapping(address => uint256) public balances;
    mapping(address => uint256) public rewards;
    address public owner;
    uint256 public totalDeposits;
    
    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);
    event RewardClaimed(address indexed user, uint256 amount);
    
    constructor() {
        owner = msg.sender;
    }
    
    // 漏洞1: 整数溢出 (Solidity 0.8.0, 使用unchecked块)
    function deposit() public payable {
        require(msg.value > 0, "Must deposit something");
        
        // 整数溢出风险! (unchecked块禁用了溢出检查)
        unchecked {
            balances[msg.sender] += msg.value;
            totalDeposits += msg.value;
        }
        
        emit Deposit(msg.sender, msg.value);
    }
    
    // 漏洞2: 重入漏洞 (CEI模式违规)
    function withdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient balance");
        
        // 危险! 外部调用在状态更新之前
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        
        // 状态更新太晚了!
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        
        emit Withdrawal(msg.sender, amount);
    }
    
    // 漏洞3: 访问控制缺失
    function emergencyWithdraw() public {
        // 没有权限检查! 任何人都可以调用
        uint256 contractBalance = address(this).balance;
        (bool success, ) = msg.sender.call{value: contractBalance}("");
        require(success, "Emergency withdrawal failed");
    }
    
    // 漏洞4: 跨函数重入
    function claimRewards() public {
        uint256 reward = calculateReward(msg.sender);
        require(reward > 0, "No rewards");
        
        // 外部调用
        transferReward(msg.sender, reward);
        
        // 状态更新在外部调用之后 (通过内部函数)
        updateRewardBalance(msg.sender);
    }
    
    // 内部函数: 计算奖励
    function calculateReward(address user) internal view returns (uint256) {
        return rewards[user];
    }
    
    // 内部函数: 转账奖励 (包含外部调用)
    function transferReward(address user, uint256 amount) internal {
        (bool success, ) = user.call{value: amount}("");
        require(success, "Reward transfer failed");
    }
    
    // 内部函数: 更新奖励余额
    function updateRewardBalance(address user) internal {
        rewards[user] = 0;
    }
    
    // 正确的函数 (用于对比)
    function safeWithdraw(uint256 amount) public {
        require(balances[msg.sender] >= amount, "Insufficient balance");
        
        // 正确: 先更新状态
        balances[msg.sender] -= amount;
        totalDeposits -= amount;
        
        // 后进行外部调用
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success, "Transfer failed");
        
        emit Withdrawal(msg.sender, amount);
    }
    
    // 正确的函数 (有权限检查)
    function adminWithdraw(uint256 amount) public {
        require(msg.sender == owner, "Only owner");
        
        (bool success, ) = owner.call{value: amount}("");
        require(success, "Admin withdrawal failed");
    }
    
    receive() external payable {
        deposit();
    }
}
