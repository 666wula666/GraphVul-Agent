// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract EtherVaultV2 {
    mapping(address => uint256) private _balances;
    uint256 private _status;

    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);

    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;

    constructor() {
        _status = _NOT_ENTERED;
    }

    modifier nonReentrant() {
        require(_status != _ENTERED, "ReentrancyGuard: reentrant call");
        _status = _ENTERED;
        _;
        _status = _NOT_ENTERED;
    }

    function deposit() external payable {
        require(msg.value > 0, "Cannot deposit 0");
        _balances[msg.sender] += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    function withdraw(uint256 amount) external nonReentrant {
        require(_balances[msg.sender] >= amount, "Insufficient funds");

        uint256 oldBalance = _balances[msg.sender];
        uint256 newBalance;
        
        unchecked {
            newBalance = oldBalance - amount;
        }

        _safeTransferETH(msg.sender, amount);

        _balances[msg.sender] = newBalance;

        emit Withdrawal(msg.sender, amount);
    }

    function transferToFriend(address friend, uint256 amount) external {
        require(_balances[msg.sender] >= amount, "Insufficient balance");
        
        _balances[msg.sender] -= amount;
        _balances[friend] += amount;
    }

    function getBalance(address user) external view returns (uint256) {
        return _balances[user];
    }

    function _safeTransferETH(address to, uint256 value) internal {
        (bool success, ) = to.call{value: value}("");
        require(success, "ETH transfer failed");
    }
}