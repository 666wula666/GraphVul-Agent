#!/bin/bash

echo "========================================"
echo "GraphLog-Agent 多漏洞类型测试"
echo "========================================"
echo ""

# 测试合约列表
contracts=(
    "data/test_contracts/reentrancy_vulnerable.sol:重入漏洞"
    "data/test_contracts/access_control_vulnerable.sol:访问控制缺失"
    "data/test_contracts/integer_overflow_vulnerable.sol:整数溢出"
)

# 统计
total=0
detected=0
failed=0

# 测试每个合约
for item in "${contracts[@]}"; do
    IFS=':' read -r contract_path vuln_type <<< "$item"
    
    echo "----------------------------------------"
    echo "测试: $vuln_type"
    echo "合约: $contract_path"
    echo "----------------------------------------"
    
    total=$((total + 1))
    
    # 运行审计
    if ./run.sh audit "$contract_path" > /tmp/graphlog_test.log 2>&1; then
        # 检查是否检测到漏洞
        if grep -q "是否存在漏洞: 是" /tmp/graphlog_test.log; then
            echo "✅ 成功检测到 $vuln_type"
            detected=$((detected + 1))
            
            # 显示漏洞详情
            echo ""
            grep -A 10 "审计结果" /tmp/graphlog_test.log | head -15
        else
            echo "❌ 未能检测到 $vuln_type"
            failed=$((failed + 1))
        fi
    else
        echo "❌ 审计执行失败"
        failed=$((failed + 1))
    fi
    
    echo ""
done

# 输出统计
echo "========================================"
echo "测试总结"
echo "========================================"
echo "总测试数: $total"
echo "成功检测: $detected"
echo "检测失败: $failed"
echo "检测率: $(awk "BEGIN {printf \"%.1f%%\", ($detected/$total)*100}")"
echo "========================================"

# 返回状态码
if [ $failed -eq 0 ]; then
    exit 0
else
    exit 1
fi
