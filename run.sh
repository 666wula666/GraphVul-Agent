#!/bin/bash

# GraphLog-Agent 便捷启动脚本

# 颜色定义
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No Color

echo -e "${GREEN}================================${NC}"
echo -e "${GREEN}GraphLog-Agent 启动脚本${NC}"
echo -e "${GREEN}================================${NC}"

# 激活conda环境
echo -e "\n${YELLOW}[1/3]${NC} 激活conda环境..."
source /opt/anaconda3/etc/profile.d/conda.sh
conda activate graphlog-agent

if [ $? -ne 0 ]; then
    echo -e "${RED}✗ 环境激活失败${NC}"
    exit 1
fi

echo -e "${GREEN}✓ 环境已激活: graphlog-agent${NC}"

# 检查参数
if [ $# -eq 0 ]; then
    echo -e "\n${YELLOW}用法:${NC}"
    echo "  ./run.sh <command> [options]"
    echo ""
    echo "${YELLOW}可用命令:${NC}"
    echo "  test              - 运行模块测试"
    echo "  audit <file>      - 审计指定合约"
    echo "  audit-viz <file>  - 审计并生成可视化"
    echo "  help              - 显示帮助信息"
    echo ""
    echo "${YELLOW}示例:${NC}"
    echo "  ./run.sh test"
    echo "  ./run.sh audit data/example.sol"
    echo "  ./run.sh audit-viz data/example.sol"
    exit 0
fi

COMMAND=$1
shift

case $COMMAND in
    test)
        echo -e "\n${YELLOW}[2/3]${NC} 运行模块测试..."
        /opt/anaconda3/envs/graphlog-agent/bin/python test_modules.py
        ;;
    
    audit)
        if [ $# -eq 0 ]; then
            echo -e "${RED}✗ 请指定合约文件${NC}"
            echo "用法: ./run.sh audit <contract_file>"
            exit 1
        fi
        
        CONTRACT=$1
        shift
        echo -e "\n${YELLOW}[2/3]${NC} 审计合约: $CONTRACT"
        /opt/anaconda3/envs/graphlog-agent/bin/python main.py --contract "$CONTRACT" "$@"
        ;;
    
    audit-viz)
        if [ $# -eq 0 ]; then
            echo -e "${RED}✗ 请指定合约文件${NC}"
            echo "用法: ./run.sh audit-viz <contract_file>"
            exit 1
        fi
        
        CONTRACT=$1
        shift
        echo -e "\n${YELLOW}[2/3]${NC} 审计合约（含可视化）: $CONTRACT"
        /opt/anaconda3/envs/graphlog-agent/bin/python main.py --contract "$CONTRACT" --visualize "$@"
        ;;

    evaluate)
        echo -e "\n${YELLOW}[2/3]${NC} 运行SmartBugs评估..."
        /opt/anaconda3/envs/graphlog-agent/bin/python evaluation/evaluate_smartbugs.py "$@"
        ;;
    
    baseline)
        echo -e "\n${YELLOW}[2/3]${NC} 运行Baseline GPT测试..."
        /opt/anaconda3/envs/graphlog-agent/bin/python evaluation/baseline_gpt.py "$@"
        ;;
    
    help)
        /opt/anaconda3/envs/graphlog-agent/bin/python main.py --help
        ;;
    
    *)
        echo -e "${RED}✗ 未知命令: $COMMAND${NC}"
        echo "运行 './run.sh' 查看可用命令"
        exit 1
        ;;
esac

EXIT_CODE=$?

if [ $EXIT_CODE -eq 0 ]; then
    echo -e "\n${GREEN}✓ 执行成功${NC}"
elif [ $EXIT_CODE -eq 2 ]; then
    echo -e "\n${YELLOW}⚠️  检测到漏洞 (退出码: 2)${NC}"
else
    echo -e "\n${RED}✗ 执行失败 (退出码: $EXIT_CODE)${NC}"
fi

echo -e "${GREEN}================================${NC}"

exit $EXIT_CODE
