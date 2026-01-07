"""
GraphLog-Agent 主程序入口

功能：
1. 命令行参数解析
2. 完整的审计流水线
3. 结果输出和可视化
4. 日志记录

作者：GraphLog-Agent Team
日期：2025
"""

import argparse
import logging
import sys
import yaml
import os
import re
import subprocess
import shutil
from pathlib import Path
from src.core.pipeline import AuditPipeline

def setup_logging(log_level: str = "INFO"):
    """
    配置日志系统
    
    参数：
        log_level: 日志级别
    """
    logging.basicConfig(
        level=getattr(logging, log_level.upper()),
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

def load_config(config_path: str) -> dict:
    """
    加载配置文件
    
    参数：
        config_path: 配置文件路径
    
    返回：
        配置字典
    """
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f)
        return config
    except Exception as e:
        print(f"错误: 无法加载配置文件 {config_path}: {e}")
        sys.exit(1)


def _auto_detect_solc_binary(contract_path: str):
    try:
        with open(contract_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        m = re.search(r"pragma\s+solidity\s+([\^><=]*)\s*(\d+\.\d+\.\d+)", content)
        if m:
            version = m.group(2)
            if version.startswith("0.4"):
                ver = "0.4.26"
            elif version.startswith("0.5"):
                ver = "0.5.17"
            elif version.startswith("0.6"):
                ver = "0.6.12"
            elif version.startswith("0.7"):
                ver = "0.7.6"
            elif version.startswith("0.8"):
                ver = "0.8.20"
            else:
                ver = version
        else:
            ver = "0.4.26"
        solc_select_cmd = "solc-select"
        if os.path.exists("/opt/anaconda3/envs/graphlog-agent/bin/solc-select"):
            solc_select_cmd = "/opt/anaconda3/envs/graphlog-agent/bin/solc-select"
        elif os.path.exists("/opt/anaconda3/bin/solc-select"):
            solc_select_cmd = "/opt/anaconda3/bin/solc-select"
        subprocess.run([solc_select_cmd, "use", ver], capture_output=True, check=False)
        solc_path = shutil.which("solc") or "/opt/anaconda3/bin/solc"
        return solc_path
    except Exception:
        return None


def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='GraphLog-Agent - 基于图引导推理的智能合约漏洞检测系统',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例用法:
  # 基本用法
  python main.py --contract data/example.sol
  
  # 指定配置文件
  python main.py --contract data/example.sol --config configs/my_config.yaml
  
  # 启用可视化
  python main.py --contract data/example.sol --visualize
  
  # 指定输出目录
  python main.py --contract data/example.sol --output outputs/my_audit
  
  # 详细输出
  python main.py --contract data/example.sol --verbose
  
  # 指定目标合约和起始节点
  python main.py --contract data/example.sol --target-contract MyContract --start-node 5
        """
    )
    
    # 必需参数
    parser.add_argument(
        '--contract', '-c',
        required=True,
        help='Solidity合约文件路径'
    )
    
    # 可选参数
    parser.add_argument(
        '--config',
        default='configs/default.yaml',
        help='配置文件路径 (默认: configs/default.yaml)'
    )
    
    parser.add_argument(
        '--output', '-o',
        help='输出目录 (默认: outputs/)'
    )
    
    parser.add_argument(
        '--target-contract',
        help='目标合约名称 (如果文件包含多个合约)'
    )
    
    parser.add_argument(
        '--start-node',
        type=int,
        help='起始节点ID (默认: 自动选择入口点)'
    )
    
    parser.add_argument(
        '--visualize', '-v',
        action='store_true',
        help='生成可视化结果'
    )
    
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='详细输出模式'
    )
    
    parser.add_argument(
        '--log-level',
        choices=['DEBUG', 'INFO', 'WARNING', 'ERROR'],
        default='INFO',
        help='日志级别 (默认: INFO)'
    )
    
    parser.add_argument(
        '--solc-version',
        help='指定Solc编译器版本 (例如: 0.4.25)'
    )

    # 消融实验参数
    parser.add_argument(
        '--no-rag',
        action='store_true',
        help='禁用基于检索的RAG组件 (用于消融实验)'
    )
    
    parser.add_argument(
        '--no-constraints',
        action='store_true',
        help='禁用确定性符号约束规则层 (用于消融实验)'
    )
    
    parser.add_argument(
        '--no-loop-detection',
        action='store_true',
        help='禁用ReAct循环检测与强制随机游走机制 (用于消融实验)'
    )
    
    args = parser.parse_args()
    
    # 配置日志
    setup_logging(args.log_level)
    
    # 检查合约文件是否存在
    if not Path(args.contract).exists():
        print(f"错误: 合约文件不存在: {args.contract}")
        sys.exit(1)
    
    # 检查配置文件是否存在
    if not Path(args.config).exists():
        print(f"错误: 配置文件不存在: {args.config}")
        sys.exit(1)
    
    # 加载配置
    config = load_config(args.config)
    
    if "slither" not in config:
        config["slither"] = {}
    if not args.solc_version and not config["slither"].get("solc_version"):
        auto_solc = _auto_detect_solc_binary(args.contract)
        if auto_solc:
            config["slither"]["solc_version"] = auto_solc

    # Agent配置覆盖
    agent_cfg = config.get('agent', {}) or {}
    
    # 统一控制RAG开关
    if args.no_rag:
        agent_cfg['enable_retrieval'] = False
    
    # 统一控制确定性符号约束规则层
    if args.no_constraints:
        agent_cfg['enable_symbolic_constraints'] = False
    
    # 统一控制循环检测与干预机制
    if args.no_loop_detection:
        agent_cfg['enable_loop_detection'] = False
    
    config['agent'] = agent_cfg
    
    # 覆盖配置中的solc版本
    if args.solc_version:
        if 'slither' not in config:
            config['slither'] = {}
        config['slither']['solc_version'] = args.solc_version
    
    # 执行审计
    try:
        pipeline = AuditPipeline(args.contract, config, args)
        result = pipeline.run()
        
        if result is None:
            print("\n审计失败！")
            sys.exit(1)
        
        # 根据结果设置退出码
        if result['verdict'].get('vulnerable', False):
            print("\n⚠️  发现漏洞！请查看详细报告。")
            sys.exit(2)  # 退出码2表示发现漏洞
        else:
            print("\n✓ 审计完成，未发现明显漏洞。")
            sys.exit(0)
        
    except KeyboardInterrupt:
        print("\n\n用户中断审计。")
        sys.exit(130)
    except Exception as e:
        print(f"\n\n发生未预期的错误: {e}")
        logging.error("未预期的错误", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()
