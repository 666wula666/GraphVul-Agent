"""
日志模块 - JSON格式推理轨迹日志

功能：
1. 记录详细的推理轨迹
2. Token消耗统计
3. 时间戳和性能指标
4. 支持JSON和文本格式输出

作者：GraphLog-Agent Team
日期：2025
"""

import json
import logging
import time
from pathlib import Path
from typing import Dict, List, Any, Optional
from datetime import datetime


class ReasoningLogger:
    """
    推理轨迹日志记录器

    记录Agent的完整推理过程，包括：
    - 每一步的观察、思考、动作
    - Token消耗
    - 时间戳
    - 检索结果
    """

    def __init__(
        self,
        output_dir: str = "outputs/logs",
        contract_name: str = "unknown",
        format: str = "json",
    ):
        """
        初始化日志记录器

        参数：
            output_dir: 输出目录
            contract_name: 合约名称
            format: 输出格式（json或txt）
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

        self.contract_name = contract_name
        self.format = format

        # 生成日志文件名
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.log_file = self.output_dir / f"{contract_name}_{timestamp}.{format}"

        # 日志数据
        self.log_data = {
            "contract_name": contract_name,
            "start_time": datetime.now().isoformat(),
            "end_time": None,
            "steps": [],
            "statistics": {
                "total_steps": 0,
                "total_tokens": 0,
                "total_api_calls": 0,
                "duration_seconds": 0,
            },
            "verdict": None,
        }

        # Python logging配置
        self.logger = logging.getLogger(f"ReasoningLogger.{contract_name}")
        self.logger.setLevel(logging.INFO)

        # 添加文件处理器
        if format == "txt":
            txt_file = self.output_dir / f"{contract_name}_{timestamp}.txt"
            fh = logging.FileHandler(txt_file, encoding="utf-8")
            fh.setLevel(logging.INFO)
            formatter = logging.Formatter(
                "%(asctime)s - %(levelname)s - %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
            )
            fh.setFormatter(formatter)
            self.logger.addHandler(fh)

    def log_step(
        self,
        step_num: int,
        observation: Dict[str, Any],
        thought: str,
        action: Dict[str, Any],
        tokens_used: int = 0,
    ):
        """
        记录单个推理步骤

        参数：
            step_num: 步骤编号
            observation: 环境观察
            thought: LLM的推理过程
            action: 选择的动作
            tokens_used: 本步骤使用的Token数
        """
        step_data = {
            "step": step_num,
            "timestamp": datetime.now().isoformat(),
            "node_id": observation["current_node"]["id"],
            "node_info": {
                "contract": observation["current_node"]["contract"],
                "function": observation["current_node"]["function"],
                "node_type": observation["current_node"]["node_type"],
                "raw_code": observation["current_node"]["raw_code"],
                "canon_code": observation["current_node"]["canon_code"],
            },
            "observation": {
                "has_external_call": observation["current_node"].get(
                    "has_external_call", False
                ),
                "has_state_change": observation["current_node"].get(
                    "has_state_change", False
                ),
                "has_ether_transfer": observation["current_node"].get(
                    "has_ether_transfer", False
                ),
                "neighbors_count": len(observation.get("neighbors", [])),
            },
            "retrieved_cases": [
                {
                    "cve_id": case.get("cve_id"),
                    "similarity": case.get("similarity"),
                    "vulnerability_type": case.get("vulnerability_type"),
                    "severity": case.get("severity"),
                }
                for case in observation.get("retrieved_cases", [])
            ],
            "thought": thought,
            "action": {
                "type": action.get("type"),
                "target": action.get("target"),
                "variable": action.get("variable"),
            },
            "tokens_used": tokens_used,
        }

        self.log_data["steps"].append(step_data)
        self.log_data["statistics"]["total_steps"] += 1
        self.log_data["statistics"]["total_tokens"] += tokens_used

        # 同时写入文本日志
        if self.format == "txt":
            self.logger.info(f"步骤 {step_num}")
            self.logger.info(
                f"  节点: {step_data['node_id']} - {step_data['node_info']['raw_code'][:50]}"
            )
            self.logger.info(f"  推理: {thought[:100]}...")
            self.logger.info(f"  动作: {action.get('type')}")
            if step_data["retrieved_cases"]:
                self.logger.info(
                    f"  检索到 {len(step_data['retrieved_cases'])} 个相似案例"
                )

    def log_verdict(self, verdict: Dict[str, Any]):
        """
        记录最终判断

        参数：
            verdict: 判断结果
        """
        self.log_data["verdict"] = verdict

        if self.format == "txt":
            self.logger.info("=" * 60)
            self.logger.info("最终判断")
            self.logger.info("=" * 60)
            self.logger.info(f"是否存在漏洞: {verdict.get('vulnerable', False)}")
            if verdict.get("vulnerable"):
                self.logger.info(f"漏洞类型: {verdict.get('type', 'Unknown')}")
                self.logger.info(f"严重程度: {verdict.get('severity', 'UNKNOWN')}")
                self.logger.info(f"描述: {verdict.get('description', 'N/A')}")

    def log_statistics(self, stats: Dict[str, Any]):
        """
        记录统计信息

        参数：
            stats: 统计数据
        """
        self.log_data["statistics"].update(stats)

        if self.format == "txt":
            self.logger.info("=" * 60)
            self.logger.info("统计信息")
            self.logger.info("=" * 60)
            for key, value in stats.items():
                self.logger.info(f"{key}: {value}")

    def finalize(self):
        """完成日志记录并保存"""
        self.log_data["end_time"] = datetime.now().isoformat()

        # 计算总耗时
        if self.log_data["start_time"] and self.log_data["end_time"]:
            start = datetime.fromisoformat(self.log_data["start_time"])
            end = datetime.fromisoformat(self.log_data["end_time"])
            duration = (end - start).total_seconds()
            self.log_data["statistics"]["duration_seconds"] = duration

        # 保存JSON格式
        if self.format == "json":
            with open(self.log_file, "w", encoding="utf-8") as f:
                json.dump(self.log_data, f, indent=2, ensure_ascii=False)

        self.logger.info(f"日志已保存到: {self.log_file}")

    def get_summary(self) -> str:
        """
        获取日志摘要

        返回：
            摘要字符串
        """
        lines = []
        lines.append("=" * 60)
        lines.append("推理轨迹摘要")
        lines.append("=" * 60)
        lines.append(f"合约: {self.log_data['contract_name']}")
        lines.append(f"总步数: {self.log_data['statistics']['total_steps']}")
        lines.append(f"总Token: {self.log_data['statistics']['total_tokens']}")
        lines.append(
            f"耗时: {self.log_data['statistics'].get('duration_seconds', 0):.2f}秒"
        )

        if self.log_data["verdict"]:
            verdict = self.log_data["verdict"]
            lines.append(
                f"\n判断结果: {'存在漏洞 ⚠️' if verdict.get('vulnerable') else '未发现漏洞 ✓'}"
            )
            if verdict.get("vulnerable"):
                lines.append(f"漏洞类型: {verdict.get('type', 'Unknown')}")
                lines.append(f"严重程度: {verdict.get('severity', 'UNKNOWN')}")

        lines.append("=" * 60)
        return "\n".join(lines)


class PerformanceMonitor:
    """
    性能监控器

    监控Agent运行过程中的性能指标
    """

    def __init__(self):
        """初始化性能监控器"""
        self.metrics = {
            "step_times": [],  # 每步耗时
            "api_call_times": [],  # API调用耗时
            "token_usage": [],  # Token使用量
            "memory_usage": [],  # 内存使用（可选）
        }
        self.current_step_start = None
        self.current_api_start = None

    def start_step(self):
        """开始计时一个步骤"""
        self.current_step_start = time.time()

    def end_step(self):
        """结束步骤计时"""
        if self.current_step_start:
            duration = time.time() - self.current_step_start
            self.metrics["step_times"].append(duration)
            self.current_step_start = None

    def start_api_call(self):
        """开始计时API调用"""
        self.current_api_start = time.time()

    def end_api_call(self, tokens: int = 0):
        """
        结束API调用计时

        参数：
            tokens: 使用的Token数
        """
        if self.current_api_start:
            duration = time.time() - self.current_api_start
            self.metrics["api_call_times"].append(duration)
            self.metrics["token_usage"].append(tokens)
            self.current_api_start = None

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取性能统计

        返回：
            统计数据字典
        """
        import statistics

        stats = {}

        if self.metrics["step_times"]:
            stats["avg_step_time"] = statistics.mean(self.metrics["step_times"])
            stats["max_step_time"] = max(self.metrics["step_times"])
            stats["min_step_time"] = min(self.metrics["step_times"])

        if self.metrics["api_call_times"]:
            stats["avg_api_time"] = statistics.mean(self.metrics["api_call_times"])
            stats["total_api_time"] = sum(self.metrics["api_call_times"])

        if self.metrics["token_usage"]:
            stats["avg_tokens_per_call"] = statistics.mean(self.metrics["token_usage"])
            stats["total_tokens"] = sum(self.metrics["token_usage"])

        return stats


if __name__ == "__main__":
    # 测试代码
    print("=== 日志模块测试 ===\n")

    # 创建日志记录器
    logger = ReasoningLogger(
        output_dir="outputs/logs", contract_name="test_contract", format="json"
    )

    # 模拟记录步骤
    test_observation = {
        "current_node": {
            "id": 1,
            "contract": "TestContract",
            "function": "withdraw",
            "node_type": "EXPRESSION",
            "raw_code": "uint amount = balances[msg.sender]",
            "canon_code": "uint LOCAL_VAR_0 = STATE_VAR_0[msg.sender]",
            "has_external_call": False,
            "has_state_change": False,
            "has_ether_transfer": False,
        },
        "neighbors": [{"id": 2}, {"id": 3}],
        "retrieved_cases": [
            {
                "cve_id": "PATTERN-REENTRANCY-001",
                "similarity": 0.85,
                "vulnerability_type": "Reentrancy",
                "severity": "CRITICAL",
            }
        ],
    }

    test_action = {"type": "Move_Forward", "target": 2, "variable": None}

    # 记录几个步骤
    for i in range(3):
        logger.log_step(
            step_num=i + 1,
            observation=test_observation,
            thought=f"这是第{i+1}步的推理过程...",
            action=test_action,
            tokens_used=100,
        )

    # 记录判断
    test_verdict = {
        "vulnerable": True,
        "type": "Reentrancy",
        "severity": "CRITICAL",
        "description": "发现重入漏洞",
    }
    logger.log_verdict(test_verdict)

    # 记录统计
    logger.log_statistics({"total_api_calls": 3, "nodes_visited": 5})

    # 完成并保存
    logger.finalize()

    # 打印摘要
    print(logger.get_summary())

    # 测试性能监控器
    print("\n=== 性能监控器测试 ===\n")

    monitor = PerformanceMonitor()

    # 模拟几个步骤
    for i in range(3):
        monitor.start_step()
        time.sleep(0.1)  # 模拟处理时间

        monitor.start_api_call()
        time.sleep(0.05)  # 模拟API调用
        monitor.end_api_call(tokens=150)

        monitor.end_step()

    # 获取统计
    perf_stats = monitor.get_statistics()
    print("性能统计:")
    for key, value in perf_stats.items():
        print(f"  {key}: {value:.4f}")
