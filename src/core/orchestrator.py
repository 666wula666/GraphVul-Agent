"""
任务编排器 - 多Agent并行扫描

功能:
1. 全局发现阶段: 扫描所有敏感槽(Sensitive Sinks)
2. 任务分配: 为每个敏感槽创建独立的Agent实例
3. 并行执行: 多个Agent并行检测不同漏洞
4. 结果聚合: 合并所有Agent的发现

核心思想:
不让Agent满图乱撞,而是针对性地从敏感槽出发进行回溯分析。

作者: GraphLog-Agent Team
日期: 2025
"""

import networkx as nx
from typing import List, Dict, Any, Set
import logging

logger = logging.getLogger(__name__)


class SensitiveSink:
    """敏感槽 - 需要重点检查的代码位置"""

    def __init__(self, node_id: int, sink_type: str, priority: int):
        self.node_id = node_id
        self.sink_type = sink_type
        self.priority = priority
        self.related_constraints = []

    def __repr__(self):
        return f"SensitiveSink(node={self.node_id}, type={self.sink_type}, priority={self.priority})"


class TaskOrchestrator:
    """任务编排器"""

    def __init__(self, graph: nx.MultiDiGraph):
        self.graph = graph
        self.sensitive_sinks: List[SensitiveSink] = []
        self.tasks: List[Dict[str, Any]] = []
        logger.info("任务编排器初始化完成")

    def discover_sensitive_sinks(self) -> List[SensitiveSink]:
        """全局发现阶段: 扫描CPG找到所有敏感槽"""
        sinks = []

        for node_id, data in self.graph.nodes(data=True):
            structure = data.get("canonical_view", {}).get("structure", "")
            flags = data.get("flags", {})

            if structure == "EXTERNAL_CALL":
                sink = SensitiveSink(node_id, "EXTERNAL_CALL", priority=1)
                sink.related_constraints = ["CEI_PATTERN", "REENTRANCY"]
                sinks.append(sink)

            elif structure == "ETHER_TRANSFER":
                sink = SensitiveSink(node_id, "ETHER_TRANSFER", priority=1)
                sink.related_constraints = ["CEI_PATTERN", "REENTRANCY"]
                sinks.append(sink)

            elif flags.get("is_sensitive_op") and structure == "STATE_UPDATE":
                sink = SensitiveSink(node_id, "SENSITIVE_STATE_WRITE", priority=2)
                sink.related_constraints = ["ACCESS_CONTROL"]
                sinks.append(sink)

            elif "Binary" in data.get("canonical_view", {}).get("pattern", ""):
                metadata = data.get("metadata", {})
                version = metadata.get("solidity_version", "")
                in_unchecked = metadata.get("in_unchecked_block", False)

                if (
                    in_unchecked
                    or version.startswith("0.7")
                    or version.startswith("0.6")
                ):
                    sink = SensitiveSink(node_id, "ARITHMETIC_OP", priority=2)
                    sink.related_constraints = ["INTEGER_OVERFLOW"]
                    sinks.append(sink)

        sinks.sort(key=lambda s: s.priority)
        self.sensitive_sinks = sinks

        logger.info(f"全局发现完成: 找到 {len(sinks)} 个敏感槽")
        logger.info(f"  - CRITICAL: {sum(1 for s in sinks if s.priority == 1)}")
        logger.info(f"  - HIGH: {sum(1 for s in sinks if s.priority == 2)}")

        return sinks

    def create_tasks(self) -> List[Dict[str, Any]]:
        """为每个敏感槽创建检测任务"""
        tasks = []

        for sink in self.sensitive_sinks:
            node_data = self.graph.nodes[sink.node_id]

            task = {
                "task_id": f"task_{sink.node_id}_{sink.sink_type}",
                "entry_point": sink.node_id,
                "task_type": "backward_analysis",
                "sink_type": sink.sink_type,
                "constraints": sink.related_constraints,
                "context": {
                    "function": node_data.get("function", ""),
                    "contract": node_data.get("contract", ""),
                    "code": node_data.get("raw_view", {}).get("code", ""),
                    "structure": node_data.get("canonical_view", {}).get(
                        "structure", ""
                    ),
                },
                "priority": sink.priority,
            }

            tasks.append(task)

        self.tasks = tasks
        logger.info(f"任务创建完成: 共 {len(tasks)} 个任务")

        return tasks

    def prune_context(self, node_id: int, max_hops: int = 3) -> Set[int]:
        """上下文剪枝: 只返回与当前节点相关的邻居"""
        relevant_nodes = set()
        node_data = self.graph.nodes[node_id]

        identifiers = node_data.get("raw_view", {}).get("identifiers", {})
        vars_read = set(identifiers.get("variables_read", []))
        vars_written = set(identifiers.get("variables_written", []))
        all_vars = vars_read | vars_written

        visited = set()
        queue = [(node_id, 0)]

        while queue:
            current, depth = queue.pop(0)
            if current in visited or depth > max_hops:
                continue

            visited.add(current)
            relevant_nodes.add(current)

            for pred in self.graph.predecessors(current):
                pred_data = self.graph.nodes[pred]
                pred_identifiers = pred_data.get("raw_view", {}).get("identifiers", {})
                pred_written = set(pred_identifiers.get("variables_written", []))

                if pred_written & all_vars:
                    queue.append((pred, depth + 1))

        queue = [(node_id, 0)]
        visited_forward = set()

        while queue:
            current, depth = queue.pop(0)
            if current in visited_forward or depth > max_hops:
                continue

            visited_forward.add(current)
            relevant_nodes.add(current)

            for succ in self.graph.successors(current):
                succ_data = self.graph.nodes[succ]
                succ_identifiers = succ_data.get("raw_view", {}).get("identifiers", {})
                succ_read = set(succ_identifiers.get("variables_read", []))

                if succ_read & all_vars:
                    queue.append((succ, depth + 1))

        logger.debug(f"上下文剪枝: 节点{node_id} → {len(relevant_nodes)}个相关节点")

        return relevant_nodes
