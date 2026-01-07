"""
图遍历环境模块 - Gym-like接口

功能：
1. 封装CPG图为强化学习风格的环境
2. 支持多种遍历动作（前向、后向、跳转到定义、跳转到使用）
3. 提取k-hop子图用于检索
4. 集成检索引擎进行类比推理

动作空间：
- Move_Forward: 沿CFG前向边移动
- Move_Backward: 沿CFG后向边移动
- Jump_to_Def: 沿DFG反向追踪变量定义
- Jump_to_Usage: 沿DFG正向追踪变量使用
- VERDICT: 输出最终判断并终止

作者：GraphLog-Agent Team
日期：2025
"""

import networkx as nx
from typing import Dict, List, Set, Tuple, Any, Optional
from collections import deque
import logging

logger = logging.getLogger(__name__)


class VulnerabilitySlice:
    """
    动态漏洞切片 - 记录Agent的探索路径

    功能:
    1. 记录Agent访问的节点序列
    2. 记录遍历的边
    3. 实时检查符号约束
    4. 构建证据链
    """

    def __init__(self, graph: nx.MultiDiGraph, symbolic_checker=None):
        self.graph = graph
        self.symbolic_checker = symbolic_checker

        # 路径信息
        self.path = []  # 节点ID序列
        self.edges = []  # 边序列: [(from, to, edge_type), ...]
        self.actions = []  # 动作序列

        # 证据链
        self.evidence_chain = []  # 违规证据列表
        self.key_nodes = {}  # 关键节点: {role: node_id}

        # 统计
        self.total_steps = 0

    def add_step(self, node_id: int, action: str, edge_info: Optional[Tuple] = None):
        """
        添加一步探索

        参数:
            node_id: 当前节点ID
            action: 执行的动作
            edge_info: 边信息(from, to, edge_type)
        """
        self.path.append(node_id)
        self.actions.append(action)
        self.total_steps += 1

        if edge_info:
            self.edges.append(edge_info)

        # 实时检查符号约束
        if self.symbolic_checker and len(self.path) >= 2:
            violations = self.symbolic_checker.check_path(self.graph, self.path)
            if violations:
                for violation in violations:
                    if violation not in self.evidence_chain:
                        self.evidence_chain.append(violation)
                        logger.warning(f"检测到违规: {violation['violation_type']}")

    def mark_key_node(self, role: str, node_id: int):
        """
        标记关键节点

        参数:
            role: 节点角色(如'external_call', 'state_update', 'entry'等)
            node_id: 节点ID
        """
        self.key_nodes[role] = node_id

    def get_subgraph(self) -> nx.DiGraph:
        """
        返回切片对应的子图

        返回:
            包含路径中所有节点的子图
        """
        return self.graph.subgraph(self.path).copy()

    def get_evidence_summary(self) -> Dict[str, Any]:
        """
        获取证据摘要

        返回:
            包含路径、关键节点、违规信息的摘要
        """
        return {
            "path": self.path,
            "path_length": len(self.path),
            "actions": self.actions,
            "key_nodes": self.key_nodes,
            "violations": self.evidence_chain,
            "total_steps": self.total_steps,
        }


class GraphEnv:
    """
    Gym-like图遍历环境

    状态空间：当前节点ID + 访问历史
    动作空间：Move_Forward, Move_Backward, Jump_to_Def, Jump_to_Usage, VERDICT
    观察空间：当前节点信息 + 邻居信息 + 检索结果
    """

    def __init__(
        self,
        graph: nx.MultiDiGraph,
        retriever=None,
        k_hop: int = 3,
        symbolic_checker=None,
    ):
        """
        初始化图遍历环境

        参数：
            graph: CPG图（已规范化）
            retriever: 检索引擎实例（可选）
            k_hop: 提取子图的跳数
            symbolic_checker: 符号约束检查器（可选）
        """
        self.graph = graph
        self.retriever = retriever
        self.k_hop = k_hop
        self.symbolic_checker = symbolic_checker

        # 环境状态
        self.current_node = None
        self.history = []  # 访问历史：[(node_id, action), ...]
        self.visited_nodes = set()  # 已访问节点集合

        # 动态漏洞切片
        self.slice = VulnerabilitySlice(graph, symbolic_checker)

        # 统计信息
        self.step_count = 0
        self.max_steps = 100  # 最大步数限制

        # 动作定义
        self.actions = {
            "Move_Forward": self._move_forward,
            "Move_Backward": self._move_backward,
            "Jump_to_Def": self._jump_to_def,
            "Jump_to_Usage": self._jump_to_usage,
            "Jump_to_Function": self._jump_to_function,
            "Step_Into": self._step_into,  # 新增: 进入函数调用
            "Step_Out": self._step_out,  # 新增: 返回调用者
            "VERDICT": self._verdict,
        }

    def reset(self, start_node: Optional[int] = None) -> Dict[str, Any]:
        """
        重置环境到初始状态

        参数：
            start_node: 起始节点ID（可选，默认使用第一个入口点）

        返回：
            初始观察
        """
        # 重置状态
        self.history = []
        self.visited_nodes = set()
        self.step_count = 0

        # 确定起始节点
        if start_node is None:
            # 查找入口节点
            entry_points = self._find_entry_points()
            if not entry_points:
                # 如果没有入口点，使用第一个节点
                start_node = list(self.graph.nodes())[0] if self.graph.nodes() else None
            else:
                start_node = entry_points[0]

        if start_node is None:
            raise ValueError("图中没有可用的节点")

        self.current_node = start_node
        self.visited_nodes.add(start_node)

        logger.info(f"环境已重置，起始节点: {start_node}")

        # 返回初始观察
        return self.get_observation()

    def step(
        self, action: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], bool, Dict[str, Any]]:
        """
        执行一个动作

        参数：
            action: 动作字典，格式：
                {
                    'type': 'Move_Forward' | 'Move_Backward' | 'Jump_to_Def' | 'Jump_to_Usage' | 'VERDICT',
                    'target': node_id (可选，某些动作需要)
                }

        返回：
            (observation, done, info)
            - observation: 新的观察
            - done: 是否终止
            - info: 额外信息
        """
        self.step_count += 1

        action_type = action.get("type", "")

        # 检查动作是否有效
        if action_type not in self.actions:
            logger.warning(f"无效动作: {action_type}")
            return self.get_observation(), False, {"error": "Invalid action"}

        # 执行动作
        old_node = self.current_node
        success, info = self.actions[action_type](action)
        new_node = self.current_node

        # 记录历史
        self.history.append((self.current_node, action_type))

        # 更新动态切片
        if success and new_node is not None:
            edge_info = (
                (old_node, new_node, action_type) if old_node != new_node else None
            )
            self.slice.add_step(new_node, action_type, edge_info)

            # 标记关键节点
            node_data = self.graph.nodes[new_node]
            structure = node_data.get("canonical_view", {}).get("structure", "")
            if structure == "EXTERNAL_CALL":
                self.slice.mark_key_node("external_call", new_node)
            elif structure == "STATE_UPDATE":
                self.slice.mark_key_node("state_update", new_node)
            elif structure == "ENTRY":
                self.slice.mark_key_node("entry", new_node)

        # 检查是否终止
        done = (
            action_type == "VERDICT" or self.step_count >= self.max_steps or not success
        )

        # 获取新观察
        observation = self.get_observation() if not done else {}

        # 在观察中添加违规信息
        if self.slice.evidence_chain:
            observation["violations"] = self.slice.evidence_chain

        return observation, done, info

    def get_observation(self) -> Dict[str, Any]:
        """
        获取当前状态的观察

        返回：
            观察字典，包含：
            - current_node: 当前节点信息
            - neighbors: 可用的邻居节点
            - subgraph: k-hop子图
            - retrieved_cases: 检索到的相似漏洞案例
            - history: 访问历史
            - contract_overview: 合约概览（所有函数和关键节点）
        """
        if self.current_node is None:
            return {}

        node_data = self.graph.nodes[self.current_node]

        # 添加合约概览
        contract_overview = self._get_contract_overview()

        # 1. 当前节点信息
        current_node_info = {
            "id": self.current_node,
            "contract": node_data.get("contract", ""),
            "function": node_data.get("function", ""),
            "node_type": node_data.get("node_type", ""),
            "raw_code": node_data.get("raw_code", ""),
            "canon_code": node_data.get("canon_code", ""),
            "variables_read": node_data.get("variables_read", []),
            "variables_written": node_data.get("variables_written", []),
            "has_external_call": node_data.get("has_external_call", False),
            "has_state_change": node_data.get("has_state_change", False),
            "has_ether_transfer": node_data.get("has_ether_transfer", False),
            "ir_operations": node_data.get("ir_operations", []),
            "solidity_version": node_data.get("solidity_version", ""),
            "in_unchecked_block": node_data.get("in_unchecked_block", False),
        }

        # 2. 邻居节点信息
        neighbors = self._get_neighbors()

        # 3. 提取k-hop子图
        subgraph = self._extract_khop_subgraph(self.current_node, self.k_hop)

        # 4. 检索相似案例（如果有检索引擎）
        retrieved_cases = []
        if self.retriever and subgraph.number_of_nodes() > 0:
            try:
                retrieved_cases = self.retriever.retrieve_similar(subgraph, top_k=3)
            except Exception as e:
                logger.warning(f"检索失败: {e}")

        # 5. 构建观察
        observation = {
            "current_node": current_node_info,
            "neighbors": neighbors,
            "subgraph_info": {
                "num_nodes": subgraph.number_of_nodes(),
                "num_edges": subgraph.number_of_edges(),
                "has_critical_operations": any(
                    subgraph.nodes[n].get("has_external_call", False)
                    or subgraph.nodes[n].get("has_ether_transfer", False)
                    for n in subgraph.nodes()
                ),
            },
            "retrieved_cases": retrieved_cases,
            "contract_overview": contract_overview,
            "history_length": len(self.history),
            "visited_count": len(self.visited_nodes),
            "step_count": self.step_count,
        }

        return observation

    def _get_contract_overview(self) -> Dict[str, Any]:
        """
        获取合约概览信息

        返回：
            合约概览字典，包含所有函数和关键节点
        """
        functions = {}
        critical_nodes = []

        for node_id, data in self.graph.nodes(data=True):
            func_name = data.get("function", "unknown")

            # 收集函数信息
            if func_name not in functions:
                functions[func_name] = {
                    "nodes": [],
                    "has_external_call": False,
                    "has_state_change": False,
                    "has_ether_transfer": False,
                }

            functions[func_name]["nodes"].append(node_id)

            # 标记关键操作
            if data.get("has_external_call"):
                functions[func_name]["has_external_call"] = True
                critical_nodes.append(
                    {
                        "node_id": node_id,
                        "function": func_name,
                        "type": "external_call",
                        "code": data.get("raw_code", "")[:50],
                    }
                )

            if data.get("has_state_change"):
                functions[func_name]["has_state_change"] = True

            if data.get("has_ether_transfer"):
                functions[func_name]["has_ether_transfer"] = True
                critical_nodes.append(
                    {
                        "node_id": node_id,
                        "function": func_name,
                        "type": "ether_transfer",
                        "code": data.get("raw_code", "")[:50],
                    }
                )

        return {
            "total_functions": len(functions),
            "functions": functions,
            "critical_nodes": critical_nodes,
        }

    def _get_neighbors(self) -> List[Dict[str, Any]]:
        """
        获取当前节点的所有邻居

        返回：
            邻居列表，每个邻居包含：id, edge_type, direction, code
        """
        neighbors = []

        # CFG前向边
        for u, v, data in self.graph.out_edges(self.current_node, data=True):
            if data.get("edge_type") == "CFG" and data.get("direction") == "forward":
                neighbors.append(
                    {
                        "id": v,
                        "edge_type": "CFG",
                        "direction": "forward",
                        "action": "Move_Forward",
                        "code": self.graph.nodes[v].get("raw_code", ""),
                        "visited": v in self.visited_nodes,
                    }
                )

        # CFG后向边
        for u, v, data in self.graph.out_edges(self.current_node, data=True):
            if data.get("edge_type") == "CFG" and data.get("direction") == "backward":
                neighbors.append(
                    {
                        "id": v,
                        "edge_type": "CFG",
                        "direction": "backward",
                        "action": "Move_Backward",
                        "code": self.graph.nodes[v].get("raw_code", ""),
                        "visited": v in self.visited_nodes,
                    }
                )

        # DFG边（定义）
        for u, v, data in self.graph.in_edges(self.current_node, data=True):
            if data.get("edge_type") == "DFG":
                neighbors.append(
                    {
                        "id": u,
                        "edge_type": "DFG",
                        "direction": "backward",
                        "action": "Jump_to_Def",
                        "variable": data.get("variable", ""),
                        "code": self.graph.nodes[u].get("raw_code", ""),
                        "visited": u in self.visited_nodes,
                    }
                )

        # DFG边（使用）
        for u, v, data in self.graph.out_edges(self.current_node, data=True):
            if data.get("edge_type") == "DFG":
                neighbors.append(
                    {
                        "id": v,
                        "edge_type": "DFG",
                        "direction": "forward",
                        "action": "Jump_to_Usage",
                        "variable": data.get("variable", ""),
                        "code": self.graph.nodes[v].get("raw_code", ""),
                        "visited": v in self.visited_nodes,
                    }
                )

        return neighbors

    def _extract_khop_subgraph(self, center_node: int, k: int) -> nx.MultiDiGraph:
        """
        提取以指定节点为中心的k-hop子图

        参数：
            center_node: 中心节点ID
            k: 跳数

        返回：
            子图
        """
        # BFS提取k-hop邻域
        nodes_to_include = {center_node}
        visited = {center_node: 0}
        queue = deque([(center_node, 0)])

        while queue:
            node, dist = queue.popleft()

            if dist >= k:
                continue

            # 遍历所有邻居（忽略边的方向）
            for neighbor in self.graph.neighbors(node):
                if neighbor not in visited or visited[neighbor] > dist + 1:
                    visited[neighbor] = dist + 1
                    queue.append((neighbor, dist + 1))
                    nodes_to_include.add(neighbor)

            # 反向邻居
            for neighbor in self.graph.predecessors(node):
                if neighbor not in visited or visited[neighbor] > dist + 1:
                    visited[neighbor] = dist + 1
                    queue.append((neighbor, dist + 1))
                    nodes_to_include.add(neighbor)

        # 创建子图
        subgraph = self.graph.subgraph(nodes_to_include).copy()

        return subgraph

    def _move_forward(self, action: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """沿CFG前向边移动"""
        target = action.get("target")

        # 查找可用的前向边
        forward_neighbors = []
        for u, v, data in self.graph.out_edges(self.current_node, data=True):
            if data.get("edge_type") == "CFG" and data.get("direction") == "forward":
                forward_neighbors.append(v)

        if not forward_neighbors:
            return False, {"error": "No forward neighbors"}

        # 如果指定了目标，检查是否有效
        if target is not None:
            if target in forward_neighbors:
                self.current_node = target
                self.visited_nodes.add(target)
                return True, {"moved_to": target}
            else:
                return False, {"error": "Invalid target"}

        # 否则选择第一个未访问的邻居
        for neighbor in forward_neighbors:
            if neighbor not in self.visited_nodes:
                self.current_node = neighbor
                self.visited_nodes.add(neighbor)
                return True, {"moved_to": neighbor}

        # 如果都访问过了，选择第一个
        self.current_node = forward_neighbors[0]
        return True, {"moved_to": forward_neighbors[0], "revisit": True}

    def _move_backward(self, action: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """沿CFG后向边移动"""
        target = action.get("target")

        # 查找可用的后向边
        backward_neighbors = []
        for u, v, data in self.graph.in_edges(self.current_node, data=True):
            if data.get("edge_type") == "CFG":
                backward_neighbors.append(u)

        if not backward_neighbors:
            return False, {"error": "No backward neighbors"}

        if target is not None and target in backward_neighbors:
            self.current_node = target
            self.visited_nodes.add(target)
            return True, {"moved_to": target}

        # 选择第一个未访问的
        for neighbor in backward_neighbors:
            if neighbor not in self.visited_nodes:
                self.current_node = neighbor
                self.visited_nodes.add(neighbor)
                return True, {"moved_to": neighbor}

        self.current_node = backward_neighbors[0]
        return True, {"moved_to": backward_neighbors[0], "revisit": True}

    def _jump_to_def(self, action: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """沿DFG反向追踪变量定义"""
        target = action.get("target")
        variable = action.get("variable")

        # 查找DFG反向边
        def_neighbors = []
        for u, v, data in self.graph.in_edges(self.current_node, data=True):
            if data.get("edge_type") == "DFG":
                if variable is None or data.get("variable") == variable:
                    def_neighbors.append((u, data.get("variable", "")))

        if not def_neighbors:
            return False, {"error": "No definition found"}

        if target is not None:
            for node, var in def_neighbors:
                if node == target:
                    self.current_node = target
                    self.visited_nodes.add(target)
                    return True, {"moved_to": target, "variable": var}

        # 选择第一个
        node, var = def_neighbors[0]
        self.current_node = node
        self.visited_nodes.add(node)
        return True, {"moved_to": node, "variable": var}

    def _jump_to_usage(self, action: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """沿DFG正向追踪变量使用"""
        target = action.get("target")
        variable = action.get("variable")

        # 查找DFG正向边
        usage_neighbors = []
        for u, v, data in self.graph.out_edges(self.current_node, data=True):
            if data.get("edge_type") == "DFG":
                if variable is None or data.get("variable") == variable:
                    usage_neighbors.append((v, data.get("variable", "")))

        if not usage_neighbors:
            return False, {"error": "No usage found"}

        if target is not None:
            for node, var in usage_neighbors:
                if node == target:
                    self.current_node = target
                    self.visited_nodes.add(target)
                    return True, {"moved_to": target, "variable": var}

        node, var = usage_neighbors[0]
        self.current_node = node
        self.visited_nodes.add(node)
        return True, {"moved_to": node, "variable": var}

    def _jump_to_function(self, action: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """跳转到指定函数的入口点"""
        function_name = action.get("function_name")

        if not function_name:
            return False, {"error": "No function name specified"}

        # 查找函数的入口节点
        for node_id, data in self.graph.nodes(data=True):
            if (
                data.get("function") == function_name
                and "ENTRY" in data.get("node_type", "").upper()
            ):
                self.current_node = node_id
                self.visited_nodes.add(node_id)
                return True, {"moved_to": node_id, "function": function_name}

        return False, {"error": f"Function {function_name} not found"}

    def _step_into(self, action: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """
        进入内部函数调用 (跨函数追踪)

        当Agent遇到内部函数调用时:
        1. 识别被调用的函数
        2. 跳转到该函数的ENTRY节点
        3. 继续追踪数据流和控制流

        这是GraphLog-Agent相比文本切片RAG的核心优势
        """
        if self.current_node is None:
            return False, {"error": "No current node"}

        current_data = self.graph.nodes[self.current_node]

        # 检查当前节点是否包含内部函数调用
        ir_operations = current_data.get("ir_operations", [])
        called_function = None

        for ir_op in ir_operations:
            if ir_op.get("type") == "InternalCall":
                called_function = ir_op.get("function")
                break

        if not called_function:
            # 如果没有指定,尝试从动作中获取
            called_function = action.get("function_name")

        if not called_function:
            return False, {"error": "No internal function call found at current node"}

        # 查找被调用函数的入口节点
        for node_id, data in self.graph.nodes(data=True):
            if (
                data.get("function") == called_function
                and "ENTRY" in data.get("node_type", "").upper()
            ):
                # 保存调用栈信息
                if not hasattr(self, "call_stack"):
                    self.call_stack = []
                self.call_stack.append(
                    {
                        "caller_node": self.current_node,
                        "caller_function": current_data.get("function"),
                        "called_function": called_function,
                    }
                )

                self.current_node = node_id
                self.visited_nodes.add(node_id)

                logger.info(
                    f"Step_Into: {current_data.get('function')} → {called_function}"
                )

                return True, {
                    "moved_to": node_id,
                    "from_function": current_data.get("function"),
                    "to_function": called_function,
                    "call_stack_depth": len(self.call_stack),
                }

        return False, {"error": f"Entry point for function {called_function} not found"}

    def _step_out(self, action: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """
        返回调用者函数

        从被调用函数返回到调用点
        """
        if not hasattr(self, "call_stack") or not self.call_stack:
            return False, {"error": "No function call to return from"}

        # 弹出调用栈
        call_info = self.call_stack.pop()
        caller_node = call_info["caller_node"]

        self.current_node = caller_node
        self.visited_nodes.add(caller_node)

        logger.info(
            f"Step_Out: {call_info['called_function']} → {call_info['caller_function']}"
        )

        return True, {
            "moved_to": caller_node,
            "from_function": call_info["called_function"],
            "to_function": call_info["caller_function"],
            "call_stack_depth": len(self.call_stack),
        }

    def _verdict(self, action: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
        """输出最终判断"""
        verdict = action.get("verdict", {})
        return True, {"verdict": verdict}

    def _find_entry_points(self) -> List[int]:
        """查找所有入口节点"""
        entry_points = []
        for node_id, data in self.graph.nodes(data=True):
            node_type = data.get("node_type", "")
            if "ENTRY" in node_type.upper():
                entry_points.append(node_id)
        return entry_points

    def get_statistics(self) -> Dict[str, Any]:
        """获取环境统计信息"""
        return {
            "total_nodes": self.graph.number_of_nodes(),
            "total_edges": self.graph.number_of_edges(),
            "visited_nodes": len(self.visited_nodes),
            "coverage": len(self.visited_nodes) / max(self.graph.number_of_nodes(), 1),
            "step_count": self.step_count,
            "history_length": len(self.history),
        }


if __name__ == "__main__":
    # 测试代码
    print("=== 图遍历环境测试 ===\n")

    # 创建一个简单的测试图
    test_graph = nx.MultiDiGraph()

    # 添加节点
    test_graph.add_node(
        0, node_type="ENTRYPOINT", raw_code="function withdraw()", canon_code="FUNC_0()"
    )
    test_graph.add_node(
        1,
        node_type="EXPRESSION",
        raw_code="uint amount = balance[msg.sender]",
        canon_code="uint LOCAL_VAR_0 = STATE_VAR_0[msg.sender]",
        variables_read=["balance"],
        variables_written=["amount"],
    )
    test_graph.add_node(
        2,
        node_type="EXPRESSION",
        raw_code='msg.sender.call{value: amount}("")',
        canon_code='msg.sender.call{value: LOCAL_VAR_0}("")',
        has_external_call=True,
        has_ether_transfer=True,
    )

    # 添加CFG边
    test_graph.add_edge(0, 1, edge_type="CFG", direction="forward")
    test_graph.add_edge(1, 2, edge_type="CFG", direction="forward")

    # 添加DFG边
    test_graph.add_edge(1, 2, edge_type="DFG", direction="forward", variable="amount")

    # 创建环境
    env = GraphEnv(test_graph, k_hop=2)

    # 重置环境
    obs = env.reset(start_node=0)
    print(f"初始观察:")
    print(f"  当前节点: {obs['current_node']['id']}")
    print(f"  代码: {obs['current_node']['raw_code']}")
    print(f"  邻居数量: {len(obs['neighbors'])}\n")

    # 执行动作
    action = {"type": "Move_Forward"}
    obs, done, info = env.step(action)
    print(f"执行 Move_Forward:")
    print(f"  新节点: {obs['current_node']['id']}")
    print(f"  代码: {obs['current_node']['raw_code']}")
    print(f"  完成: {done}\n")

    # 统计信息
    stats = env.get_statistics()
    print("环境统计:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
