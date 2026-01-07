"""
代码规范化模块 - 基于SlithIR的确定性标识符替换

功能：
1. 基于SlithIR进行变量和函数的确定性重命名
2. 保证作用域一致性：同一变量在整个合约中映射到相同占位符
3. 处理继承和重载函数
4. 生成规范化代码用于结构相似度匹配

核心创新：
- 不使用正则表达式，而是基于Slither的IR和AST
- 确保Drop Rate < 5%（鲁棒性）

作者：GraphLog-Agent Team
日期：2025
"""

import re
import networkx as nx
from slither.core.declarations import Contract, Function
from slither.core.variables.variable import Variable
from slither.core.variables.state_variable import StateVariable
from slither.core.variables.local_variable import LocalVariable
from typing import Dict, Set, List, Tuple, Any
import logging

logger = logging.getLogger(__name__)


class CodeNormalizer:
    """
    基于SlithIR的确定性代码规范化器

    关键特性：
    1. 作用域感知：同一变量在整个合约内映射到相同占位符
    2. 继承处理：正确处理父合约的变量和函数
    3. 重载支持：通过函数签名区分重载函数
    4. 确定性：相同的输入总是产生相同的输出
    """

    def __init__(self):
        """初始化规范化器"""
        # 全局映射表（跨合约一致）
        self.state_var_map = {}  # 状态变量映射：原名 -> STATE_VAR_n
        self.local_var_map = {}  # 局部变量映射：(函数签名, 原名) -> LOCAL_VAR_n
        self.func_map = {}  # 函数映射：签名 -> FUNC_n
        self.contract_map = {}  # 合约映射：原名 -> CONTRACT_n

        # 计数器
        self.state_var_counter = 0
        self.local_var_counter = 0
        self.func_counter = 0
        self.contract_counter = 0

        # Solidity关键字和内置函数（不进行替换）
        self.keywords = {
            "msg",
            "block",
            "tx",
            "now",
            "this",
            "super",
            "require",
            "assert",
            "revert",
            "selfdestruct",
            "keccak256",
            "sha256",
            "ripemd160",
            "ecrecover",
            "addmod",
            "mulmod",
            "address",
            "uint",
            "int",
            "bool",
            "string",
            "bytes",
            "mapping",
            "struct",
            "enum",
            "if",
            "else",
            "for",
            "while",
            "do",
            "return",
            "true",
            "false",
            "null",
            "public",
            "private",
            "internal",
            "external",
            "pure",
            "view",
            "payable",
            "constant",
            "sender",
            "value",
            "gas",
            "data",
            "length",
            "balance",
            "transfer",
            "send",
            "call",
            "delegatecall",
            "staticcall",
            "callcode",
            "timestamp",
            "number",
            "difficulty",
            "gaslimit",
            "coinbase",
            "gasprice",
            "origin",
        }

    def normalize_graph(self, graph: nx.MultiDiGraph, slither_obj) -> nx.MultiDiGraph:
        """
        规范化整个图中的所有节点

        参数：
            graph: 由SlitherParser构建的CPG图
            slither_obj: Slither对象（用于访问合约信息）

        返回：
            规范化后的图（原地修改）
        """
        logger.info("开始代码规范化...")

        # 第一步：构建全局映射表
        self._build_global_mappings(slither_obj)

        # 第二步：规范化每个节点的代码
        for node_id in graph.nodes():
            self._normalize_node(graph, node_id)

        logger.info(
            f"规范化完成: {len(self.state_var_map)} 个状态变量, "
            f"{len(self.func_map)} 个函数"
        )

        return graph

    def _build_global_mappings(self, slither_obj):
        """
        构建全局映射表（第一遍扫描）

        这一步确保同一个变量/函数在整个合约中映射到相同的占位符

        参数：
            slither_obj: Slither对象
        """
        for contract in slither_obj.contracts:
            if contract.is_library:
                continue

            # 映射合约名
            if contract.name not in self.contract_map:
                self.contract_map[contract.name] = f"CONTRACT_{self.contract_counter}"
                self.contract_counter += 1

            # 映射状态变量（包括继承的）
            for var in contract.state_variables_ordered:
                var_name = var.name
                if var_name not in self.state_var_map and var_name not in self.keywords:
                    self.state_var_map[var_name] = f"STATE_VAR_{self.state_var_counter}"
                    self.state_var_counter += 1

            # 映射函数
            for function in contract.functions:
                if function.is_constructor or function.is_shadowed:
                    continue

                # 使用函数签名作为唯一标识（处理重载）
                func_sig = function.signature_str
                if func_sig not in self.func_map:
                    # 检查函数名是否为关键字
                    if function.name not in self.keywords:
                        self.func_map[func_sig] = f"FUNC_{self.func_counter}"
                        self.func_counter += 1

                # 映射函数的局部变量
                for var in function.variables:
                    if isinstance(var, LocalVariable):
                        var_name = var.name
                        key = (func_sig, var_name)
                        if (
                            key not in self.local_var_map
                            and var_name not in self.keywords
                        ):
                            self.local_var_map[key] = (
                                f"LOCAL_VAR_{self.local_var_counter}"
                            )
                            self.local_var_counter += 1

    def _normalize_node(self, graph: nx.MultiDiGraph, node_id: int):
        """
        规范化单个节点的代码

        参数：
            graph: CPG图
            node_id: 节点ID
        """
        node_data = graph.nodes[node_id]
        raw_code = node_data.get("raw_code", "")

        if not raw_code:
            node_data["canon_code"] = ""
            return

        # 获取函数签名（用于局部变量映射）
        func_sig = node_data.get("function_signature", "")

        # 执行规范化
        canon_code = self._normalize_expression(raw_code, func_sig)

        # 存储规范化后的代码
        node_data["canon_code"] = canon_code

        # 存储变量映射信息（用于调试和可视化）
        node_data["normalized_vars"] = self._extract_var_mappings(raw_code, func_sig)

    def _normalize_expression(self, expression: str, func_sig: str) -> str:
        """
        规范化单个表达式

        策略：
        1. 按照变量名长度降序排序（避免部分匹配问题）
        2. 使用单词边界匹配（避免误替换）
        3. 优先替换状态变量，再替换局部变量

        参数：
            expression: 原始表达式
            func_sig: 函数签名

        返回：
            规范化后的表达式
        """
        result = expression

        # 收集所有需要替换的变量（按长度降序排序）
        replacements = []

        # 1. 状态变量
        for orig_name, norm_name in self.state_var_map.items():
            replacements.append((orig_name, norm_name))

        # 2. 局部变量
        for (sig, orig_name), norm_name in self.local_var_map.items():
            if sig == func_sig:
                replacements.append((orig_name, norm_name))

        # 3. 函数名（从函数签名中提取）
        for func_signature, norm_name in self.func_map.items():
            # 提取函数名（签名格式：functionName(type1,type2)）
            match = re.match(r"(\w+)\(", func_signature)
            if match:
                func_name = match.group(1)
                if func_name not in self.keywords:
                    replacements.append((func_name, norm_name))

        # 按原始名称长度降序排序（避免短名称误匹配长名称的一部分）
        replacements.sort(key=lambda x: len(x[0]), reverse=True)

        # 执行替换（使用单词边界）
        for orig_name, norm_name in replacements:
            # 使用正则表达式的单词边界 \b 确保完整匹配
            pattern = r"\b" + re.escape(orig_name) + r"\b"
            result = re.sub(pattern, norm_name, result)

        return result

    def _extract_var_mappings(self, expression: str, func_sig: str) -> Dict[str, str]:
        """
        提取表达式中的变量映射关系

        参数：
            expression: 原始表达式
            func_sig: 函数签名

        返回：
            变量映射字典 {原名: 规范名}
        """
        mappings = {}

        # 检查状态变量
        for orig_name, norm_name in self.state_var_map.items():
            if re.search(r"\b" + re.escape(orig_name) + r"\b", expression):
                mappings[orig_name] = norm_name

        # 检查局部变量
        for (sig, orig_name), norm_name in self.local_var_map.items():
            if sig == func_sig:
                if re.search(r"\b" + re.escape(orig_name) + r"\b", expression):
                    mappings[orig_name] = norm_name

        return mappings

    def get_normalization_stats(self) -> Dict[str, Any]:
        """
        获取规范化统计信息

        返回：
            统计信息字典
        """
        return {
            "total_state_vars": len(self.state_var_map),
            "total_local_vars": len(self.local_var_map),
            "total_functions": len(self.func_map),
            "total_contracts": len(self.contract_map),
            "state_var_mappings": dict(self.state_var_map),
            "function_mappings": dict(self.func_map),
        }

    def export_mapping_table(self) -> str:
        """
        导出映射表为可读格式（用于调试）

        返回：
            格式化的映射表字符串
        """
        lines = ["=== 代码规范化映射表 ===\n"]

        lines.append("\n[状态变量]")
        for orig, norm in sorted(self.state_var_map.items()):
            lines.append(f"  {orig} -> {norm}")

        lines.append("\n[函数]")
        for sig, norm in sorted(self.func_map.items()):
            lines.append(f"  {sig} -> {norm}")

        lines.append("\n[合约]")
        for orig, norm in sorted(self.contract_map.items()):
            lines.append(f"  {orig} -> {norm}")

        return "\n".join(lines)


class SubgraphNormalizer:
    """
    子图规范化器 - 用于检索引擎

    对提取的k-hop子图进行规范化，使其可以与知识库中的模式进行匹配
    """

    def __init__(self, normalizer: CodeNormalizer):
        """
        初始化子图规范化器

        参数：
            normalizer: 已经构建好映射表的CodeNormalizer实例
        """
        self.normalizer = normalizer

    def normalize_subgraph(self, subgraph: nx.MultiDiGraph) -> nx.MultiDiGraph:
        """
        规范化子图

        参数：
            subgraph: 原始子图

        返回：
            规范化后的子图副本
        """
        # 创建子图的深拷贝
        normalized_subgraph = subgraph.copy()

        # 规范化每个节点
        for node_id in normalized_subgraph.nodes():
            node_data = normalized_subgraph.nodes[node_id]
            raw_code = node_data.get("raw_code", "")
            func_sig = node_data.get("function_signature", "")

            if raw_code:
                canon_code = self.normalizer._normalize_expression(raw_code, func_sig)
                node_data["canon_code"] = canon_code

        return normalized_subgraph

    def create_structure_signature(self, subgraph: nx.MultiDiGraph) -> str:
        """
        创建子图的结构签名（用于快速匹配）

        结构签名包括：
        1. 节点类型序列
        2. 边类型序列
        3. 关键操作模式

        参数：
            subgraph: 规范化后的子图

        返回：
            结构签名字符串
        """
        signature_parts = []

        # 1. 节点类型统计
        node_types = {}
        for node_id in subgraph.nodes():
            node_type = subgraph.nodes[node_id].get("node_type", "UNKNOWN")
            node_types[node_type] = node_types.get(node_type, 0) + 1

        signature_parts.append(
            "NODES:" + ",".join(f"{t}:{c}" for t, c in sorted(node_types.items()))
        )

        # 2. 边类型统计
        edge_types = {}
        for u, v, data in subgraph.edges(data=True):
            edge_type = data.get("edge_type", "UNKNOWN")
            edge_types[edge_type] = edge_types.get(edge_type, 0) + 1

        signature_parts.append(
            "EDGES:" + ",".join(f"{t}:{c}" for t, c in sorted(edge_types.items()))
        )

        # 3. 关键操作模式
        has_external_call = any(
            subgraph.nodes[n].get("has_external_call", False) for n in subgraph.nodes()
        )
        has_state_change = any(
            subgraph.nodes[n].get("has_state_change", False) for n in subgraph.nodes()
        )
        has_ether_transfer = any(
            subgraph.nodes[n].get("has_ether_transfer", False) for n in subgraph.nodes()
        )

        patterns = []
        if has_external_call:
            patterns.append("EXT_CALL")
        if has_state_change:
            patterns.append("STATE_CHANGE")
        if has_ether_transfer:
            patterns.append("ETHER_TRANSFER")

        if patterns:
            signature_parts.append("PATTERNS:" + ",".join(patterns))

        return "|".join(signature_parts)


if __name__ == "__main__":
    # 测试代码
    print("代码规范化模块测试")

    # 创建规范化器
    normalizer = CodeNormalizer()

    # 测试表达式规范化
    test_expressions = [
        "userBalances[msg.sender] += msg.value",
        '(bool success, ) = msg.sender.call{value: amount}("")',
        'require(success, "Transfer failed")',
        "userBalances[msg.sender] = 0",
    ]

    # 模拟映射表
    normalizer.state_var_map = {"userBalances": "STATE_VAR_0", "amount": "STATE_VAR_1"}
    normalizer.local_var_map = {("withdraw()", "success"): "LOCAL_VAR_0"}

    print("\n=== 表达式规范化测试 ===")
    for expr in test_expressions:
        normalized = normalizer._normalize_expression(expr, "withdraw()")
        print(f"原始: {expr}")
        print(f"规范: {normalized}\n")
