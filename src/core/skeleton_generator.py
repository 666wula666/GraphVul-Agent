"""
代码骨架生成器 - Global-Local Context Fusion 核心模块

核心思想:
不直接塞完整源代码,而是生成"代码骨架"(Contract Skeleton):
1. 保留所有状态变量定义 (全局状态)
2. 保留所有函数签名和修饰器 (功能概览)
3. 保留继承关系 (父合约信息)
4. 折叠未被Agent访问的函数实现体 (用 { ... } 代替)

优势:
1. 保留全局视野: LLM知道有哪些修饰器、状态变量
2. 消除局部噪声: 不会被SafeMath等无关代码干扰
3. 上下文可控: 将5000行压缩到500行骨架 + 50行切片

学术价值:
这是"全局-局部融合注意力"(Global-Local Fusion)机制的核心实现,
是GraphLog-Agent相比PropertyGPT等RAG方法的关键创新点。

作者: GraphLog-Agent Team
日期: 2025-12-25
"""

import networkx as nx
from slither import Slither
from slither.core.declarations import Contract, Function
from typing import Dict, List, Set, Any, Optional
import logging

logger = logging.getLogger(__name__)


class SkeletonGenerator:
    """
    代码骨架生成器

    功能:
    1. 从Slither对象提取合约结构
    2. 根据Agent访问的节点判断哪些函数需要保留完整实现
    3. 生成压缩的代码骨架
    """

    def __init__(self):
        """初始化骨架生成器"""
        self.stats = {
            "total_functions": 0,
            "visited_functions": 0,
            "folded_functions": 0,
            "original_lines": 0,
            "skeleton_lines": 0,
            "compression_ratio": 0.0,
        }

    def generate_skeleton(
        self,
        slither_obj: Slither,
        graph: nx.MultiDiGraph,
        visited_nodes: Set[int] = None,
        target_contract: str = None,
    ) -> str:
        """
        生成代码骨架

        参数:
            slither_obj: Slither解析对象
            graph: CPG图 (用于提取访问信息)
            visited_nodes: Agent访问过的节点ID集合 (可选)
            target_contract: 目标合约名称 (可选)

        返回:
            代码骨架字符串
        """
        logger.info("=" * 80)
        logger.info("开始生成代码骨架 (Global-Local Fusion)")
        logger.info("=" * 80)

        if visited_nodes is None:
            visited_nodes = set()

        # 提取访问过的函数
        visited_functions = self._extract_visited_functions(graph, visited_nodes)
        logger.info(f"Agent访问的函数: {visited_functions}")

        # 选择目标合约
        contracts = slither_obj.contracts
        if target_contract:
            # 精确匹配
            contracts = [c for c in contracts if c.name == target_contract]

            # 如果精确匹配失败,尝试大小写不敏感匹配
            if not contracts:
                contracts = [
                    c
                    for c in slither_obj.contracts
                    if c.name.lower() == target_contract.lower()
                ]

            # 如果仍然失败,使用所有合约
            if not contracts:
                logger.warning(f"未找到目标合约: {target_contract}, 使用所有合约")
                contracts = slither_obj.contracts
            else:
                logger.info(f"找到目标合约: {contracts[0].name}")

        # 过滤掉库合约
        contracts = [c for c in contracts if not c.is_library]

        if not contracts:
            logger.warning("未找到有效合约")
            return ""

        # 生成每个合约的骨架
        skeleton_parts = []
        for contract in contracts:
            logger.info(f"\n处理合约: {contract.name}")
            contract_skeleton = self._generate_contract_skeleton(
                contract, visited_functions
            )
            skeleton_parts.append(contract_skeleton)

        skeleton = "\n\n".join(skeleton_parts)

        # 统计信息
        self.stats["skeleton_lines"] = len(skeleton.split("\n"))
        if self.stats["original_lines"] > 0:
            self.stats["compression_ratio"] = (
                1 - self.stats["skeleton_lines"] / self.stats["original_lines"]
            ) * 100

        logger.info("\n" + "=" * 80)
        logger.info("骨架生成完成")
        logger.info("=" * 80)
        logger.info(f"总函数数: {self.stats['total_functions']}")
        logger.info(f"保留完整实现: {self.stats['visited_functions']}")
        logger.info(f"折叠函数体: {self.stats['folded_functions']}")
        logger.info(f"原始代码行数: {self.stats['original_lines']}")
        logger.info(f"骨架代码行数: {self.stats['skeleton_lines']}")
        logger.info(f"压缩率: {self.stats['compression_ratio']:.1f}%")
        logger.info("=" * 80)

        return skeleton

    def _extract_visited_functions(
        self, graph: nx.MultiDiGraph, visited_nodes: Set[int]
    ) -> Set[str]:
        """
        从访问的节点中提取函数名

        参数:
            graph: CPG图
            visited_nodes: 访问的节点ID集合

        返回:
            访问的函数名集合
        """
        visited_functions = set()

        for node_id in visited_nodes:
            if node_id in graph.nodes:
                node_data = graph.nodes[node_id]
                func_name = node_data.get("function")
                if func_name:
                    visited_functions.add(func_name)

        # 如果没有访问记录,默认保留所有敏感函数
        if not visited_functions:
            logger.info("未检测到访问记录,将保留所有敏感函数的完整实现")
            for node_id, data in graph.nodes(data=True):
                flags = data.get("flags", {})
                if (
                    flags.get("is_sensitive_op")
                    or flags.get("has_external_call")
                    or flags.get("has_ether_transfer")
                ):
                    func_name = data.get("function")
                    if func_name:
                        visited_functions.add(func_name)

        return visited_functions

    def _generate_contract_skeleton(
        self, contract: Contract, visited_functions: Set[str]
    ) -> str:
        """
        生成单个合约的骨架

        参数:
            contract: Slither Contract对象
            visited_functions: 需要保留完整实现的函数名集合

        返回:
            合约骨架字符串
        """
        lines = []

        # 1. 合约声明和继承关系
        inheritance = ""
        if contract.inheritance:
            parent_names = [p.name for p in contract.inheritance]
            inheritance = f" is {', '.join(parent_names)}"

        lines.append(f"contract {contract.name}{inheritance} {{")
        lines.append("")

        # 2. 状态变量 (全部保留)
        if contract.state_variables_ordered:
            lines.append("    // ========== 状态变量 ==========")
            for var in contract.state_variables_ordered:
                var_source = self._get_source_code(var)
                if var_source:
                    lines.append(f"    {var_source}")
            lines.append("")

        # 3. 修饰器 (全部保留)
        if contract.modifiers:
            lines.append("    // ========== 修饰器 ==========")
            for modifier in contract.modifiers:
                modifier_source = self._get_source_code(modifier)
                if modifier_source:
                    lines.append(f"    {modifier_source}")
            lines.append("")

        # 4. 函数
        lines.append("    // ========== 函数 ==========")

        for function in contract.functions:
            if function.is_constructor or function.is_shadowed:
                continue

            self.stats["total_functions"] += 1

            # 判断是否需要保留完整实现
            if function.name in visited_functions:
                # 保留完整实现
                func_source = self._get_source_code(function)
                if func_source:
                    lines.append(f"    {func_source}")
                    self.stats["visited_functions"] += 1
            else:
                # 折叠函数体
                func_signature = self._generate_function_signature(function)
                lines.append(f"    {func_signature} {{ ... }}")
                self.stats["folded_functions"] += 1

            lines.append("")

        lines.append("}")

        return "\n".join(lines)

    def _get_source_code(self, element) -> str:
        """
        获取Slither元素的源代码

        参数:
            element: Slither元素 (Function, Variable, Modifier等)

        返回:
            源代码字符串
        """
        try:
            if hasattr(element, "source_mapping") and element.source_mapping:
                source = element.source_mapping.content
                if source:
                    # 清理多余的空白行
                    lines = source.strip().split("\n")
                    # 移除缩进
                    min_indent = (
                        min(
                            len(line) - len(line.lstrip())
                            for line in lines
                            if line.strip()
                        )
                        if lines
                        else 0
                    )
                    cleaned_lines = [
                        line[min_indent:] if len(line) > min_indent else line
                        for line in lines
                    ]
                    return "\n".join(cleaned_lines)
        except Exception as e:
            logger.debug(f"获取源代码失败: {e}")

        return ""

    def _generate_function_signature(self, function: Function) -> str:
        """
        生成函数签名 (不含函数体)

        参数:
            function: Slither Function对象

        返回:
            函数签名字符串
        """
        # 函数名
        signature = f"function {function.name}"

        # 参数
        params = []
        for param in function.parameters:
            param_str = f"{param.type} {param.name}"
            params.append(param_str)
        signature += f"({', '.join(params)})"

        # 可见性
        if function.visibility:
            signature += f" {function.visibility}"

        # 状态可变性
        if function.view:
            signature += " view"
        elif function.pure:
            signature += " pure"
        elif function.payable:
            signature += " payable"

        # 修饰器
        if function.modifiers:
            for modifier in function.modifiers:
                signature += f" {modifier.name}"

        # 返回值
        if function.returns:
            returns = []
            for ret in function.returns:
                returns.append(str(ret.type))
            signature += f" returns ({', '.join(returns)})"

        return signature

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取统计信息

        返回:
            统计信息字典
        """
        return self.stats.copy()


def test_skeleton_generator():
    """测试骨架生成器"""
    from src.core.slither_parser import SlitherParser

    # 测试合约路径
    test_contract = "data/smartbugs-curated/reentrancy/simple_dao.sol"

    print("=" * 80)
    print("测试代码骨架生成器")
    print("=" * 80)

    # 1. 解析合约
    print("\n步骤1: 解析合约...")
    parser = SlitherParser(test_contract)
    graph = parser.build_graph()
    print(f"  ✓ 图节点数: {graph.number_of_nodes()}")

    # 2. 模拟Agent访问 (假设访问了withdraw函数)
    visited_nodes = set()
    for node_id, data in graph.nodes(data=True):
        if data.get("function") == "withdraw":
            visited_nodes.add(node_id)
    print(f"  ✓ 模拟访问节点数: {len(visited_nodes)}")

    # 3. 生成骨架
    print("\n步骤2: 生成代码骨架...")
    generator = SkeletonGenerator()
    skeleton = generator.generate_skeleton(parser.slither, graph, visited_nodes)

    # 4. 显示结果
    print("\n步骤3: 骨架内容:")
    print("-" * 80)
    print(skeleton)
    print("-" * 80)

    # 5. 统计信息
    stats = generator.get_statistics()
    print("\n统计信息:")
    for key, value in stats.items():
        print(f"  {key}: {value}")


if __name__ == "__main__":
    test_skeleton_generator()
