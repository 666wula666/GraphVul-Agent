"""
Slither解析器模块 - 真实Slither API集成

功能：
1. 使用Slither解析Solidity源代码
2. 构建NetworkX MultiDiGraph表示的CPG（Code Property Graph）
3. 提取CFG（控制流图）和DFG（数据流图）边
4. 为每个节点存储原始代码和元数据

作者：GraphLog-Agent Team
日期：2025
"""

import networkx as nx
from slither import Slither
from slither.core.declarations import Function, Contract
from slither.core.cfg.node import Node, NodeType
from slither.slithir.operations import (
    HighLevelCall,
    LowLevelCall,
    Transfer,
    Send,
    InternalCall,
    LibraryCall,
    NewContract,
    Assignment,
    Binary,
    Index,
    Member,
    Return,
    Condition,
)
from typing import Dict, List, Set, Tuple, Any, Optional
import logging

# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SlitherParser:
    """
    Slither解析器 - 构建双视图CPG（CFG + DFG）

    核心功能：
    1. 解析Solidity合约生成Slither对象
    2. 遍历所有函数和节点构建图
    3. 添加控制流边（CFG）
    4. 推断数据流边（DFG）
    5. 存储节点的原始代码和IR操作
    """

    def __init__(self, solidity_file: str, solc_version: Optional[str] = None):
        """
        初始化Slither解析器

        参数：
            solidity_file: Solidity源文件路径
            solc_version: 指定的solc版本（可选）
        """
        self.solidity_file = solidity_file
        self.solc_version = solc_version
        self.slither = None
        self.graph = nx.MultiDiGraph()  # 使用MultiDiGraph支持多条边
        self.node_id_map = {}  # Slither节点 -> 图节点ID的映射
        self.next_node_id = 0

        # 解析合约
        self._parse_contract()

    def _parse_contract(self):
        """使用Slither解析合约"""
        try:
            logger.info(f"正在解析合约: {self.solidity_file}")

            # 构建Slither参数
            slither_args = {}
            if self.solc_version:
                slither_args["solc"] = self.solc_version

            self.slither = Slither(self.solidity_file, **slither_args)
            logger.info(f"成功解析合约，发现 {len(self.slither.contracts)} 个合约")

        except Exception as e:
            logger.error(f"解析合约失败: {e}")
            raise

    def build_graph(self, target_contract: Optional[str] = None) -> nx.MultiDiGraph:
        """
        构建完整的CPG图

        参数：
            target_contract: 目标合约名称（可选，默认处理所有合约）

        返回：
            NetworkX MultiDiGraph对象
        """
        contracts = self.slither.contracts

        # 如果指定了目标合约，只处理该合约
        if target_contract:
            contracts = [c for c in contracts if c.name == target_contract]
            if not contracts:
                raise ValueError(f"未找到合约: {target_contract}")

        # 遍历所有合约
        for contract in contracts:
            if contract.is_library:
                logger.info(f"跳过库合约: {contract.name}")
                continue

            logger.info(f"处理合约: {contract.name}")
            self._process_contract(contract)

        logger.info(
            f"图构建完成: {self.graph.number_of_nodes()} 个节点, "
            f"{self.graph.number_of_edges()} 条边"
        )

        return self.graph

    def _process_contract(self, contract: Contract):
        """
        处理单个合约，提取所有函数的CFG和DFG

        参数：
            contract: Slither Contract对象
        """
        # 遍历合约中的所有函数
        for function in contract.functions:
            # 跳过构造函数和被遮蔽的函数
            if function.is_constructor or function.is_shadowed:
                continue

            logger.debug(f"  处理函数: {function.name}")
            self._process_function(contract, function)

    def _process_function(self, contract: Contract, function: Function):
        """
        处理单个函数，构建其CFG和DFG

        参数：
            contract: 所属合约
            function: Slither Function对象
        """
        nodes = function.nodes
        if not nodes:
            return

        # 第一步：添加所有节点
        for node in nodes:
            self._add_node(contract, function, node)

        # 第二步：添加CFG边
        for node in nodes:
            self._add_cfg_edges(node)

        # 第三步：添加DFG边
        self._add_dfg_edges(nodes)

    def _add_node(self, contract: Contract, function: Function, node: Node):
        """
        添加节点到图中

        参数：
            contract: 所属合约
            function: 所属函数
            node: Slither CFG节点
        """
        # 生成唯一节点ID
        node_id = self.next_node_id
        self.next_node_id += 1
        self.node_id_map[node] = node_id

        # 检查是否在unchecked块内
        # 方法1: 检查节点自身的源代码
        in_unchecked = False
        if node.source_mapping and node.source_mapping.content:
            in_unchecked = "unchecked" in node.source_mapping.content.lower()

        # 方法2: 如果节点没有unchecked,检查整个函数的源代码
        if (
            not in_unchecked
            and function.source_mapping
            and function.source_mapping.content
        ):
            func_source = function.source_mapping.content
            # 检查函数是否包含unchecked块
            if "unchecked" in func_source.lower():
                # 进一步检查:这个节点的代码是否在unchecked块内
                # 简单启发式:如果函数有unchecked且节点有算术运算,则认为在unchecked内
                node_expr = str(node.expression) if node.expression else ""
                if any(
                    op in node_expr
                    for op in ["+=", "-=", "*=", "/=", "+", "-", "*", "/"]
                ):
                    in_unchecked = True

        # 提取语义信息(用于业务意图判断)
        semantics = self._extract_semantics(node, function)

        # 提取结构信息(用于拓扑匹配)
        structure_type = self._classify_structure(node)

        # 双视图节点表示 (DV-CPG核心)
        node_data = {
            "slither_node": node,
            "contract": contract.name,
            "function": function.name,
            "function_signature": function.signature_str,
            "node_type": str(node.type),
            # === 原始语义视图 (Raw View) ===
            "raw_view": {
                "code": str(node.expression) if node.expression else "",
                "semantics": semantics,
                "identifiers": {
                    "variables_read": [str(v) for v in node.variables_read],
                    "variables_written": [str(v) for v in node.variables_written],
                    "state_vars_read": [str(v) for v in node.state_variables_read],
                    "state_vars_written": [
                        str(v) for v in node.state_variables_written
                    ],
                },
                "source_mapping": (
                    str(node.source_mapping) if node.source_mapping else ""
                ),
            },
            # === 规范化结构视图 (Canonical View) ===
            "canonical_view": {
                "code": "",  # 由canonicalizer填充
                "structure": structure_type,
                "slot_mapping": {},  # 由canonicalizer填充
                "pattern": self._extract_pattern(node),
            },
            # === 元数据 ===
            "metadata": {
                "solidity_version": str(contract.compilation_unit.solc_version),
                "in_unchecked_block": in_unchecked,
                "ir_operations": [self._serialize_ir(ir) for ir in node.irs],
            },
            # === 敏感操作标记 ===
            "flags": {
                "has_external_call": self._has_external_call(node),
                "has_state_change": len(node.state_variables_written) > 0,
                "has_ether_transfer": self._has_ether_transfer(node),
                "is_sensitive_op": self._is_sensitive_operation(node, function),
            },
            # 兼容旧格式
            "raw_code": str(node.expression) if node.expression else "",
            "canon_code": "",
            "variables_read": [str(v) for v in node.variables_read],
            "variables_written": [str(v) for v in node.variables_written],
            "state_variables_read": [str(v) for v in node.state_variables_read],
            "state_variables_written": [str(v) for v in node.state_variables_written],
            "ir_operations": [self._serialize_ir(ir) for ir in node.irs],
            "has_external_call": self._has_external_call(node),
            "has_state_change": len(node.state_variables_written) > 0,
            "has_ether_transfer": self._has_ether_transfer(node),
            "solidity_version": str(contract.compilation_unit.solc_version),
            "in_unchecked_block": in_unchecked,
        }

        # 添加节点到图
        self.graph.add_node(node_id, **node_data)

    def _serialize_ir(self, ir) -> Dict[str, Any]:
        """
        序列化SlithIR操作为字典格式

        参数：
            ir: SlithIR操作对象

        返回：
            包含IR信息的字典
        """
        ir_data = {"type": type(ir).__name__, "str": str(ir)}

        # 根据不同的IR类型提取特定信息
        if isinstance(ir, (HighLevelCall, LowLevelCall)):
            ir_data["call_type"] = "external"
            ir_data["function_name"] = (
                str(ir.function_name) if hasattr(ir, "function_name") else ""
            )
        elif isinstance(ir, InternalCall):
            ir_data["call_type"] = "internal"
            ir_data["function_name"] = str(ir.function.name) if ir.function else ""
        elif isinstance(ir, (Transfer, Send)):
            ir_data["is_ether_transfer"] = True
        elif isinstance(ir, Assignment):
            ir_data["lvalue"] = str(ir.lvalue)
            ir_data["rvalue"] = str(ir.rvalue)

        return ir_data

    def _has_external_call(self, node: Node) -> bool:
        """检查节点是否包含外部调用"""
        for ir in node.irs:
            if isinstance(ir, (HighLevelCall, LowLevelCall)):
                return True
        return False

    def _has_ether_transfer(self, node: Node) -> bool:
        """检查节点是否包含以太币转账"""
        for ir in node.irs:
            if isinstance(ir, (Transfer, Send)):
                return True
            # 检查call.value模式
            if isinstance(ir, LowLevelCall):
                return True
        return False

    def _extract_semantics(self, node: Node, function) -> str:
        """提取节点的语义标签(用于Raw View)"""
        for ir in node.irs:
            if isinstance(ir, (HighLevelCall, LowLevelCall)):
                return "外部调用"
            if isinstance(ir, (Transfer, Send)):
                return "以太币转账"
            if isinstance(ir, InternalCall):
                return f"内部调用: {ir.function.name if ir.function else 'unknown'}"

        if node.state_variables_written:
            var_names = [str(v) for v in node.state_variables_written]
            if any("balance" in v.lower() for v in var_names):
                return "用户余额变更"
            if any("owner" in v.lower() for v in var_names):
                return "所有权变更"
            return f"状态变量写入: {', '.join(var_names)}"

        if function.name in ["withdraw", "claim", "redeem"]:
            return "提款操作"
        if function.name in ["transferOwnership", "setOwner"]:
            return "权限变更"

        return "普通操作"

    def _classify_structure(self, node: Node) -> str:
        """分类节点的结构类型(用于Canonical View)"""
        for ir in node.irs:
            if isinstance(ir, (HighLevelCall, LowLevelCall)):
                return "EXTERNAL_CALL"
            if isinstance(ir, (Transfer, Send)):
                return "ETHER_TRANSFER"
            if isinstance(ir, InternalCall):
                return "INTERNAL_CALL"

        if node.state_variables_written:
            return "STATE_UPDATE"
        if node.state_variables_read:
            return "STATE_READ"

        node_type = str(node.type)
        if "IF" in node_type:
            return "CONDITION"
        if "RETURN" in node_type:
            return "RETURN"
        if "ENTRY" in node_type:
            return "ENTRY"

        return "EXPRESSION"

    def _extract_pattern(self, node: Node) -> str:
        """提取IR级别的操作模式(用于Canonical View)"""
        patterns = []
        for ir in node.irs:
            ir_type = type(ir).__name__
            patterns.append(ir_type)
        return " → ".join(patterns) if patterns else "EMPTY"

    def _is_sensitive_operation(self, node: Node, function) -> bool:
        """判断是否为敏感操作"""
        if self._has_external_call(node) or self._has_ether_transfer(node):
            return True

        for var in node.state_variables_written:
            var_name = str(var).lower()
            if any(
                keyword in var_name
                for keyword in ["owner", "balance", "admin", "paused"]
            ):
                return True

        sensitive_funcs = [
            "withdraw",
            "claim",
            "transferownership",
            "setowner",
            "destroy",
            "selfdestruct",
            "delegatecall",
        ]
        if function.name.lower() in sensitive_funcs:
            return True

        return False

    def _add_cfg_edges(self, node: Node):
        """
        添加控制流边（CFG）

        参数：
            node: 源节点
        """
        if node not in self.node_id_map:
            return

        source_id = self.node_id_map[node]

        # 添加前向边（sons）
        for son in node.sons:
            if son in self.node_id_map:
                target_id = self.node_id_map[son]
                self.graph.add_edge(
                    source_id,
                    target_id,
                    edge_type="CFG",
                    direction="forward",
                    label="control_flow",
                )

        # 添加后向边（fathers）- 用于反向遍历
        for father in node.fathers:
            if father in self.node_id_map:
                source_father_id = self.node_id_map[father]
                self.graph.add_edge(
                    source_id,
                    source_father_id,
                    edge_type="CFG",
                    direction="backward",
                    label="control_flow_reverse",
                )

    def _add_dfg_edges(self, nodes: List[Node]):
        """
        添加数据流边（DFG）

        通过分析变量的读写关系推断数据流：
        如果节点A写入变量v，节点B读取变量v，则添加A->B的数据流边

        参数：
            nodes: 函数中的所有节点列表
        """
        # 构建变量写入映射：变量名 -> 写入该变量的节点列表
        var_writers = {}

        for node in nodes:
            if node not in self.node_id_map:
                continue

            # 记录所有写入的变量
            written_vars = set()
            written_vars.update(str(v) for v in node.variables_written)
            written_vars.update(str(v) for v in node.state_variables_written)

            for var in written_vars:
                if var not in var_writers:
                    var_writers[var] = []
                var_writers[var].append(node)

        # 为每个读取变量的节点添加数据流边
        for node in nodes:
            if node not in self.node_id_map:
                continue

            target_id = self.node_id_map[node]

            # 获取所有读取的变量
            read_vars = set()
            read_vars.update(str(v) for v in node.variables_read)
            read_vars.update(str(v) for v in node.state_variables_read)

            # 对每个读取的变量，找到写入它的节点
            for var in read_vars:
                if var in var_writers:
                    for writer_node in var_writers[var]:
                        if writer_node == node:
                            continue  # 跳过自环

                        source_id = self.node_id_map[writer_node]

                        # 添加数据流边
                        self.graph.add_edge(
                            source_id,
                            target_id,
                            edge_type="DFG",
                            direction="forward",
                            label="data_flow",
                            variable=var,
                        )

    def get_entry_points(self) -> List[int]:
        """
        获取所有函数的入口节点ID

        返回：
            入口节点ID列表
        """
        entry_points = []

        for node_id, data in self.graph.nodes(data=True):
            node = data.get("slither_node")
            if node and node.type == NodeType.ENTRYPOINT:
                entry_points.append(node_id)

        return entry_points

    def get_function_nodes(self, function_name: str) -> List[int]:
        """
        获取指定函数的所有节点ID

        参数：
            function_name: 函数名称

        返回：
            节点ID列表
        """
        nodes = []

        for node_id, data in self.graph.nodes(data=True):
            if data.get("function") == function_name:
                nodes.append(node_id)

        return nodes

    def export_graph_info(self) -> Dict[str, Any]:
        """
        导出图的统计信息

        返回：
            包含图统计信息的字典
        """
        cfg_edges = sum(
            1 for _, _, d in self.graph.edges(data=True) if d.get("edge_type") == "CFG"
        )
        dfg_edges = sum(
            1 for _, _, d in self.graph.edges(data=True) if d.get("edge_type") == "DFG"
        )

        return {
            "total_nodes": self.graph.number_of_nodes(),
            "total_edges": self.graph.number_of_edges(),
            "cfg_edges": cfg_edges,
            "dfg_edges": dfg_edges,
            "contracts": len(self.slither.contracts),
            "entry_points": len(self.get_entry_points()),
        }


if __name__ == "__main__":
    # 测试代码
    import sys

    if len(sys.argv) < 2:
        print("用法: python slither_parser.py <solidity_file>")
        sys.exit(1)

    parser = SlitherParser(sys.argv[1])
    graph = parser.build_graph()

    info = parser.export_graph_info()
    print("\n=== 图构建统计 ===")
    for key, value in info.items():
        print(f"{key}: {value}")

    print(f"\n入口节点: {parser.get_entry_points()}")
