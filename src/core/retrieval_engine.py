"""
检索引擎模块 - 基于WL哈希的子图相似度检索

功能：
1. 使用Weisfeiler-Lehman图哈希算法计算子图指纹
2. 在知识库中检索结构相似的历史漏洞案例
3. 实现类比推理：将当前代码模式与已知漏洞模式匹配
4. 返回CVE描述和修复建议

核心创新：
- 基于图同构的结构相似度匹配
- 极速检索（O(1)哈希查找）
- 支持模糊匹配和相似度排序

作者：GraphLog-Agent Team
日期：2025
"""

import networkx as nx
import json
import pickle
from typing import Dict, List, Tuple, Any, Optional
from collections import defaultdict
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


class SubgraphRetriever:
    """
    基于Weisfeiler-Lehman哈希的子图检索引擎

    核心功能：
    1. 计算规范化子图的WL哈希
    2. 在知识库中检索相似模式
    3. 返回匹配的CVE案例和修复建议
    """

    def __init__(self, knowledge_base_path: Optional[str] = None):
        """
        初始化检索引擎

        参数：
            knowledge_base_path: 知识库文件路径（JSON格式）
        """
        self.knowledge_base_path = knowledge_base_path
        self.knowledge_base = []  # CVE案例列表
        self.hash_index = defaultdict(list)  # WL哈希 -> CVE索引列表
        self.structure_index = defaultdict(list)  # 结构签名 -> CVE索引列表

        # 加载知识库
        if knowledge_base_path and Path(knowledge_base_path).exists():
            self.load_knowledge_base(knowledge_base_path)

    def load_knowledge_base(self, kb_path: str):
        """
        加载知识库

        参数：
            kb_path: 知识库JSON文件路径
        """
        try:
            logger.info(f"正在加载知识库: {kb_path}")

            with open(kb_path, "r", encoding="utf-8") as f:
                self.knowledge_base = json.load(f)

            logger.info(f"成功加载 {len(self.knowledge_base)} 个漏洞案例")

            # 构建索引
            self._build_indices()

        except Exception as e:
            logger.error(f"加载知识库失败: {e}")
            # 如果加载失败，使用空知识库
            self.knowledge_base = []

    def _build_indices(self):
        """构建哈希索引和结构索引"""
        logger.info("正在构建检索索引...")

        for idx, case in enumerate(self.knowledge_base):
            # WL哈希索引
            wl_hash = case.get("wl_hash", "")
            if wl_hash:
                self.hash_index[wl_hash].append(idx)

            # 结构签名索引
            structure_sig = case.get("structure_signature", "")
            if structure_sig:
                self.structure_index[structure_sig].append(idx)

        logger.info(
            f"索引构建完成: {len(self.hash_index)} 个唯一哈希, "
            f"{len(self.structure_index)} 个唯一结构"
        )

    def compute_wl_hash(self, subgraph: nx.MultiDiGraph, iterations: int = 3) -> str:
        """
        计算子图的Weisfeiler-Lehman哈希 (增强版)

        基于Canonical View的结构信息计算拓扑指纹,屏蔽变量名混淆

        算法:
        1. 初始化: 每个节点标签 = hash(canonical_view.structure)
        2. 迭代: 新标签 = hash(自身标签 + sorted(邻居标签))
        3. 返回: 图的整体哈希

        参数:
            subgraph: 规范化后的子图
            iterations: WL算法迭代次数

        返回:
            WL哈希字符串
        """
        try:
            # 创建一个简化的图用于哈希计算
            # 使用Canonical View的结构信息作为节点标签
            simple_graph = nx.Graph()

            for node_id in subgraph.nodes():
                node_data = subgraph.nodes[node_id]

                # 优先使用Canonical View的结构信息
                canonical_view = node_data.get("canonical_view", {})
                structure = canonical_view.get("structure", "")
                pattern = canonical_view.get("pattern", "")

                # 如果没有Canonical View,回退到旧格式
                if not structure:
                    structure = node_data.get("node_type", "")
                    pattern = node_data.get("canon_code", "")

                # 组合节点特征作为标签 (只使用结构信息,不包含具体变量名)
                # 替换Unicode字符为ASCII兼容字符,避免哈希计算失败
                pattern_ascii = pattern.replace("→", "->")
                label = f"{structure}|{pattern_ascii}"
                simple_graph.add_node(node_id, label=label)

            # 添加边 (保留拓扑结构)
            for u, v in subgraph.edges():
                simple_graph.add_edge(u, v)

            # 计算WL哈希
            wl_hash = nx.weisfeiler_lehman_graph_hash(
                simple_graph, node_attr="label", iterations=iterations
            )

            return wl_hash

        except Exception as e:
            logger.warning(f"计算WL哈希失败: {e}")
            return ""

    def compute_structure_signature(self, subgraph: nx.MultiDiGraph) -> str:
        """
        计算子图的结构签名（用于粗粒度匹配）

        结构签名包括：
        1. 节点类型分布
        2. 边类型分布
        3. 关键操作模式

        参数：
            subgraph: 子图

        返回：
            结构签名字符串
        """
        signature_parts = []

        # 1. 节点类型统计
        node_types = defaultdict(int)
        for node_id in subgraph.nodes():
            node_type = subgraph.nodes[node_id].get("node_type", "UNKNOWN")
            node_types[node_type] += 1

        signature_parts.append(
            "NODES:" + ",".join(f"{t}:{c}" for t, c in sorted(node_types.items()))
        )

        # 2. 边类型统计
        edge_types = defaultdict(int)
        for u, v, data in subgraph.edges(data=True):
            edge_type = data.get("edge_type", "UNKNOWN")
            edge_types[edge_type] += 1

        signature_parts.append(
            "EDGES:" + ",".join(f"{t}:{c}" for t, c in sorted(edge_types.items()))
        )

        # 3. 关键操作模式
        patterns = []
        for node_id in subgraph.nodes():
            node_data = subgraph.nodes[node_id]
            if node_data.get("has_external_call", False):
                patterns.append("EXT_CALL")
                break

        for node_id in subgraph.nodes():
            node_data = subgraph.nodes[node_id]
            if node_data.get("has_state_change", False):
                patterns.append("STATE_CHANGE")
                break

        for node_id in subgraph.nodes():
            node_data = subgraph.nodes[node_id]
            if node_data.get("has_ether_transfer", False):
                patterns.append("ETHER_TRANSFER")
                break

        if patterns:
            signature_parts.append("PATTERNS:" + ",".join(sorted(set(patterns))))

        return "|".join(signature_parts)

    def retrieve_similar(
        self,
        query_subgraph: nx.MultiDiGraph,
        top_k: int = 3,
        use_structure_fallback: bool = True,
    ) -> List[Dict[str, Any]]:
        """
        检索最相似的历史漏洞案例

        检索策略：
        1. 首先尝试精确WL哈希匹配
        2. 如果没有精确匹配，使用结构签名进行模糊匹配
        3. 返回top-k个最相似的案例

        参数：
            query_subgraph: 查询子图（已规范化）
            top_k: 返回的最大结果数
            use_structure_fallback: 是否使用结构签名作为后备

        返回：
            相似案例列表，每个案例包含：
            {
                'cve_id': 'CVE-2021-XXXX',
                'similarity': 0.95,
                'match_type': 'exact' | 'structural',
                'description': '...',
                'vulnerable_pattern': '...',
                'fix_suggestion': '...'
            }
        """
        if not self.knowledge_base:
            logger.warning("知识库为空，无法检索")
            return []

        results = []

        # 计算查询子图的哈希和签名
        query_wl_hash = self.compute_wl_hash(query_subgraph)
        query_structure = self.compute_structure_signature(query_subgraph)

        # 策略1：精确WL哈希匹配
        if query_wl_hash and query_wl_hash in self.hash_index:
            logger.info(
                f"找到精确WL哈希匹配: {len(self.hash_index[query_wl_hash])} 个案例"
            )

            for idx in self.hash_index[query_wl_hash]:
                case = self.knowledge_base[idx]
                results.append(
                    {
                        "cve_id": case.get("cve_id", "UNKNOWN"),
                        "similarity": 1.0,  # 精确匹配
                        "match_type": "exact",
                        "description": case.get("description", ""),
                        "vulnerable_pattern": case.get("vulnerable_pattern", ""),
                        "fix_suggestion": case.get("fix_suggestion", ""),
                        "vulnerability_type": case.get("vulnerability_type", ""),
                        "severity": case.get("severity", "MEDIUM"),
                    }
                )

        # 策略2：结构签名模糊匹配
        if len(results) < top_k and use_structure_fallback and query_structure:
            logger.info("使用结构签名进行模糊匹配...")

            if query_structure in self.structure_index:
                for idx in self.structure_index[query_structure]:
                    # 避免重复
                    if any(
                        r.get("cve_id") == self.knowledge_base[idx].get("cve_id")
                        for r in results
                    ):
                        continue

                    case = self.knowledge_base[idx]
                    # 结构匹配的相似度设为0.8
                    results.append(
                        {
                            "cve_id": case.get("cve_id", "UNKNOWN"),
                            "similarity": 0.8,
                            "match_type": "structural",
                            "description": case.get("description", ""),
                            "vulnerable_pattern": case.get("vulnerable_pattern", ""),
                            "fix_suggestion": case.get("fix_suggestion", ""),
                            "vulnerability_type": case.get("vulnerability_type", ""),
                            "severity": case.get("severity", "MEDIUM"),
                        }
                    )

        # 按相似度排序并返回top-k
        results.sort(key=lambda x: x["similarity"], reverse=True)
        return results[:top_k]

    def add_to_knowledge_base(self, cve_case: Dict[str, Any]):
        """
        添加新的CVE案例到知识库

        参数：
            cve_case: CVE案例字典，包含：
                - cve_id: CVE编号
                - description: 漏洞描述
                - vulnerable_pattern: 漏洞模式
                - fix_suggestion: 修复建议
                - subgraph: 漏洞子图（NetworkX对象）
                - wl_hash: WL哈希（可选，会自动计算）
                - structure_signature: 结构签名（可选，会自动计算）
        """
        # 如果提供了子图，自动计算哈希和签名
        if "subgraph" in cve_case:
            subgraph = cve_case["subgraph"]
            if "wl_hash" not in cve_case:
                cve_case["wl_hash"] = self.compute_wl_hash(subgraph)
            if "structure_signature" not in cve_case:
                cve_case["structure_signature"] = self.compute_structure_signature(
                    subgraph
                )

            # 移除子图对象（不序列化）
            del cve_case["subgraph"]

        # 添加到知识库
        idx = len(self.knowledge_base)
        self.knowledge_base.append(cve_case)

        # 更新索引
        if cve_case.get("wl_hash"):
            self.hash_index[cve_case["wl_hash"]].append(idx)
        if cve_case.get("structure_signature"):
            self.structure_index[cve_case["structure_signature"]].append(idx)

        logger.info(f"添加CVE案例: {cve_case.get('cve_id', 'UNKNOWN')}")

    def save_knowledge_base(self, output_path: str):
        """
        保存知识库到文件

        参数：
            output_path: 输出文件路径
        """
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(self.knowledge_base, f, indent=2, ensure_ascii=False)

            logger.info(f"知识库已保存到: {output_path}")

        except Exception as e:
            logger.error(f"保存知识库失败: {e}")

    def get_statistics(self) -> Dict[str, Any]:
        """
        获取知识库统计信息

        返回：
            统计信息字典
        """
        vulnerability_types = defaultdict(int)
        severities = defaultdict(int)

        for case in self.knowledge_base:
            vul_type = case.get("vulnerability_type", "UNKNOWN")
            vulnerability_types[vul_type] += 1

            severity = case.get("severity", "UNKNOWN")
            severities[severity] += 1

        return {
            "total_cases": len(self.knowledge_base),
            "unique_hashes": len(self.hash_index),
            "unique_structures": len(self.structure_index),
            "vulnerability_types": dict(vulnerability_types),
            "severities": dict(severities),
        }


def create_default_knowledge_base() -> List[Dict[str, Any]]:
    """
    创建默认知识库（包含常见漏洞模式）

    返回：
        CVE案例列表
    """
    default_cases = [
        {
            "cve_id": "PATTERN-REENTRANCY-001",
            "vulnerability_type": "Reentrancy",
            "severity": "CRITICAL",
            "description": "重入漏洞：在外部调用之前未更新状态变量",
            "vulnerable_pattern": """
典型模式：
1. 读取状态变量（如余额）
2. 执行外部调用（call.value, transfer, send）
3. 更新状态变量

正确顺序应该是：检查 -> 更新状态 -> 外部调用
            """,
            "fix_suggestion": """
修复建议：
1. 使用Checks-Effects-Interactions模式
2. 在外部调用之前更新所有状态变量
3. 使用ReentrancyGuard修饰符
4. 考虑使用pull-over-push模式
            """,
            "wl_hash": "",  # 需要从实际子图计算
            "structure_signature": "NODES:EXPRESSION:3|EDGES:CFG:2,DFG:1|PATTERNS:EXT_CALL,STATE_CHANGE",
        },
        {
            "cve_id": "PATTERN-ACCESS-CONTROL-001",
            "vulnerability_type": "Access Control",
            "severity": "HIGH",
            "description": "访问控制缺失：敏感函数缺少权限检查",
            "vulnerable_pattern": """
典型模式：
1. 函数修改关键状态变量
2. 缺少msg.sender检查
3. 缺少onlyOwner等修饰符
            """,
            "fix_suggestion": """
修复建议：
1. 添加require(msg.sender == owner)检查
2. 使用OpenZeppelin的Ownable合约
3. 实现基于角色的访问控制(RBAC)
            """,
            "wl_hash": "",
            "structure_signature": "NODES:EXPRESSION:2|EDGES:CFG:1|PATTERNS:STATE_CHANGE",
        },
        {
            "cve_id": "PATTERN-INTEGER-OVERFLOW-001",
            "vulnerability_type": "Integer Overflow",
            "severity": "HIGH",
            "description": "整数溢出：算术运算未使用SafeMath",
            "vulnerable_pattern": """
典型模式：
1. 使用 +, -, *, / 进行算术运算
2. Solidity < 0.8.0 且未使用SafeMath
3. 可能导致余额计算错误
            """,
            "fix_suggestion": """
修复建议：
1. 升级到Solidity 0.8.0+（内置溢出检查）
2. 使用OpenZeppelin的SafeMath库
3. 添加显式的边界检查
            """,
            "wl_hash": "",
            "structure_signature": "NODES:EXPRESSION:2|EDGES:DFG:1|PATTERNS:STATE_CHANGE",
        },
        {
            "cve_id": "PATTERN-UNCHECKED-CALL-001",
            "vulnerability_type": "Unchecked Call",
            "severity": "MEDIUM",
            "description": "未检查的外部调用：call/send返回值未验证",
            "vulnerable_pattern": """
典型模式：
1. 使用call.value或send
2. 未检查返回值
3. 假设调用总是成功
            """,
            "fix_suggestion": """
修复建议：
1. 检查call/send的返回值
2. 使用require验证成功
3. 优先使用transfer（自动revert）
            """,
            "wl_hash": "",
            "structure_signature": "NODES:EXPRESSION:1|EDGES:CFG:1|PATTERNS:EXT_CALL",
        },
    ]

    return default_cases


if __name__ == "__main__":
    # 测试代码
    print("=== 检索引擎测试 ===\n")

    # 创建默认知识库
    default_kb = create_default_knowledge_base()

    # 保存默认知识库
    output_path = "knowledge_base/default_patterns.json"
    Path("knowledge_base").mkdir(exist_ok=True)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(default_kb, f, indent=2, ensure_ascii=False)

    print(f"默认知识库已创建: {output_path}")
    print(f"包含 {len(default_kb)} 个漏洞模式\n")

    # 测试检索引擎
    retriever = SubgraphRetriever(output_path)
    stats = retriever.get_statistics()

    print("知识库统计:")
    for key, value in stats.items():
        print(f"  {key}: {value}")
