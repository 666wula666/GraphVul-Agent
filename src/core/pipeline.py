import logging
from collections import deque
import sys
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, Optional, Any, List

from src.core.slither_parser import SlitherParser
from src.core.canonicalizer import CodeNormalizer
from src.core.retrieval_engine import SubgraphRetriever
from src.core.llm_symbolic_checker import LLMSymbolicChecker, LLMConstraintGenerator
from src.core.symbolic_checker import (
    SymbolicChecker,
    VerificationAgent,
    ViolationPattern,
    abstract_violation,
    CEIPatternConstraint,
)
from src.core.environment import GraphEnv
from src.agent.reasoning_engine import ReasoningAgent
from src.utils.logger import ReasoningLogger
from src.utils.visualizer import ReasoningVisualizer

logger = logging.getLogger(__name__)


class AuditPipeline:
    def __init__(self, contract_path: str, config: Dict[str, Any], args: Any):
        self.contract_path = contract_path
        self.contract_name = Path(contract_path).stem
        self.config = config
        self.args = args
        self.graph = None
        self.parser = None
        self.normalizer = None
        self.retriever = None
        self.env = None
        self.llm_checker = None
        self.constraint_generator = None
        self.verification_agent = None
        self.agent = None
        self.result = None
        evolution_cfg = self.config.get("evolution", {})
        self.enable_evolution = bool(evolution_cfg.get("enable_evolution", False))
        self.evolution_pattern_path = evolution_cfg.get(
            "pattern_path", "knowledge_base/evolution_patterns.json"
        )
        self.evolution_patterns: List[Dict[str, Any]] = []
        self._load_evolution_patterns()

    def _load_evolution_patterns(self):
        if not self.evolution_pattern_path:
            self.evolution_patterns = []
            return
        path = Path(self.evolution_pattern_path)
        if not path.exists():
            self.evolution_patterns = []
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                self.evolution_patterns = data
            else:
                self.evolution_patterns = []
        except Exception as e:
            logger.warning(f"加载演化模式失败: {e}")
            self.evolution_patterns = []

    def _save_evolution_patterns(self):
        if not self.evolution_pattern_path:
            return
        path = Path(self.evolution_pattern_path)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.evolution_patterns, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.warning(f"保存演化模式失败: {e}")

    def run(self) -> Optional[Dict[str, Any]]:
        self._print_header()

        if not self._step_1_parse_contract():
            return None

        if not self._step_2_normalize_code():
            return None

        self._step_3_load_knowledge_base()

        if not self._step_4_init_environment():
            return None

        if not self._step_5_run_react_agent():
            return None

        self._step_6_run_verification()

        self._step_7_evolve()

        self._step_8_save_results()

        self._step_9_visualize_results()

        self._print_verdict()

        return self.result

    def _print_header(self):
        print("\n" + "=" * 80)
        print(f"GraphLog-Agent - 智能合约安全审计系统")
        print("=" * 80)
        print(f"合约文件: {self.contract_path}")
        print(f"合约名称: {self.contract_name}")
        print(f"配置文件: {self.args.config}")
        print("=" * 80 + "\n")

    def _step_1_parse_contract(self) -> bool:
        print("步骤 1/9: 解析Solidity合约...")
        try:
            self.parser = SlitherParser(
                self.contract_path,
                solc_version=self.config.get("slither", {}).get("solc_version"),
            )
            self.graph = self.parser.build_graph(
                target_contract=self.args.target_contract
            )

            graph_info = self.parser.export_graph_info()
            print(f"  ✓ 成功解析合约")
            print(f"    - 节点数: {graph_info['total_nodes']}")
            print(f"    - 边数: {graph_info['total_edges']}")
            print(f"    - CFG边: {graph_info['cfg_edges']}")
            print(f"    - DFG边: {graph_info['dfg_edges']}")
            print(f"    - 入口点: {graph_info['entry_points']}")
            return True
        except Exception as e:
            print(f"  ✗ 解析失败: {e}")
            if self.args.verbose:
                logger.error(f"Slither解析失败: {e}", exc_info=True)
            else:
                logger.error(f"Slither解析失败: {e}")
            return False

    def _step_2_normalize_code(self) -> bool:
        print("\n步骤 2/9: 代码规范化...")
        try:
            self.normalizer = CodeNormalizer()
            self.graph = self.normalizer.normalize_graph(
                self.graph, self.parser.slither
            )

            norm_stats = self.normalizer.get_normalization_stats()
            print(f"  ✓ 规范化完成")
            print(f"    - 状态变量: {norm_stats['total_state_vars']}")
            print(f"    - 局部变量: {norm_stats['total_local_vars']}")
            print(f"    - 函数: {norm_stats['total_functions']}")
            print(f"    - 合约: {norm_stats['total_contracts']}")

            if self.args.verbose:
                print("\n  映射表:")
                print(self.normalizer.export_mapping_table())
            return True
        except Exception as e:
            print(f"  ✗ 规范化失败: {e}")
            logger.error(f"代码规范化失败: {e}", exc_info=True)
            return False

    def _step_3_load_knowledge_base(self):
        print("\n步骤 3/9: 加载漏洞知识库...")
        try:
            kb_config = self.config.get("knowledge_base", {})
            kb_path = kb_config.get("path", "knowledge_base/default_patterns.json")

            if not Path(kb_path).exists() and kb_config.get("auto_create", True):
                print(f"  ! 知识库不存在，创建默认知识库...")
                from src.core.retrieval_engine import create_default_knowledge_base
                import json

                Path(kb_path).parent.mkdir(parents=True, exist_ok=True)
                default_kb = create_default_knowledge_base()
                with open(kb_path, "w", encoding="utf-8") as f:
                    json.dump(default_kb, f, indent=2, ensure_ascii=False)

            self.retriever = (
                SubgraphRetriever(kb_path)
                if self.config.get("agent", {}).get("enable_retrieval", True)
                else None
            )

            if self.retriever:
                kb_stats = self.retriever.get_statistics()
                print(f"  ✓ 知识库加载完成")
                print(f"    - 漏洞案例: {kb_stats['total_cases']}")
                print(f"    - 唯一哈希: {kb_stats['unique_hashes']}")
                print(f"    - 唯一结构: {kb_stats['unique_structures']}")

                if self.args.verbose and kb_stats.get("vulnerability_types"):
                    print(f"    - 漏洞类型分布: {kb_stats['vulnerability_types']}")
            else:
                print(f"  ! 检索功能已禁用")

        except Exception as e:
            print(f"  ✗ 加载知识库失败: {e}")
            logger.warning(f"知识库加载失败，将不使用检索功能: {e}")
            self.retriever = None

    def _step_4_init_environment(self) -> bool:
        print("\n步骤 4/9: 初始化图遍历环境...")
        try:
            self.llm_checker = LLMSymbolicChecker(
                api_key=self.config.get("model", {}).get("api_key"),
                base_url=self.config.get("model", {}).get("base_url"),
                model_name=self.config.get("model", {}).get("model_name"),
                slither_obj=self.parser.slither,
            )

            enable_constraints = (
                self.config.get("agent", {}).get("enable_symbolic_constraints", True)
            )
            deterministic_checker = SymbolicChecker() if enable_constraints else None

            self.constraint_generator = LLMConstraintGenerator(
                api_key=self.config.get("model", {}).get("api_key"),
                base_url=self.config.get("model", {}).get("base_url"),
                model_name=self.config.get("model", {}).get("model_name"),
                slither_obj=self.parser.slither,
            )
            self.verification_agent = VerificationAgent()

            k_hop = self.config.get("agent", {}).get("k_hop", 3)
            self.env = GraphEnv(
                self.graph,
                self.retriever,
                k_hop=k_hop,
                symbolic_checker=deterministic_checker,
            )

            print(f"  ✓ 环境初始化完成")
            print(f"    - k-hop子图: {k_hop}")
            print(
                f"    - 最大步数: {self.config.get('agent', {}).get('max_steps', 50)}"
            )
            if enable_constraints:
                print(
                    "    - 符号约束检查: 确定性规则 + LLM深度分析 (覆盖SmartBugs-Curated 9种漏洞类型)"
                )
            else:
                print(
                    "    - 符号约束检查: 仅LLM深度分析 (已禁用确定性规则层 - 消融实验)"
                )
            return True
        except Exception as e:
            print(f"  ✗ 环境初始化失败: {e}")
            logger.error(f"环境初始化失败: {e}", exc_info=True)
            return False

    def _step_5_run_react_agent(self) -> bool:
        print("\n步骤 5/9: 启动ReasoningAgent推理阶段 (Reason)...")
        print("  (这可能需要几分钟，取决于合约复杂度和LLM响应速度)\n")

        try:
            self.agent = ReasoningAgent(self.env, self.config)
            self.result = self.agent.run(start_node=self.args.start_node)

            print(f"\n  ✓ 推理完成")
            print(f"    - 总步数: {self.result['statistics']['total_steps']}")
            print(f"    - API调用: {self.result['statistics']['api_calls']}")
            print(f"    - Token使用: {self.result['statistics']['total_tokens']}")
            print(f"    - 耗时: {self.result['statistics']['duration_seconds']:.2f}秒")
            print(f"    - 节点覆盖率: {self.result['statistics']['coverage']:.2%}")
            return True
        except Exception as e:
            print(f"  ✗ 推理失败: {e}")
            logger.error(f"Agent推理失败: {e}", exc_info=True)
            return False

    def _step_6_run_verification(self):
        print("\n步骤 6/9: 形式化验证阶段 (Verify)...")
        print("  (结合确定性符号约束与候选约束进行漏洞确认)\n")

        try:
            llm_checker = self.llm_checker

            with open(self.contract_path, "r", encoding="utf-8") as f:
                contract_source = f.read()

            visited_nodes = set()
            if "reasoning_trace" in self.result:
                for step in self.result["reasoning_trace"]:
                    if "node_id" in step:
                        visited_nodes.add(step["node_id"])
                    elif "current_node" in step and isinstance(
                        step["current_node"], dict
                    ):
                        visited_nodes.add(step["current_node"].get("id"))

            rag_cases: List[Dict[str, Any]] = []
            if self.retriever is not None:
                try:
                    key_paths = llm_checker._extract_key_paths(self.graph)
                    used_ids = set()
                    for path in key_paths:
                        center_id = path.get("center_node")
                        if center_id is None:
                            continue
                        subgraph = self.env._extract_khop_subgraph(
                            center_id, self.env.k_hop
                        )
                        if subgraph.number_of_nodes() == 0:
                            continue
                        cases = self.retriever.retrieve_similar(subgraph, top_k=2)
                        for c in cases:
                            cid = c.get("cve_id")
                            if cid and cid not in used_ids:
                                rag_cases.append(c)
                                used_ids.add(cid)
                            if len(rag_cases) >= 5:
                                break
                        if len(rag_cases) >= 5:
                            break
                except Exception as e:
                    logger.warning(f"全局RAG检索失败: {e}")

            llm_candidates: List[Dict[str, Any]] = []
            try:
                if self.constraint_generator is not None:
                    llm_candidates = self.constraint_generator.generate_contract_constraints(
                        contract_source,
                        self.graph,
                        self.contract_name,
                        visited_nodes=visited_nodes,
                        global_cases=rag_cases,
                    )
            except Exception as e:
                logger.warning(f"LLM候选约束生成失败: {e}")

            if llm_candidates:
                print(f"\n  ✓ LLM候选约束生成完成")
                print(f"    - 候选漏洞/约束: {len(llm_candidates)}条")

            deterministic_violations: List[Dict[str, Any]] = []
            try:
                if getattr(self.env, "slice", None) is not None:
                    deterministic_violations = list(
                        getattr(self.env.slice, "evidence_chain", []) or []
                    )
            except Exception as e:
                logger.warning(f"提取确定性符号约束违规信息失败: {e}")

            try:
                extra_cei = self._run_global_cei_scan()
                if extra_cei:
                    for v in extra_cei:
                        if v not in deterministic_violations:
                            deterministic_violations.append(v)
            except Exception as e:
                logger.warning(f"全局CEI模式扫描失败: {e}")

            if self.verification_agent is None:
                self.verification_agent = VerificationAgent()

            verification_result = self.verification_agent.verify(
                deterministic_violations, llm_candidates
            )

            self.result["verdict"] = verification_result["verdict"]

            self.result["verification"] = {
                "deterministic_violations": verification_result[
                    "deterministic_violations"
                ],
                "llm_candidates": verification_result["llm_candidates"],
                "all_violations": verification_result["all_violations"],
                "total_violations": len(verification_result["all_violations"]),
            }

            all_violations = verification_result["all_violations"]

            if all_violations:
                print(f"\n  漏洞摘要:")
                for i, v in enumerate(all_violations, 1):
                    print(
                        f"    {i}. {v['violation_type']} ({v['severity']}) - {v.get('location', {}).get('function', 'N/A')}"
                    )

        except Exception as e:
            print(f"  ✗ LLM分析失败: {e}")
            logger.error(f"LLM分析失败: {e}", exc_info=True)

    def _run_global_cei_scan(self) -> List[Dict[str, Any]]:
        agent_cfg = self.config.get("agent", {}) or {}
        if not agent_cfg.get("enable_symbolic_constraints", True):
            return []
        if self.graph is None:
            return []

        constraint = CEIPatternConstraint()
        graph = self.graph
        violations: List[Dict[str, Any]] = []

        for node_id, data in graph.nodes(data=True):
            if not constraint._is_external_call(data):
                continue
            visited: Dict[int, int] = {node_id: 0}
            queue: deque = deque()
            queue.append((node_id, [node_id]))

            while queue:
                current, path = queue.popleft()
                for _, nb, edata in graph.out_edges(current, data=True):
                    if edata.get("edge_type") != "CFG" or edata.get("direction") != "forward":
                        continue
                    if nb in visited:
                        continue
                    visited[nb] = visited[current] + 1
                    new_path = path + [nb]
                    nb_data = graph.nodes[nb]
                    if constraint._is_state_update(nb_data):
                        violation = constraint.check(graph, new_path)
                        if violation and violation not in violations:
                            violations.append(violation)
                    queue.append((nb, new_path))

        return violations

    def _step_7_evolve(self):
        print("\n步骤 7/9: 自进化阶段 (Evolve)...")

        statistics = self.result.get("statistics", {})
        verification = self.result.get("verification", {})
        deterministic_violations = verification.get("deterministic_violations", []) or []
        verification_tasks = self.result.get("verification_tasks", []) or []

        verification_budget = statistics.get("total_steps", 0)
        verified_vulnerabilities = len(deterministic_violations)
        if verified_vulnerabilities > 0:
            avg_tasks = len(verification_tasks) / float(verified_vulnerabilities)
        else:
            avg_tasks = 0.0

        evolution_info: Dict[str, Any] = {
            "enable_evolution": self.enable_evolution,
            "verification_budget": verification_budget,
            "verified_vulnerabilities": verified_vulnerabilities,
            "average_verification_tasks_per_true_positive": avg_tasks,
        }

        patterns_added: List[Dict[str, Any]] = []

        if self.enable_evolution and deterministic_violations:
            for violation in deterministic_violations:
                pattern_obj = abstract_violation(violation)
                if pattern_obj is None:
                    continue
                pattern_dict = pattern_obj.to_dict()
                if pattern_dict not in self.evolution_patterns:
                    self.evolution_patterns.append(pattern_dict)
                    patterns_added.append(pattern_dict)

            if patterns_added:
                self._save_evolution_patterns()

        if patterns_added:
            evolution_info["patterns_added"] = patterns_added

        self.result["evolution"] = evolution_info

    def _step_8_save_results(self):
        print("\n步骤 8/9: 保存结果...")

        output_dir = Path(self.args.output) if self.args.output else Path("outputs")
        output_dir.mkdir(parents=True, exist_ok=True)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        report_path = output_dir / "logs" / f"{self.contract_name}_{timestamp}.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        self.agent.save_report(self.result, str(report_path))
        print(f"  ✓ JSON报告: {report_path}")

    def _step_9_visualize_results(self):
        print("\n步骤 9/9: 生成可视化报告 (Case Study素材)...")

        if not (
            self.args.visualize
            or self.config.get("visualization", {}).get("enabled", False)
        ):
            print("  ! 可视化未启用 (使用 --visualize 开启)")
            return

        try:
            output_dir = Path(self.args.output) if self.args.output else Path("outputs")
            viz_dir = output_dir / "visualizations"
            viz_dir.mkdir(parents=True, exist_ok=True)

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            visualizer = ReasoningVisualizer(str(viz_dir))

            # 1. 生成HTML交互式图表 (用于详细分析)
            html_path = visualizer.visualize_trace(
                self.graph,
                self.result["reasoning_trace"],
                self.result["verdict"],
                output_name=f"{self.contract_name}_{timestamp}_trace",
                format="html",
            )
            print(f"  ✓ HTML交互图: {html_path}")

            # 2. 生成PNG静态拓扑图 (用于论文Case Study)
            png_path = visualizer.visualize_trace(
                self.graph,
                self.result["reasoning_trace"],
                self.result["verdict"],
                output_name=f"{self.contract_name}_{timestamp}_trace",
                format="png",
            )
            print(f"  ✓ PNG拓扑图 (高亮路径): {png_path}")

            # 3. 生成摘要报告
            summary_path = visualizer.create_summary_report(
                self.result["reasoning_trace"],
                self.result["verdict"],
                self.result["statistics"],
                output_name=f"{self.contract_name}_{timestamp}_summary",
            )
            print(f"  ✓ HTML摘要报告: {summary_path}")

        except Exception as e:
            print(f"  ! 可视化失败: {e}")
            logger.warning(f"可视化失败: {e}")

    def _print_verdict(self):
        print("\n" + "=" * 80)
        self.agent.print_verdict(self.result["verdict"])
        print("=" * 80 + "\n")
