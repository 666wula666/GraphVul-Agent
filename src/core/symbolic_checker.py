"""
符号约束检查器 - 确定性漏洞模式检测

功能:
1. 定义符号化的漏洞模式(如CEI模式违规)
2. 基于图拓扑进行确定性检查
3. 提供明确的违规证据链

核心思想:
不依赖LLM的"理解",而是通过图结构的确定性约束来检测漏洞。
例如: 如果CFG上存在 EXTERNAL_CALL → STATE_UPDATE 的路径,则违反CEI模式。

作者: GraphLog-Agent Team
日期: 2025
"""

import networkx as nx
from typing import List, Dict, Any, Optional, Set
import logging

logger = logging.getLogger(__name__)


class SymbolicConstraint:
    """符号约束基类"""

    def __init__(self, name: str, severity: str):
        self.name = name
        self.severity = severity

    def check(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> Optional[Dict[str, Any]]:
        """检查路径是否违反约束"""
        raise NotImplementedError


class CEIPatternConstraint(SymbolicConstraint):
    """CEI模式约束 (Checks-Effects-Interactions)"""

    def __init__(self):
        super().__init__("CEI_PATTERN_VIOLATION", "CRITICAL")

    def _is_external_call(self, node_data: Dict[str, Any]) -> bool:
        structure = node_data.get("canonical_view", {}).get("structure", "")
        if structure in ["EXTERNAL_CALL", "ETHER_TRANSFER"]:
            return True
        flags = node_data.get("flags", {}) or {}
        if flags.get("has_external_call") or flags.get("has_ether_transfer"):
            return True
        raw = (node_data.get("raw_view", {}) or {}).get("code", "") or node_data.get(
            "raw_code", ""
        )
        code = raw.replace(" ", "").lower()
        if code:
            patterns = [
                ".call(",
                ".call{",
                ".delegatecall(",
                ".send(",
                ".transfer(",
                ".call.value(",
                ".call.value{",
            ]
            if any(p in code for p in patterns):
                return True
        return False

    def _is_state_update(self, node_data: Dict[str, Any]) -> bool:
        structure = node_data.get("canonical_view", {}).get("structure", "")
        if structure == "STATE_UPDATE":
            return True
        flags = node_data.get("flags", {}) or {}
        if flags.get("has_state_change") or flags.get("is_sensitive_op"):
            return True
        raw = (node_data.get("raw_view", {}) or {}).get("code", "") or node_data.get(
            "raw_code", ""
        )
        code = raw.replace(" ", "").lower()
        if code:
            if any(
                op in code
                for op in [
                    "+=",
                    "-=",
                    "*=",
                    "/=",
                    "balance[",
                    "balances[",
                    "credit[",
                    "locked[",
                    "withdrawn[",
                ]
            ):
                return True
            if ("[msg.sender]" in code or "[tx.origin]" in code) and "=" in code:
                return True
        return False

    def check(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> Optional[Dict[str, Any]]:
        """检查路径中是否存在"外部调用 → 状态更新"的危险模式"""
        for i in range(len(path) - 1):
            current_node = path[i]
            current_data = graph.nodes[current_node]
            if self._is_external_call(current_data):
                for j in range(i + 1, len(path)):
                    future_node = path[j]
                    future_data = graph.nodes[future_node]
                    if self._is_state_update(future_data):
                        cur_structure = current_data.get(
                            "canonical_view", {}
                        ).get("structure", "")
                        fut_structure = future_data.get(
                            "canonical_view", {}
                        ).get("structure", "")
                        return {
                            "violation_type": "CEI_PATTERN_VIOLATION",
                            "severity": self.severity,
                            "description": "外部调用后进行状态更新,违反CEI模式,存在重入风险",
                            "evidence": {
                                "external_call_node": current_node,
                                "external_call_code": current_data.get(
                                    "raw_view", {}
                                ).get("code", ""),
                                "state_update_node": future_node,
                                "state_update_code": future_data.get(
                                    "raw_view", {}
                                ).get("code", ""),
                                "violation_path": path[i : j + 1],
                            },
                            "structural_proof": f"CFG路径: 节点{current_node}({cur_structure}) → ... → 节点{future_node}({fut_structure})",
                        }
        return None


class AccessControlConstraint(SymbolicConstraint):
    """访问控制约束"""

    def __init__(self):
        super().__init__("ACCESS_CONTROL_MISSING", "CRITICAL")

    def check(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> Optional[Dict[str, Any]]:
        """检查敏感操作前是否有权限检查"""
        for i, node_id in enumerate(path):
            node_data = graph.nodes[node_id]

            if not node_data.get("flags", {}).get("is_sensitive_op", False):
                continue

            has_auth_check = False
            for j in range(i):
                prev_node = path[j]
                prev_data = graph.nodes[prev_node]
                prev_code = prev_data.get("raw_view", {}).get("code", "").lower()

                auth_patterns = [
                    "msg.sender == owner",
                    "msg.sender == admin",
                    "require(msg.sender",
                    "onlyowner",
                    "onlyadmin",
                ]

                if any(pattern in prev_code for pattern in auth_patterns):
                    has_auth_check = True
                    break

            if not has_auth_check:
                return {
                    "violation_type": "ACCESS_CONTROL_MISSING",
                    "severity": self.severity,
                    "description": "敏感操作前缺少权限检查",
                    "evidence": {
                        "sensitive_op_node": node_id,
                        "sensitive_op_code": node_data.get("raw_view", {}).get(
                            "code", ""
                        ),
                        "function": node_data.get("function", ""),
                        "checked_path": path[: i + 1],
                    },
                    "structural_proof": f"节点{node_id}执行敏感操作,但路径{path[:i+1]}中未发现权限检查",
                }
        return None


class IntegerOverflowConstraint(SymbolicConstraint):
    """整数溢出约束"""

    def __init__(self):
        super().__init__("INTEGER_OVERFLOW", "HIGH")

    def check(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> Optional[Dict[str, Any]]:
        """检查算术运算是否有溢出保护"""
        for node_id in path:
            node_data = graph.nodes[node_id]
            pattern = node_data.get("canonical_view", {}).get("pattern", "")

            if "Binary" not in pattern:
                continue

            code = node_data.get("raw_view", {}).get("code", "")
            if not any(
                op in code for op in ["+=", "-=", "*=", "/=", "+", "-", "*", "/"]
            ):
                continue

            metadata = node_data.get("metadata", {})
            version = metadata.get("solidity_version", "")
            in_unchecked = metadata.get("in_unchecked_block", False)

            has_overflow_risk = False
            reason = ""

            if (
                version.startswith("0.7")
                or version.startswith("0.6")
                or version.startswith("0.5")
            ):
                if ".add(" not in code and ".sub(" not in code and ".mul(" not in code:
                    has_overflow_risk = True
                    reason = f"Solidity {version} 未使用SafeMath"
            elif in_unchecked:
                has_overflow_risk = True
                reason = "在unchecked块内进行算术运算,禁用了溢出检查"

            if has_overflow_risk:
                return {
                    "violation_type": "INTEGER_OVERFLOW",
                    "severity": self.severity,
                    "description": f"算术运算存在溢出风险: {reason}",
                    "evidence": {
                        "node": node_id,
                        "code": code,
                        "version": version,
                        "in_unchecked": in_unchecked,
                    },
                    "structural_proof": f"节点{node_id}的算术运算缺少溢出保护",
                }
        return None


class UncheckedLowLevelCallConstraint(SymbolicConstraint):
    """未检查的低级调用约束"""

    def __init__(self):
        super().__init__("UNCHECKED_LOW_LEVEL_CALLS", "HIGH")

    def check(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> Optional[Dict[str, Any]]:
        for node_id in path:
            node_data = graph.nodes[node_id]
            raw_code = (
                node_data.get("raw_view", {}).get("code", "")
                or node_data.get("raw_code", "")
            )
            if not raw_code:
                continue

            code = raw_code.replace(" ", "").lower()

            has_low_level_call = any(
                op in code for op in [".call(", ".call{", ".delegatecall(", ".send("]
            )
            if not has_low_level_call:
                continue

            if "require(" in code or "assert(" in code:
                continue

            return {
                "violation_type": "UNCHECKED_LOW_LEVEL_CALLS",
                "severity": self.severity,
                "description": "检测到低级调用但未检查返回值,存在资金丢失风险",
                "evidence": {
                    "node": node_id,
                    "code": raw_code,
                },
                "structural_proof": f"节点{node_id}包含低级调用但缺少返回值检查",
            }
        return None


class DenialOfServiceConstraint(SymbolicConstraint):
    """拒绝服务约束"""

    def __init__(self):
        super().__init__("DENIAL_OF_SERVICE", "HIGH")

    def check(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> Optional[Dict[str, Any]]:
        for i, node_id in enumerate(path):
            node_data = graph.nodes[node_id]
            raw_code = (
                node_data.get("raw_view", {}).get("code", "")
                or node_data.get("raw_code", "")
            )
            if not raw_code:
                continue

            code_lower = raw_code.lower()
            if (
                "for(" not in code_lower
                and "for (" not in code_lower
                and "while(" not in code_lower
                and "while (" not in code_lower
            ):
                continue

            potentially_unbounded = (
                ".length" in code_lower
                or "mapping" in code_lower
                or "balances[" in code_lower
            )

            has_external_call_in_body = False
            for future_id in path[i + 1 :]:
                future_data = graph.nodes[future_id]
                flags = future_data.get("flags", {})
                if (
                    flags.get("has_external_call")
                    or flags.get("has_ether_transfer")
                    or flags.get("has_state_change")
                ):
                    has_external_call_in_body = True
                    break

                future_code = (
                    future_data.get("raw_view", {}).get("code", "")
                    or future_data.get("raw_code", "")
                ).lower()
                if any(
                    op in future_code
                    for op in ["send(", ".call(", ".call{", "transfer("]
                ):
                    has_external_call_in_body = True
                    break

            if potentially_unbounded or has_external_call_in_body:
                return {
                    "violation_type": "DENIAL_OF_SERVICE",
                    "severity": self.severity,
                    "description": "检测到可能导致Gas耗尽或拒绝服务的循环模式",
                    "evidence": {
                        "loop_node": node_id,
                        "loop_code": raw_code,
                    },
                    "structural_proof": f"路径中节点{node_id}为循环头,其体内存在潜在高Gas操作",
                }
        return None


class BadRandomnessConstraint(SymbolicConstraint):
    """弱随机数约束"""

    def __init__(self):
        super().__init__("BAD_RANDOMNESS", "MEDIUM")

    def check(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> Optional[Dict[str, Any]]:
        randomness_markers = [
            "random",
            "rand",
            "lottery",
            "lotto",
            "keccak256",
            "sha3",
        ]

        for node_id in path:
            node_data = graph.nodes[node_id]
            raw_code = (
                node_data.get("raw_view", {}).get("code", "")
                or node_data.get("raw_code", "")
            )
            if not raw_code:
                continue

            code_lower = raw_code.lower()
            uses_chain_attr = any(
                key in code_lower
                for key in [
                    "block.timestamp",
                    " now ",
                    "blockhash(",
                    "block.difficulty",
                    "block.number",
                ]
            )
            if not uses_chain_attr:
                continue

            looks_like_random = any(m in code_lower for m in randomness_markers) or (
                "%" in code_lower or " mod " in code_lower
            )

            if not looks_like_random:
                continue

            return {
                "violation_type": "BAD_RANDOMNESS",
                "severity": self.severity,
                "description": "使用可预测的链上属性生成随机数,存在被操纵风险",
                "evidence": {
                    "node": node_id,
                    "code": raw_code,
                },
                "structural_proof": f"节点{node_id}使用区块属性作为随机数来源",
            }
        return None


class TimeManipulationConstraint(SymbolicConstraint):
    """时间操纵约束"""

    def __init__(self):
        super().__init__("TIME_MANIPULATION", "MEDIUM")

    def check(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> Optional[Dict[str, Any]]:
        for node_id in path:
            node_data = graph.nodes[node_id]
            raw_code = (
                node_data.get("raw_view", {}).get("code", "")
                or node_data.get("raw_code", "")
            )
            if not raw_code:
                continue

            code_lower = raw_code.lower()
            if "block.timestamp" not in code_lower and " now " not in code_lower:
                continue

            randomness_tokens = [
                "random",
                "rand",
                "lottery",
                "lotto",
                "keccak256",
                "sha3",
                "%",
                " mod ",
            ]
            if any(t in code_lower for t in randomness_tokens):
                continue

            has_comparison = any(
                op in code_lower for op in [">=", "<=", ">", "<", "=="]
            )
            critical_context = any(
                kw in code_lower
                for kw in ["if ", "require(", "while ", "for ", "return "]
            ) or "block.timestamp+" in code_lower or "+block.timestamp" in code_lower

            if not (has_comparison or critical_context):
                continue

            return {
                "violation_type": "TIME_MANIPULATION",
                "severity": self.severity,
                "description": "关键业务逻辑直接依赖区块时间,存在被矿工操纵风险",
                "evidence": {
                    "node": node_id,
                    "code": raw_code,
                },
                "structural_proof": f"节点{node_id}在条件判断或关键逻辑中使用区块时间",
            }
        return None
class ViolationPattern:
    def __init__(self, violation_kind: str, cfg_shape: str, data_dependency: Set[str]):
        self.violation_kind = violation_kind
        self.cfg_shape = cfg_shape
        self.data_dependency = set(data_dependency or set())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "violation_kind": self.violation_kind,
            "cfg_shape": self.cfg_shape,
            "data_dependency": sorted(self.data_dependency),
        }

    @staticmethod
    def from_dict(data: Dict[str, Any]) -> "ViolationPattern":
        violation_kind = data.get("violation_kind", "")
        cfg_shape = data.get("cfg_shape", "")
        raw_dep = data.get("data_dependency", []) or []
        if isinstance(raw_dep, list):
            dep_set = set(str(x) for x in raw_dep)
        else:
            dep_set = set()
        return ViolationPattern(violation_kind, cfg_shape, dep_set)


def abstract_violation(violation: Dict[str, Any]) -> Optional[ViolationPattern]:
    if not violation:
        return None

    violation_type = violation.get("violation_type") or ""
    structural_proof = violation.get("structural_proof", "")
    evidence = violation.get("evidence", {}) or {}

    if violation_type == "CEI_PATTERN_VIOLATION":
        state_code = evidence.get("state_update_code", "") or ""
        external_code = evidence.get("external_call_code", "") or ""
        merged_code = f"{state_code} {external_code}"
        tokens = set(
            token
            for token in (
                merged_code.replace("(", " ")
                .replace(")", " ")
                .replace("[", " ")
                .replace("]", " ")
                .replace("{", " ")
                .replace("}", " ")
                .replace(",", " ")
            ).split()
            if token
        )
        return ViolationPattern(
            "reentrancy.external_call_before_state_update",
            structural_proof,
            tokens,
        )

    if violation_type == "ACCESS_CONTROL_MISSING":
        sensitive_code = evidence.get("sensitive_op_code", "") or ""
        tokens = set(
            token
            for token in (
                sensitive_code.replace("(", " ")
                .replace(")", " ")
                .replace("[", " ")
                .replace("]", " ")
                .replace("{", " ")
                .replace("}", " ")
                .replace(",", " ")
            ).split()
            if token
        )
        return ViolationPattern(
            "state_dependent_access_control",
            structural_proof,
            tokens,
        )

    return None


class SymbolicChecker:
    """符号约束检查器"""

    def __init__(self):
        self.constraints: List[SymbolicConstraint] = [
            CEIPatternConstraint(),
            AccessControlConstraint(),
            IntegerOverflowConstraint(),
             UncheckedLowLevelCallConstraint(),
             DenialOfServiceConstraint(),
             BadRandomnessConstraint(),
             TimeManipulationConstraint(),
        ]
        logger.info(f"符号约束检查器初始化完成,已注册 {len(self.constraints)} 个约束")

    def check_path(
        self, graph: nx.MultiDiGraph, path: List[int]
    ) -> List[Dict[str, Any]]:
        """检查路径是否违反任何约束"""
        violations = []
        for constraint in self.constraints:
            try:
                violation = constraint.check(graph, path)
                if violation:
                    logger.warning(f"检测到违规: {violation['violation_type']}")
                    violations.append(violation)
            except Exception as e:
                logger.error(f"约束检查失败 {constraint.name}: {e}")
        return violations


class VerificationAgent:
    def __init__(self):
        self.severity_order = {
            "CRITICAL": 0,
            "HIGH": 1,
            "MEDIUM": 2,
            "LOW": 3,
            "INFO": 4,
        }

    def verify(
        self,
        deterministic_violations: List[Dict[str, Any]],
        llm_candidates: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        deterministic = list(deterministic_violations or [])
        all_violations: List[Dict[str, Any]] = list(deterministic)

        promoted_from_llm: List[Dict[str, Any]] = []
        seen_keys = set()
        for v in all_violations:
            vtype = str(v.get("violation_type", "")).lower()
            loc = v.get("location", {}) or {}
            key = (vtype, loc.get("contract", ""), loc.get("function", ""))
            seen_keys.add(key)

        if llm_candidates:
            for cand in llm_candidates:
                vtype_raw = cand.get("violation_type") or cand.get("type") or ""
                norm = str(vtype_raw).lower().replace(" ", "").replace("_", "")
                if "reentrancy" not in norm:
                    continue
                evidence_text = str(cand.get("evidence", "")) + " " + str(
                    cand.get("description", "")
                )
                ev_lower = evidence_text.lower()
                if not any(
                    k in ev_lower
                    for k in [
                        "call.value(",
                        ".call(",
                        ".call{",
                        " transfer(",
                        "transfer(",
                        ".send(",
                    ]
                ):
                    continue
                location = cand.get("location", {}) or {}
                key = (
                    "reentrancy",
                    location.get("contract", ""),
                    location.get("function", ""),
                )
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                promoted = {
                    "violation_type": "Reentrancy",
                    "severity": cand.get("severity", "HIGH"),
                    "confidence": cand.get("confidence", "HIGH"),
                    "cwe_id": cand.get("cwe_id", ""),
                    "description": cand.get("description", ""),
                    "evidence": cand.get("evidence", ""),
                    "location": location,
                    "source": "llm_candidate",
                }
                promoted_from_llm.append(promoted)

        if promoted_from_llm:
            all_violations.extend(promoted_from_llm)

        verdict = {
            "vulnerable": False,
            "type": "Unknown",
            "severity": "UNKNOWN",
            "confidence": "NONE",
            "description": "未发现确定性违规模式",
            "evidence": "",
            "fix_suggestion": "",
            "cwe_id": "",
            "all_vulnerabilities": all_violations,
        }

        if all_violations:
            main_vuln = min(
                all_violations,
                key=lambda v: self.severity_order.get(
                    v.get("severity", "MEDIUM"), 2
                ),
            )
            verdict["vulnerable"] = True
            verdict["type"] = main_vuln.get("violation_type", "Unknown")
            verdict["severity"] = main_vuln.get("severity", "MEDIUM")
            verdict["confidence"] = main_vuln.get("confidence", "HIGH")
            verdict["description"] = main_vuln.get("description", "")
            verdict["evidence"] = main_vuln.get("evidence", "")
            verdict["fix_suggestion"] = main_vuln.get("recommendation", "")
            verdict["cwe_id"] = main_vuln.get("cwe_id", "")
            verdict["all_vulnerabilities"] = all_violations

        return {
            "verdict": verdict,
            "deterministic_violations": deterministic,
            "llm_candidates": list(llm_candidates or []),
            "all_violations": all_violations,
        }
