"""
基于大模型的符号约束检查器

核心思想:
不使用写死的规则,而是让大模型Agent动态分析代码,判断是否存在漏洞。

优势:
1. 灵活性: 可以处理各种复杂场景
2. 可扩展: 不需要手动添加规则
3. 语义理解: 能理解业务逻辑

作者: GraphLog-Agent Team
日期: 2025
"""

import networkx as nx
from typing import List, Dict, Any, Optional, Set
import logging
from openai import OpenAI
import os
import json
import sys
from pathlib import Path

# Add project root to path to ensure imports work
project_root = Path(__file__).parent.parent.parent
if str(project_root) not in sys.path:
    sys.path.append(str(project_root))

from src.core.skeleton_generator import SkeletonGenerator
from src.agent.vulnerability_patterns import VulnerabilityPatternLoader

logger = logging.getLogger(__name__)


class LLMSymbolicChecker:
    """基于大模型的符号约束检查器"""
    
    def __init__(self, api_key: str = None, base_url: str = None, model_name: str = None, slither_obj = None):
        """
        初始化LLM符号约束检查器
        
        参数:
            api_key: OpenAI API密钥
            base_url: API基础URL
            model_name: 模型名称
            slither_obj: Slither对象(用于骨架生成)
        """
        self.api_key = api_key or os.getenv('OPENROUTER_API_KEY') or os.getenv('OPENAI_API_KEY', '')
        self.base_url = base_url or os.getenv('OPENAI_BASE_URL') or os.getenv('BASE_URL') or 'https://llm.onerouter.pro/v1'
        self.model_name = model_name or os.getenv('MODEL_NAME') or os.getenv('DEFAULT_MODEL_NAME') or 'gpt-4o'
        self.slither = slither_obj
        
        # 初始化OpenAI客户端
        if self.api_key:
            self.client = OpenAI(
                api_key=self.api_key,
                base_url=self.base_url
            )
            logger.info(f"LLM符号检查器初始化成功: {self.model_name}")
        else:
            self.client = None
            logger.warning("未配置API密钥,LLM符号检查器将无法工作")
        
        self.skeleton_generator = SkeletonGenerator()
        self.pattern_loader = VulnerabilityPatternLoader()
        
        # 统计信息
        self.stats = {
            'total_checks': 0,
            'api_calls': 0,
            'violations_found': 0,
            'skeleton_generated': 0
        }
    
    def check_contract(self, contract_source: str, graph: nx.MultiDiGraph, contract_name: str = None, visited_nodes: Set[int] = None, global_cases: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        """
        使用大模型检查整个合约是否存在漏洞
        
        参数:
            contract_source: 完整的合约源代码
            graph: 代码属性图 (作为上下文)
            contract_name: 合约名称
            visited_nodes: Agent访问过的节点ID集合 (用于生成骨架)
        
        返回:
            违规列表
        """
        if not self.client:
            logger.warning("LLM客户端未初始化,跳过检查")
            return []
        
        logger.info("="*80)
        logger.info("开始LLM深度分析 (Global-Local Fusion)")
        logger.info("="*80)
        
        self.stats['total_checks'] += 1
        
        logger.info("阶段1: 提取CPG关键路径...")
        key_paths = self._extract_key_paths(graph)
        logger.info(f"  ✓ 提取到 {len(key_paths)} 条关键路径")
        logger.info("阶段1.5: 提取合约特征用于SmartBugs模式选择...")
        features = self._extract_contract_features(graph, contract_source)
        
        logger.info("\n阶段2: 生成合约骨架 (Global-Local Context Fusion)...")
        skeleton = self._generate_contract_skeleton(
            graph,
            contract_source,
            contract_name,
            visited_nodes,
        )
        logger.info(f"  ✓ 骨架生成完成")
        logger.info(f"  - 原始代码: {len(contract_source)} 字符")
        logger.info(f"  - 骨架代码: {len(skeleton)} 字符")
        logger.info(f"  - 压缩率: {(1 - len(skeleton) / len(contract_source)) * 100:.1f}%")
        
        self.stats['skeleton_generated'] += 1
        
        logger.info("\n阶段3: 构建分析提示词...")
        logger.info(f"  - 使用骨架代替完整源码")
        logger.info(f"  - 关键路径数: {len(key_paths)}")
        logger.info("\n阶段4: 调用大模型进行深度分析...")
        logger.info("  (这可能需要10-30秒,请耐心等待)")
        violations = self._analyze_contract_with_llm(
            skeleton,
            key_paths,
            contract_name,
            features,
            global_cases,
        )
        
        logger.info(f"\n阶段5: 解析分析结果...")
        logger.info(f"  ✓ 发现 {len(violations)} 个潜在漏洞")
        
        self.stats['violations_found'] += len(violations)
        
        logger.info("="*80)
        logger.info("LLM分析完成")
        logger.info("="*80)
        
        return violations
    
    def check_path(self, graph: nx.MultiDiGraph, path: List[int]) -> List[Dict[str, Any]]:
        """
        使用大模型检查路径是否存在漏洞
        
        注意: 这个方法现在只做轻量级检查,不调用LLM
        完整的合约分析请使用check_contract方法
        
        参数:
            graph: 代码属性图
            path: 节点路径
        
        返回:
            违规列表 (空列表,实际检测在check_contract中进行)
        """
        # 不在这里调用LLM,避免重复调用
        # ReAct Agent会在每一步都调用这个方法,如果每次都调用LLM会非常昂贵
        # 实际的漏洞检测在最后调用check_contract时进行
        return []
    
    def _generate_contract_skeleton(self, graph: nx.MultiDiGraph, contract_source: str, contract_name: str = None, visited_nodes: Set[int] = None) -> str:
        """
        生成合约骨架 (Global-Local Context Fusion)
        
        策略:
        1. 保留所有状态变量 (全局上下文)
        2. 保留Agent访问过的函数完整代码 (局部细节)
        3. 折叠未访问函数为签名 (降噪)
        
        参数:
            graph: CPG图 (包含访问信息)
            contract_source: 完整源码 (备用)
            contract_name: 合约名称
            visited_nodes: 访问过的节点ID集合
        
        返回:
            合约骨架字符串
        """
        if not self.slither:
            logger.warning("  Slither对象未初始化,使用完整源码")
            return contract_source
        
        try:
            if visited_nodes is None:
                # 如果未提供访问节点，默认使用所有节点（即完整代码）
                # 或者可以改为只使用入口点？不，保持原行为比较安全
                visited_nodes = self._extract_visited_nodes(graph)
            
            skeleton = self.skeleton_generator.generate_skeleton(
                slither_obj=self.slither,
                graph=graph,
                visited_nodes=visited_nodes,
                target_contract=contract_name
            )
            
            if not skeleton or len(skeleton) < 50:
                logger.warning("  骨架生成失败,使用完整源码")
                return contract_source
            
            return skeleton
            
        except Exception as e:
            logger.warning(f"  骨架生成异常: {e},使用完整源码")
            return contract_source
    
    def _extract_visited_nodes(self, graph: nx.MultiDiGraph) -> Set[int]:
        """
        从CPG图中提取所有节点ID
        
        注意: 这里提取所有节点作为"访问过的节点"
        在实际应用中,可以从ReAct Agent的推理历史中获取真正访问过的节点
        
        参数:
            graph: CPG图
        
        返回:
            节点ID集合
        """
        return set(graph.nodes())
    
    def _extract_key_paths(self, graph: nx.MultiDiGraph) -> List[Dict[str, Any]]:
        """提取图中的关键路径作为上下文"""
        logger.info("  正在扫描CPG节点...")
        key_paths = []
        
        # 找到所有敏感操作节点
        sensitive_nodes = []
        for node_id, data in graph.nodes(data=True):
            flags = data.get('flags', {})
            if (flags.get('is_sensitive_op') or 
                flags.get('has_external_call') or 
                flags.get('has_state_change')):
                sensitive_nodes.append(node_id)
        
        logger.info(f"  找到 {len(sensitive_nodes)} 个敏感操作节点")
        
        # 为每个敏感节点提取上下文路径
        max_paths = min(10, len(sensitive_nodes))
        logger.info(f"  提取前 {max_paths} 个节点的上下文路径...")
        
        for i, node_id in enumerate(sensitive_nodes[:max_paths], 1):
            # 获取前驱和后继
            predecessors = list(graph.predecessors(node_id))[:3]
            successors = list(graph.successors(node_id))[:3]
            
            path_nodes = predecessors + [node_id] + successors
            
            path_info = {
                'center_node': node_id,
                'nodes': []
            }
            
            for n in path_nodes:
                if n in graph.nodes:
                    node_data = graph.nodes[n]
                    path_info['nodes'].append({
                        'id': n,
                        'code': node_data.get('raw_view', {}).get('code', ''),
                        'function': node_data.get('function', ''),
                        'is_center': (n == node_id)
                    })
            
            key_paths.append(path_info)
            logger.debug(f"    路径{i}: 节点{node_id} ({len(path_info['nodes'])}个相关节点)")
        
        return key_paths
    
    def _extract_path_info(self, graph: nx.MultiDiGraph, path: List[int]) -> Dict[str, Any]:
        """提取路径的关键信息"""
        path_info = {
            'path_length': len(path),
            'nodes': [],
            'function': None,
            'contract': None
        }
        
        for node_id in path:
            node_data = graph.nodes[node_id]
            
            # 提取双视图信息
            raw_view = node_data.get('raw_view', {})
            canonical_view = node_data.get('canonical_view', {})
            
            node_info = {
                'id': node_id,
                'code': raw_view.get('code', ''),
                'semantics': raw_view.get('semantics', ''),
                'structure': canonical_view.get('structure', ''),
                'pattern': canonical_view.get('pattern', ''),
                'function': node_data.get('function', ''),
                'contract': node_data.get('contract', ''),
                'flags': node_data.get('flags', {})
            }
            
            path_info['nodes'].append(node_info)
            
            # 记录函数和合约信息
            if not path_info['function'] and node_info['function']:
                path_info['function'] = node_info['function']
            if not path_info['contract'] and node_info['contract']:
                path_info['contract'] = node_info['contract']
        
        return path_info
    
    def _analyze_contract_with_llm(
        self,
        contract_source: str,
        key_paths: List[Dict[str, Any]],
        contract_name: str = None,
        features: Dict[str, Any] = None,
        global_cases: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """使用大模型分析完整合约"""
        try:
            logger.info("  构建提示词...")
            prompt = self._build_contract_analysis_prompt(
                contract_source,
                key_paths,
                contract_name,
                features,
                global_cases,
            )
            
            system_prompt = self._get_system_prompt()
            print("\n==================== LLM 合约级分析 ====================")
            print("【System Prompt】")
            print(system_prompt)
            print("\n【User Prompt】")
            print(prompt)
            print("========================================================\n")
            logger.info(f"  系统提示词长度: {len(system_prompt)} 字符")
            logger.info(f"  用户提示词长度: {len(prompt)} 字符")
            logger.info("  系统提示词内容:\n%s", system_prompt)
            logger.info("  用户提示词内容:\n%s", prompt)
            
            self.stats['api_calls'] += 1
            
            logger.info(f"  正在调用 {self.model_name}...")
            logger.info(f"  API地址: {self.base_url}")
            
            try:
                response = self.client.chat.completions.create(
                    model=self.model_name,
                    messages=[
                        {
                            "role": "system",
                            "content": system_prompt
                        },
                        {
                            "role": "user",
                            "content": prompt
                        }
                    ],
                    temperature=0.3,
                    max_tokens=2000
                )
            except Exception as api_error:
                logger.error(f"  ✗ API调用失败: {api_error}")
                return []
            
            logger.info("  ✓ 收到LLM响应")
            
            # 解析响应
            result_text = response.choices[0].message.content
            logger.info(f"  响应长度: {len(result_text) if result_text else 0} 字符")
            
            if not result_text:
                logger.error("  ✗ LLM返回空响应!")
                logger.error(f"  响应对象: {response}")
                logger.error(f"  choices: {response.choices}")
                if hasattr(response.choices[0], 'finish_reason'):
                    logger.error(f"  finish_reason: {response.choices[0].finish_reason}")
                return []
            
            logger.info("  正在解析JSON响应...")
            
            violations = self._parse_llm_response(result_text, {'contract_name': contract_name})
            
            logger.info(f"  ✓ 解析完成,发现 {len(violations)} 个漏洞")
            
            return violations
            
        except Exception as e:
            logger.error(f"LLM分析失败: {e}")
            import traceback
            logger.error(traceback.format_exc())
            return []
    
    def _analyze_with_llm(self, path_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """使用大模型分析路径"""
        try:
            prompt = self._build_analysis_prompt(path_info)
            system_prompt = self._get_system_prompt()
            print("\n==================== LLM 路径级分析 ====================")
            print("【System Prompt】")
            print(system_prompt)
            print("\n【User Prompt】")
            print(prompt)
            print("========================================================\n")
            logger.info("  路径级分析用户提示词长度: %d 字符", len(prompt))
            logger.info("  路径级分析用户提示词内容:\n%s", prompt)
            logger.info("  路径级分析系统提示词长度: %d 字符", len(system_prompt))
            logger.info("  路径级分析系统提示词内容:\n%s", system_prompt)
            self.stats['api_calls'] += 1
            
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {
                        "role": "system",
                        "content": system_prompt
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                temperature=0.3,  # 降低温度,提高确定性
                max_tokens=1000
            )
            
            # 解析响应
            result_text = response.choices[0].message.content
            violations = self._parse_llm_response(result_text, path_info)
            
            return violations
            
        except Exception as e:
            logger.error(f"LLM分析失败: {e}")
            return []
    
    def _get_system_prompt(self) -> str:
        """获取系统提示词 - 顶级期刊水平"""
        return """You are a world-class smart contract security auditor with expertise in formal verification, symbolic execution, and vulnerability detection. Your analysis will be used in academic research for top-tier security conferences (IEEE S&P, USENIX Security, CCS, NDSS).

# ANALYSIS METHODOLOGY

## Phase 1: Code Comprehension
1. Read the ENTIRE contract source code carefully
2. Understand the business logic and intended behavior
3. Identify all state variables, functions, and modifiers
4. Map out the control flow and data flow
5. Note any security patterns already implemented

## Phase 2: Vulnerability Detection (SmartBugs-Curated Taxonomy)

### 1. Reentrancy (CWE-841)
**Definition:**
The contract calls an external address or contract before completing critical state updates. An attacker can recursively call back into the original function via the fallback function, executing sensitive operations (e.g., withdraw) multiple times before the state is updated, leading to asset theft.

**Detection Criteria:**
- External calls (call, delegatecall, send, transfer) followed by state changes
- Violation of Checks-Effects-Interactions (CEI) pattern
- Missing reentrancy guards (e.g., nonReentrant modifier)

**Analysis Steps:**
- Trace all external calls in the contract
- Check if state variables are modified AFTER external calls
- Verify if reentrancy guards are properly implemented
- Consider cross-function reentrancy scenarios

### 2. Access Control (CWE-284)
**Definition:**
The contract lacks proper permission checks for critical functions or sensitive state variables. This allows unauthorized users or attackers to execute privileged operations (e.g., changing ownership, transferring funds, self-destructing the contract) that should be restricted to admins or specific roles.

**Detection Criteria:**
- Sensitive operations without permission checks
- Incorrect use of tx.origin instead of msg.sender
- Missing or incorrect modifiers (onlyOwner, onlyAdmin)
- Improper function visibility (public instead of internal/private)

**Analysis Steps:**
- Identify all privileged operations (withdraw, mint, burn, pause, etc.)
- Check if each operation has proper access control
- Verify modifier implementations are correct
- Check for tx.origin usage (always vulnerable)

### 3. Arithmetic Issues (CWE-190, CWE-191)
**Definition:**
Integer overflows or underflows cause incorrect calculation results. Common in Solidity versions prior to 0.8.0. Attackers can exploit this to bypass balance checks, generate abnormally large values, or trigger logic errors.

**Detection Criteria:**
- Integer overflow/underflow in Solidity < 0.8.0 without SafeMath
- Unchecked arithmetic operations in unchecked{} blocks
- Division by zero without validation
- Precision loss in division operations

**Analysis Steps:**
- Check Solidity version (< 0.8.0 requires SafeMath)
- Identify all arithmetic operations (+, -, *, /, %, **)
- Check if operations are in unchecked{} blocks
- Verify divisor validation before division

### 4. Unchecked Low-Level Calls (CWE-252)
**Definition:**
The contract uses low-level calls like call, delegatecall, or send but fails to check the return value. If the external call fails, the contract continues execution, leading to potential fund loss or state inconsistency.

**Detection Criteria:**
- call/delegatecall/send return value not checked
- Missing error handling for failed calls
- Delegatecall to untrusted contracts (storage collision risk)

**Analysis Steps:**
- Find all low-level calls: call(), delegatecall(), send()
- Check if return value (bool success) is validated
- For delegatecall, verify target contract is trusted
- Check if failures are properly handled

### 5. Denial of Service (DoS) (CWE-400)
**Definition:**
Attackers disable the contract's critical functionality permanently or temporarily. Examples include constructing addresses that reject Ether transfers, consuming excessive Gas (block gas limit attacks), or jamming loops, preventing normal contract execution.

**Detection Criteria:**
- Unbounded loops over dynamic arrays
- External calls in loops (gas griefing)
- Reliance on external contract availability
- Block gas limit attacks

**Analysis Steps:**
- Identify all loops (for, while)
- Check if loop bounds are user-controlled
- Check for external calls inside loops
- Verify gas consumption is bounded

### 6. Bad Randomness (CWE-330)
**Definition:**
The contract generates random numbers using predictable or manipulable on-chain variables (e.g., block.timestamp, blockhash, block.number). Attackers or miners can manipulate these values to control the outcome.

**Detection Criteria:**
- Using block.timestamp as randomness source
- Using blockhash() for randomness
- Using block.difficulty or block.number
- Any miner-manipulable values for randomness

**Analysis Steps:**
- Identify sources of randomness
- Verify if they are miner-manipulable
- Check for Commit-Reveal schemes or Chainlink VRF usage

### 7. Time Manipulation (CWE-829)
**Definition:**
The contract relies on block timestamps for critical logic or state updates. Miners can manipulate the timestamp within a certain range (approx. 15-900 seconds) to trigger specific conditions prematurely or delay them.

**Detection Criteria:**
- Critical logic depending on block.timestamp or now
- Time constraints that are too tight (< 15 seconds)

**Analysis Steps:**
- Identify usage of block.timestamp
- Assess if minor timestamp manipulation affects business logic
- Check for "Gameable" time constraints

### 8. Front Running (CWE-362)
**Definition:**
Attackers observe pending transactions in the mempool and submit their own transactions with higher gas fees to get executed first. This allows them to profit unfairly, e.g., by buying tokens before a large purchase or manipulating transaction ordering.

**Detection Criteria:**
- Transactions that can be front-run (e.g., solving a puzzle, buying tokens)
- State changes that depend on transaction ordering
- Lack of Commit-Reveal schemes

**Analysis Steps:**
- Identify race conditions
- Check if transaction ordering affects the outcome
- Assess economic incentives for front-running

### 9. Short Address Attack
**Definition:**
Due to insufficient validation of ABI encoding and parameter length, attackers construct address parameters with abnormal lengths, causing subsequent parameters to be shifted. This can bypass checks or tamper with transaction amounts (mostly fixed in newer Solidity/Web3 versions).

**Detection Criteria:**
- Missing payload size checks (msg.data.length) in older contracts
- Use of older ERC20 implementations

**Analysis Steps:**
- Check Solidity version
- Check for `onlyPayloadSize` modifier or similar checks

### 10. Delegatecall Injection (CWE-829)
**Definition:**
The contract incorrectly uses delegatecall to invoke untrusted contract code. This allows the external code to execute in the context of the calling contract, potentially modifying storage variables, taking over control, or stealing assets.

**Detection Criteria:**
- delegatecall to user-controlled addresses
- delegatecall to untrusted contracts

**Analysis Steps:**
- Identify all delegatecall usages
- specific check if the target address is user-controllable

### 11. Uninitialized Storage Pointer (CWE-824)
**Definition:**
The contract uses uninitialized storage reference variables, which default to slot 0 (or other critical slots). Attackers can exploit this to modify critical contract state (e.g., owner) or overwrite important data.

**Detection Criteria:**
- Uninitialized local storage variables (structs, arrays, mappings)

**Analysis Steps:**
- Identify local variables with storage location
- Verify they are properly initialized before use

### 12. Transaction Ordering Dependency (TOD)
**Definition:**
The execution result depends on the order of transactions in a block. Miners or attackers can manipulate this order to cause state inconsistencies or gain unfair economic advantages. (Often related to Front Running).

**Detection Criteria:**
- State dependency on order of execution (e.g., price updates vs. trades)

**Analysis Steps:**
- Analyze dependencies between transactions
- Check for protection mechanisms

### 13. Gas Limit Issues
**Definition:**
Contract logic relies on fixed or unpredictable gas consumption (e.g., unbounded loops). Attackers can consume gas or create abnormal execution paths, causing the contract to fail (Out of Gas) and become unusable.

**Detection Criteria:**
- Loops with unbounded iterations
- High gas consumption operations

**Analysis Steps:**
- Analyze loop bounds
- Estimate gas consumption for worst-case scenarios

### 14. Other / Unknown
**Definition:**
Vulnerabilities that do not fit into the above categories or are unknown types.

**Analysis Steps:**
- Identify any other logical errors or security risks not covered above.

## Phase 3: Reporting Requirements
For EACH detected vulnerability, you MUST provide:
1. **Violation Type**: Use the exact names from the categories above (e.g., "Reentrancy", "Access Control").
2. **Severity**: CRITICAL, HIGH, MEDIUM, LOW, or INFO.
3. **Confidence**: HIGH, MEDIUM, or LOW.
4. **Description**: A clear explanation of the vulnerability.
5. **Location**: Function name and line numbers.
6. **Evidence**: Quote the specific code that causes the vulnerability.
7. **Recommendation**: How to fix it (e.g., "Add nonReentrant modifier").

IMPORTANT:
- Be precise with line numbers.
- If no vulnerabilities are found, return an empty list.
- Focus on High/Critical severity issues first.

## Phase 4: Severity Guidelines

**CRITICAL:**
- Direct loss of funds
- Complete contract takeover
- Irreversible state corruption

**HIGH:**
- Conditional loss of funds
- Privilege escalation
- Significant DoS

**MEDIUM:**
- Griefing attacks
- Minor fund lock
- Temporary DoS

**LOW:**
- Best practice violations
- Informational findings
- Gas optimization

## Phase 5: Confidence Scoring

**HIGH (90-100%):**
- Clear violation of security pattern
- Concrete exploit path exists
- No mitigating factors

**MEDIUM (60-89%):**
- Likely vulnerability
- Exploit requires specific conditions
- Some mitigating factors present

**LOW (30-59%):**
- Potential issue
- Requires further investigation
- Strong mitigating factors

## OUTPUT FORMAT (JSON)

```json
{
  "has_vulnerability": true/false,
  "vulnerabilities": [
    {
      "type": "Exact vulnerability type from 9 categories",
      "severity": "CRITICAL/HIGH/MEDIUM/LOW",
      "confidence": "HIGH/MEDIUM/LOW",
      "cwe_id": "CWE-XXX",
      "location": {
        "function": "function name",
        "lines": [line numbers]
      },
      "description": "Detailed technical description of the vulnerability",
      "evidence": "Concrete code evidence with line numbers",
      "exploit_scenario": "Step-by-step attack scenario",
      "impact": "Quantified impact (e.g., 'attacker can drain all ETH')",
      "recommendation": "Specific fix with code example"
    }
  ],
  "analysis_summary": {
    "total_functions_analyzed": N,
    "security_patterns_found": ["pattern1", "pattern2"],
    "code_quality": "assessment"
  }
}
```

## CRITICAL REQUIREMENTS

1. **NO FALSE POSITIVES**: Only report CONFIRMED vulnerabilities
2. **PROVIDE EVIDENCE**: Every finding must have concrete code evidence
3. **EXPLOIT PATH**: Describe exact steps to exploit
4. **CONSIDER CONTEXT**: Account for all security measures (modifiers, requires, etc.)
5. **ACADEMIC RIGOR**: Analysis must be reproducible and verifiable

## EXAMPLE OF HIGH-QUALITY FINDING

```json
{
  "type": "Reentrancy",
  "severity": "CRITICAL",
  "confidence": "HIGH",
  "cwe_id": "CWE-841",
  "location": {
    "function": "withdraw",
    "lines": [45, 47, 49]
  },
  "description": "The withdraw() function violates the Checks-Effects-Interactions pattern by updating the user's balance (line 49) AFTER making an external call (line 47). This allows an attacker to re-enter the function before the balance is updated.",
  "evidence": "Line 45: require(balances[msg.sender] >= amount)\nLine 47: (bool success,) = msg.sender.call{value: amount}(\"\")\nLine 49: balances[msg.sender] -= amount\n\nThe state change (line 49) occurs after the external call (line 47), violating CEI pattern.",
  "exploit_scenario": "1. Attacker calls withdraw(100 ETH)\n2. Contract sends 100 ETH to attacker (line 47)\n3. Attacker's fallback function calls withdraw(100 ETH) again\n4. Balance check passes (line 45) because balance not yet updated\n5. Contract sends another 100 ETH\n6. Repeat until contract is drained\n7. Finally, balance is updated (line 49)",
  "impact": "Attacker can drain the entire contract balance. If contract holds 1000 ETH and attacker has 100 ETH balance, they can steal all 1000 ETH.",
  "recommendation": "Follow CEI pattern:\n\nfunction withdraw(uint256 amount) external {\n    require(balances[msg.sender] >= amount);\n    balances[msg.sender] -= amount;  // Effects BEFORE Interactions\n    (bool success,) = msg.sender.call{value: amount}(\"\");\n    require(success);\n}\n\nOR use ReentrancyGuard:\n\nfunction withdraw(uint256 amount) external nonReentrant {\n    // existing code\n}"
}
```

Remember: Your analysis will be peer-reviewed by top security researchers. Maintain the highest standards of rigor and precision."""
    
    def _extract_contract_features(self, graph: nx.MultiDiGraph, contract_source: str) -> Dict[str, Any]:
        features = {
            'has_external_call': False,
            'has_state_change': False,
            'has_owner': False,
            'solidity_version': '0.8.0',
            'has_arithmetic': False,
            'uses_block_timestamp': False,
            'uses_block_hash': False,
            'uses_block_difficulty': False,
            'has_delegatecall': False,
            'delegatecall_to_user_input': False,
            'has_low_level_call': False,
            'has_loops': False,
            'has_unbounded_loops': False,
            'has_assembly': False,
            'has_selfdestruct': False,
            'uses_tx_origin': False,
            'has_unchecked_block': False,
            'has_unchecked_return': False,
            'has_sensitive_functions': False,
            'has_address_params': False,
            'critical_time_logic': False,
            'state_dependency_on_tx_order': False,
            'has_uninitialized_storage': False,
        }

        lower_source = contract_source.lower()
        if 'owner' in lower_source or 'auth' in lower_source:
            features['has_owner'] = True
        if 'delegatecall' in lower_source:
            features['has_delegatecall'] = True
        if 'assembly' in lower_source:
            features['has_assembly'] = True
        if 'selfdestruct' in lower_source or 'suicide' in lower_source:
            features['has_selfdestruct'] = True
        if 'block.timestamp' in lower_source or ' now ' in lower_source:
            features['uses_block_timestamp'] = True
        if 'blockhash' in lower_source:
            features['uses_block_hash'] = True
        if 'block.difficulty' in lower_source:
            features['uses_block_difficulty'] = True
        if 'for (' in lower_source or 'while (' in lower_source:
            features['has_loops'] = True
        if 'tx.origin' in lower_source:
            features['uses_tx_origin'] = True
        if 'unchecked {' in lower_source:
            features['has_unchecked_block'] = True
        if 'function transfer(' in lower_source or 'function withdraw(' in lower_source or 'emergencywithdraw' in lower_source:
            features['has_sensitive_functions'] = True
        if ' address ' in lower_source or ' address[' in lower_source:
            features['has_address_params'] = True
        if 'block.timestamp + ' in lower_source or ' >= block.timestamp' in lower_source:
            features['critical_time_logic'] = True
        if 'updateprice' in lower_source and 'buytokens' in lower_source:
            features['state_dependency_on_tx_order'] = True

        import re
        version_match = re.search(r'pragma\s+solidity\s+[\^><=]*\s*(\d+\.\d+\.\d+)', contract_source)
        if version_match:
            features['solidity_version'] = version_match.group(1)

        for _, data in graph.nodes(data=True):
            flags = data.get('flags', {})
            if flags.get('has_external_call'):
                features['has_external_call'] = True
            if flags.get('has_state_change'):
                features['has_state_change'] = True

            code = data.get('raw_view', {}).get('code', '').lower()
            if 'call.value' in code or '.call(' in code:
                features['has_low_level_call'] = True
            if '+' in code or '-' in code or '*' in code or '/' in code:
                features['has_arithmetic'] = True
            if 'for (' in code or 'while (' in code:
                features['has_loops'] = True
                if '.length' in code:
                    features['has_unbounded_loops'] = True
            if 'delegatecall' in code and '(' in code:
                features['delegatecall_to_user_input'] = True

        return features

    def _build_contract_analysis_prompt(self, contract_source: str, key_paths: List[Dict[str, Any]], contract_name: str = None, features: Dict[str, Any] = None, global_cases: Optional[List[Dict[str, Any]]] = None) -> str:
        """构建合约分析提示词 - 顶级期刊水平 (Enhanced with Dynamic Patterns)"""
        prompt_parts = []
        
        prompt_parts.append("# SMART CONTRACT SECURITY AUDIT REQUEST\n")
        
        if contract_name:
            prompt_parts.append(f"**Contract Name:** {contract_name}")
        
        prompt_parts.append(f"**Analysis Type:** Comprehensive Security Audit")
        prompt_parts.append(f"**Target:** All 14 vulnerability categories (SmartBugs-Curated Taxonomy)")
        prompt_parts.append(f"**Standard:** Top-tier security conference (IEEE S&P, USENIX Security, CCS, NDSS)\n")
        
        prompt_parts.append("="*80)
        prompt_parts.append("## COMPLETE SOURCE CODE")
        prompt_parts.append("="*80)
        prompt_parts.append("```solidity")
        prompt_parts.append(contract_source)
        prompt_parts.append("```")
        prompt_parts.append("="*80)
        
        if key_paths:
            prompt_parts.append("\n## CODE PROPERTY GRAPH (CPG) - KEY EXECUTION PATHS")
            prompt_parts.append("="*80)
            prompt_parts.append("The following paths highlight critical operations identified by static analysis:")
            prompt_parts.append("(Use these as CONTEXT to guide your analysis, but analyze the ENTIRE contract)\n")
            
            for i, path in enumerate(key_paths, 1):
                prompt_parts.append(f"### Path {i} (Center Node: {path['center_node']})")
                for j, node in enumerate(path['nodes'], 1):
                    marker = " ⭐ CRITICAL" if node.get('is_center') else ""
                    prompt_parts.append(f"  {j}. [{node['function']}] `{node['code']}`{marker}")
                prompt_parts.append("")
            
            prompt_parts.append("="*80)
        
        if global_cases:
            prompt_parts.append("\n## KNOWLEDGE BASE ANALOGY CASES")
            prompt_parts.append("="*80)
            prompt_parts.append("The following real-world vulnerability cases were retrieved based on structural similarity between this contract's critical subgraphs and patterns in the SmartBugs-derived knowledge base. Use them as analogies to guide your reasoning, but always verify against the actual code above.\n")
            for i, case in enumerate(global_cases, 1):
                prompt_parts.append(f"### Case {i}: {case.get('cve_id', 'UNKNOWN')}")
                prompt_parts.append(f"- Vulnerability Type: {case.get('vulnerability_type', 'N/A')}")
                prompt_parts.append(f"- Severity: {case.get('severity', 'N/A')}")
                desc = case.get('description') or ""
                if desc:
                    prompt_parts.append(f"- Description: {desc}")
                pattern = case.get('vulnerable_pattern') or case.get('canonical_pattern') or ""
                if pattern:
                    prompt_parts.append("\nRelevant pattern snippet:")
                    prompt_parts.append("```solidity")
                    prompt_parts.append(pattern.strip())
                    prompt_parts.append("```")
                fix = case.get('fix_suggestion') or ""
                if fix:
                    prompt_parts.append("\nSuggested mitigation (from prior case):")
                    prompt_parts.append(fix.strip())
                prompt_parts.append("")
            prompt_parts.append("="*80)
        
        prompt_parts.append("\n## ANALYSIS INSTRUCTIONS")
        prompt_parts.append("="*80)
        prompt_parts.append("""
Follow the methodology defined in the system prompt:

**Phase 1: Code Comprehension**
- Read the ENTIRE contract source code above
- Understand business logic, state variables, functions, modifiers
- Map control flow and data flow
""")

        # Dynamic Phase 2 Generation
        if features:
            # Select relevant patterns based on features
            selected_cats = self.pattern_loader.select_patterns_by_contract(features)
            # Generate the prompt section
            patterns_prompt = self.pattern_loader.get_full_analysis_prompt(selected_cats)
            
            prompt_parts.append("\n**Phase 2: Vulnerability Detection (SmartBugs-Curated Taxonomy)**")
            prompt_parts.append("Systematically check for the following RELEVANT vulnerabilities based on contract features:\n")
            prompt_parts.append(patterns_prompt)
            prompt_parts.append("\n(Also check for any other vulnerabilities not listed above if you find suspicious logic)\n")
        else:
            # Fallback to static list if no features provided (should not happen)
            prompt_parts.append("""
**Phase 2: Vulnerability Detection**
Systematically check ALL 14 vulnerability categories:
1. Reentrancy (CWE-841)
2. Access Control (CWE-284)
3. Arithmetic Issues (CWE-190, CWE-191)
4. Unchecked Low-Level Calls (CWE-252)
5. Denial of Service (CWE-400)
6. Bad Randomness (CWE-330)
7. Time Manipulation (CWE-829)
8. Front Running (CWE-362)
9. Short Address Attack (CWE-20)
10. Delegatecall Injection (CWE-829)
11. Uninitialized Storage Pointer (CWE-824)
12. Transaction Ordering Dependency (TOD)
13. Gas Limit Issues
14. Other / Unknown
""")

        prompt_parts.append("""
**Phase 3: Evidence Collection**
For EACH vulnerability found:
- Provide exact line numbers
- Show concrete code evidence
- Describe step-by-step exploit scenario
- Quantify impact
- Suggest specific fix with code

**Phase 4: Quality Assurance**
- NO FALSE POSITIVES: Only report CONFIRMED vulnerabilities
- Consider ALL security measures (modifiers, requires, checks)
- Verify exploit path is actually feasible
- Assign accurate confidence scores

**Output Format:**
Return a JSON object following the exact schema in the system prompt.
Include exploit_scenario, impact, and recommendation for each finding.
""")
        prompt_parts.append("="*80)
        
        prompt_parts.append("\n## CRITICAL REQUIREMENTS")
        prompt_parts.append("="*80)
        prompt_parts.append("""
- Analyze the COMPLETE source code, not just the highlighted paths
- Provide LINE NUMBERS for all findings
- Include EXPLOIT SCENARIOS with step-by-step attack flow
- Quantify IMPACT (e.g., "can drain X ETH", "can mint unlimited tokens")
- Suggest CONCRETE FIXES with code examples
- Consider EXISTING SECURITY MEASURES (do not report false positives)
- Assign ACCURATE CONFIDENCE scores (HIGH/MEDIUM/LOW)
- Use ACADEMIC RIGOR - findings must be reproducible and verifiable

This analysis will be used in peer-reviewed academic research.
Maintain the highest standards of precision and rigor.
""")
        prompt_parts.append("="*80)
        
        prompt_parts.append("\nBegin your comprehensive security analysis now.")
        
        return "\n".join(prompt_parts)
    
    def _build_analysis_prompt(self, path_info: Dict[str, Any]) -> str:
        """构建分析提示词"""
        prompt_parts = []
        
        prompt_parts.append(f"请分析以下代码路径是否存在安全漏洞:\n")
        prompt_parts.append(f"合约: {path_info.get('contract', 'Unknown')}")
        prompt_parts.append(f"函数: {path_info.get('function', 'Unknown')}")
        prompt_parts.append(f"路径长度: {path_info['path_length']}个节点\n")
        
        prompt_parts.append("代码路径:\n")
        for i, node in enumerate(path_info['nodes'], 1):
            prompt_parts.append(f"\n节点{i} (ID: {node['id']}):")
            prompt_parts.append(f"  代码: {node['code']}")
            prompt_parts.append(f"  语义: {node['semantics']}")
            prompt_parts.append(f"  结构: {node['structure']}")
            
            # 添加标志信息
            flags = node.get('flags', {})
            if flags:
                flag_strs = []
                if flags.get('has_external_call'):
                    flag_strs.append("外部调用")
                if flags.get('has_state_change'):
                    flag_strs.append("状态变更")
                if flags.get('is_sensitive_op'):
                    flag_strs.append("敏感操作")
                if flag_strs:
                    prompt_parts.append(f"  标志: {', '.join(flag_strs)}")
        
        prompt_parts.append("\n\n请分析这个路径是否存在漏洞,并以JSON格式返回结果。")
        
        return "\n".join(prompt_parts)
    
    def _parse_llm_response(self, response_text: str, context: Dict[str, Any]) -> List[Dict[str, Any]]:
        """解析大模型响应 - 支持顶级期刊格式"""
        try:
            # 检查响应是否为空
            if not response_text or not response_text.strip():
                logger.warning("LLM返回空响应")
                return []
            
            # 尝试提取JSON
            # 直接尝试找到JSON对象(不处理markdown代码块,因为LLM直接返回JSON)
            json_start = response_text.find("{")
            json_end = response_text.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                json_text = response_text[json_start:json_end]
            else:
                logger.error("无法在响应中找到JSON对象")
                return []
            
            # 清理控制字符
            import re
            # 移除所有控制字符,但保留换行符、制表符和回车符
            json_text = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', '', json_text)
            
            result = json.loads(json_text)
            
            # 转换为标准格式 (支持新的详细格式)
            violations = []
            if result.get('has_vulnerability', False):
                for vuln in result.get('vulnerabilities', []):
                    # 提取位置信息
                    location = vuln.get('location', {})
                    
                    violation = {
                        'violation_type': vuln.get('type', 'UNKNOWN'),
                        'severity': vuln.get('severity', 'MEDIUM'),
                        'confidence': vuln.get('confidence', 'MEDIUM'),
                        'cwe_id': vuln.get('cwe_id', ''),
                        'description': vuln.get('description', ''),
                        'evidence': vuln.get('evidence', ''),
                        'exploit_scenario': vuln.get('exploit_scenario', ''),
                        'impact': vuln.get('impact', ''),
                        'recommendation': vuln.get('recommendation', ''),
                        'location': {
                            'function': location.get('function', ''),
                            'lines': location.get('lines', []),
                            'contract': context.get('contract_name', '')
                        }
                    }
                    violations.append(violation)
            
            # 记录分析摘要
            if result.get('analysis_summary'):
                logger.info(f"分析摘要: {result['analysis_summary']}")
            
            return violations
            
        except json.JSONDecodeError as e:
            logger.error(f"解析LLM响应失败: {e}")
            logger.debug(f"响应内容: {response_text[:500]}...")
            return []
        except Exception as e:
            logger.error(f"处理LLM响应时出错: {e}")
            return []
    
    def check_node(self, graph: nx.MultiDiGraph, node_id: int) -> List[Dict[str, Any]]:
        """
        检查单个节点
        
        参数:
            graph: 代码属性图
            node_id: 节点ID
        
        返回:
            违规列表
        """
        return self.check_path(graph, [node_id])
    
    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return self.stats.copy()


class LLMConstraintGenerator:
    def __init__(self, api_key: str = None, base_url: str = None, model_name: str = None, slither_obj=None):
        self._checker = LLMSymbolicChecker(
            api_key=api_key,
            base_url=base_url,
            model_name=model_name,
            slither_obj=slither_obj,
        )

    def generate_contract_constraints(
        self,
        contract_source: str,
        graph: nx.MultiDiGraph,
        contract_name: str = None,
        visited_nodes: Set[int] = None,
        global_cases: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        return self._checker.check_contract(
            contract_source,
            graph,
            contract_name,
            visited_nodes=visited_nodes,
            global_cases=global_cases,
        )

    def get_stats(self) -> Dict[str, Any]:
        return self._checker.get_stats()
