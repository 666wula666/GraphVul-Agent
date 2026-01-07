"""
ReasoningAgent推理引擎模块 - 集成检索的智能合约分析Agent

功能：
1. 实现ReAct推理循环（Thought → Retrieve → Action → Observation）
2. 集成OpenRouter API进行LLM推理
3. 管理推理历史，防止循环
4. 解析LLM输出并执行动作
5. 生成最终的漏洞检测报告

作者：GraphLog-Agent Team
日期：2025
"""

import os
import time
import json
import random
from typing import Dict, List, Any, Optional, Tuple
from openai import OpenAI
import logging

from src.core.environment import GraphEnv
from src.agent.prompts import PromptTemplate

logger = logging.getLogger(__name__)


class ReasoningAgent:
    """
    推理引擎（集成类比推理）
    
    推理循环：
    1. Observation: 获取当前节点信息 + 检索相似案例
    2. Thought: 基于观察和检索结果进行推理
    3. Action: 选择下一步动作
    4. Repeat until VERDICT
    """
    
    def __init__(self, env: GraphEnv, config: Dict[str, Any]):
        """
        初始化ReasoningAgent
        
        参数：
            env: 图遍历环境
            config: 配置字典，包含模型参数等
        """
        self.env = env
        self.config = config
        self.prompt_template = PromptTemplate()
        
        # 初始化OpenAI客户端（兼容OpenRouter）
        model_config = config.get('model', {})
        api_key = model_config.get('api_key') or os.getenv('OPENROUTER_API_KEY') or os.getenv('OPENAI_API_KEY', '')
        base_url = model_config.get('base_url') or os.getenv('OPENAI_BASE_URL') or os.getenv('BASE_URL') or 'https://llm.onerouter.pro/v1'
        self.client = OpenAI(
            api_key=api_key,
            base_url=base_url
        )
        
        self.model_name = model_config.get('model_name') or os.getenv('MODEL_NAME') or os.getenv('DEFAULT_MODEL_NAME') or 'gpt-4o'
        self.temperature = model_config.get('temperature', 0.7)
        self.max_tokens = model_config.get('max_tokens', 2000)
        self.timeout = model_config.get('timeout', 60)
        
        agent_config = config.get('agent', {})
        self.max_steps = agent_config.get('max_steps', 50)
        self.enable_loop_detection = agent_config.get('enable_loop_detection', True)
        evolution_config = config.get('evolution', {})
        self.enable_evolution = bool(evolution_config.get('enable_evolution', False))
        self.evolution_pattern_path = evolution_config.get(
            'pattern_path',
            'knowledge_base/evolution_patterns.json'
        )
        
        self.reasoning_trace = []
        self.action_history = []
        self.loop_detection = {}
        self.loop_warning = None
        self.stats = {
            'total_steps': 0,
            'api_calls': 0,
            'total_tokens': 0,
            'start_time': None,
            'end_time': None
        }
        self.verification_tasks: List[Dict[str, Any]] = []
        self.evolution_patterns: List[Dict[str, Any]] = []
        self._load_evolution_patterns()
    
    def run(self, start_node: Optional[int] = None) -> Dict[str, Any]:
        """
        运行完整的审计流程
        
        参数：
            start_node: 起始节点ID（可选）
        
        返回：
            审计结果字典
        """
        logger.info("=" * 60)
        logger.info("开始智能合约安全审计")
        logger.info("=" * 60)
        
        self.stats['start_time'] = time.time()
        self.verification_tasks = []
        
        # 重置环境
        observation = self.env.reset(start_node)
        
        logger.info(f"起始节点: {observation['current_node']['id']}")
        logger.info(f"函数: {observation['current_node']['function']}")
        
        done = False
        
        while not done and self.stats['total_steps'] < self.max_steps:
            step_num = self.stats['total_steps'] + 1
            logger.info(f"\n{'='*60}")
            logger.info(f"步骤 {step_num}/{self.max_steps}")
            logger.info(f"{'='*60}")
            
            # 1. 生成推理和动作
            action = self._generate_action(observation, warning=self.loop_warning)
            self.loop_warning = None  # 重置警告
            
            if action is None:
                logger.error("无法生成有效动作，终止推理")
                break
            
            # 2. 记录推理轨迹
            self._record_step(observation, action)
            
            if action['type'] == 'VERDICT':
                logger.info("ReasoningAgent请求终止推理（不输出最终漏洞判决）")
                verdict_payload = action.get('verdict', {}) or {}
                path_nodes = [step['node_id'] for step in self.reasoning_trace]
                verification_target_raw = verdict_payload.get('verification_target', '')
                vt: Dict[str, Any] = {}
                if isinstance(verification_target_raw, str) and verification_target_raw:
                    try:
                        vt = json.loads(verification_target_raw)
                    except Exception:
                        vt = {}
                constraint_type = self._normalize_constraint_type(vt)
                data_dependency = self._extract_task_data_dependency(path_nodes)
                task = {
                    'entry_node': observation['current_node']['id'],
                    'path': path_nodes,
                    'verification_target': verdict_payload.get('verification_target', ''),
                    'reasoning_summary': verdict_payload.get('reasoning_summary', action.get('thought', '')),
                    'constraint_type': constraint_type,
                    'data_dependency': data_dependency
                }
                task_score = self._generate_task_score(task)
                task['task_score'] = task_score
                self.verification_tasks.append(task)
                done = True
                break
            
            # 4. 检查循环 (可选：检测+惩罚+恢复)
            if self.enable_loop_detection:
                loop_status = self._detect_loop_status(observation['current_node']['id'], action)
                
                if loop_status == 'CRITICAL':
                    logger.warning(f"检测到严重死循环 (Step {step_num})，执行强制随机游走策略...")
                    action = self._force_random_walk(observation)
                    self.loop_warning = "⚠️ 系统警告: 检测到严重死循环，已强制执行随机跳转。请不要重复之前的无效路径！"
                
                elif loop_status == 'WARNING':
                    logger.warning(f"检测到潜在循环 (Step {step_num})，添加警告信息...")
                    self.loop_warning = "⚠️ 警告: 你似乎在重复访问相同的节点或执行相同的动作。请尝试使用 Move_Backward 回退，或 Jump_to_Function 跳转到其他区域，避免陷入死循环！"
            
            # 5. 执行动作
            try:
                observation, done, info = self.env.step(action)
                
                if not done:
                    logger.info(f"动作执行成功: {action['type']}")
                    if 'moved_to' in info:
                        logger.info(f"  移动到节点: {info['moved_to']}")
                else:
                    logger.warning(f"动作执行失败或达到终止条件: {info}")
                    
            except Exception as e:
                logger.error(f"执行动作时出错: {e}")
                break
            
            self.stats['total_steps'] += 1
        
        # 记录结束时间
        self.stats['end_time'] = time.time()
        self.stats['duration'] = self.stats['end_time'] - self.stats['start_time']
        
        result = self._generate_report(None)
        
        logger.info("\n" + "=" * 60)
        logger.info("审计完成")
        logger.info("=" * 60)
        logger.info(f"总步数: {self.stats['total_steps']}")
        logger.info(f"API调用: {self.stats['api_calls']}")
        logger.info(f"总Token: {self.stats['total_tokens']}")
        logger.info(f"耗时: {self.stats['duration']:.2f}秒")
        
        return result
    
    def _load_evolution_patterns(self):
        path = self.evolution_pattern_path
        if not path:
            self.evolution_patterns = []
            return
        try:
            from pathlib import Path
            p = Path(path)
            if not p.exists():
                self.evolution_patterns = []
                return
            with open(p, 'r', encoding='utf-8') as f:
                data = json.load(f)
            if isinstance(data, list):
                self.evolution_patterns = data
            else:
                self.evolution_patterns = []
        except Exception as e:
            logger.warning(f"加载演化模式失败: {e}")
            self.evolution_patterns = []
    
    def _normalize_constraint_type(self, vt: Dict[str, Any]) -> str:
        if not isinstance(vt, dict):
            return ''
        suspected = str(vt.get('suspected_vulnerability_type', '')).lower()
        related = vt.get('related_constraints') or []
        related_lower = [str(x).lower() for x in related]
        if (
            'reentrancy' in suspected
            or 'cei_pattern' in suspected
            or any('reentrancy' in x or 'cei' in x for x in related_lower)
        ):
            return 'reentrancy.external_call_before_state_update'
        if (
            'access_control_missing' in suspected
            or 'access control' in suspected
            or any('access_control' in x or 'access control' in x for x in related_lower)
        ):
            return 'state_dependent_access_control'
        return ''
    
    def _extract_task_data_dependency(self, path_nodes: List[int]) -> List[str]:
        deps = set()
        graph = getattr(self.env, 'graph', None)
        if graph is None:
            return []
        for node_id in path_nodes:
            if node_id not in graph.nodes:
                continue
            node_data = graph.nodes[node_id]
            raw_view = node_data.get('raw_view', {})
            identifiers = raw_view.get('identifiers', {})
            vars_read = identifiers.get('variables_read', node_data.get('variables_read', []))
            vars_written = identifiers.get('variables_written', node_data.get('variables_written', []))
            for name in vars_read or []:
                deps.add(str(name))
            for name in vars_written or []:
                deps.add(str(name))
        return sorted(deps)
    
    def _generate_task_score(self, task: Dict[str, Any]) -> float:
        base_score = 1.0
        if not self.enable_evolution or not self.evolution_patterns:
            return base_score
        bonus = 0.0
        constraint_type = task.get('constraint_type', '')
        task_deps = set(task.get('data_dependency', []) or [])
        for pattern in self.evolution_patterns:
            kind = pattern.get('violation_kind', '')
            if constraint_type and constraint_type == kind:
                bonus += 0.5
            pattern_deps = set(pattern.get('data_dependency', []) or [])
            if task_deps and pattern_deps and task_deps & pattern_deps:
                bonus += 0.2
        return base_score + bonus
    
    def _generate_action(self, observation: Dict[str, Any], warning: str = None) -> Optional[Dict[str, Any]]:
        """
        基于当前观察生成推理和动作
        
        参数：
            observation: 环境观察
            warning: 动态警告信息（用于循环惩罚）
        
        返回：
            动作字典
        """
        observation_prompt = self.prompt_template.format_observation(observation)
        retrieved_cases = observation.get("retrieved_cases", [])
        few_shot = self.prompt_template.create_few_shot_examples(retrieved_cases)
        if few_shot:
            observation_prompt = observation_prompt + "\n\n" + few_shot
        if warning:
            observation_prompt += f"\n\n{warning}"
        system_prompt = self.prompt_template.get_system_prompt()
        messages = [
            {
                "role": "system",
                "content": system_prompt
            },
            {
                "role": "user",
                "content": observation_prompt
            }
        ]
        try:
            print("\n==================== ReAct LLM 调用 ====================")
            print("【System Prompt】")
            print(system_prompt)
            print("\n【User Prompt】")
            print(observation_prompt)
            print("========================================================\n")
            logger.info("LLM系统提示词:\n%s", system_prompt)
            logger.info("LLM用户提示词:\n%s", observation_prompt)
            logger.info("正在调用LLM进行推理...")
            
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=messages,
                temperature=self.temperature,
                max_tokens=self.max_tokens,
                timeout=self.timeout
            )
            
            self.stats['api_calls'] += 1
            
            # 提取响应
            llm_output = response.choices[0].message.content
            
            # 统计Token
            if hasattr(response, 'usage'):
                self.stats['total_tokens'] += response.usage.total_tokens
                logger.info(f"Token使用: {response.usage.total_tokens} "
                          f"(输入: {response.usage.prompt_tokens}, "
                          f"输出: {response.usage.completion_tokens})")
            
            logger.info(f"LLM响应:\n{llm_output}\n")
            
            # 4. 解析输出
            action = self.prompt_template.parse_llm_output(llm_output)
            
            if action['type'] is None:
                logger.warning("无法解析LLM输出，尝试提取关键信息")
                action = self._fallback_parse(llm_output)
            
            return action
            
        except Exception as e:
            logger.error(f"LLM调用失败: {e}")
            return None
    
    def _fallback_parse(self, output: str) -> Dict[str, Any]:
        """
        后备解析器：当主解析器失败时使用
        
        参数：
            output: LLM输出
        
        返回：
            动作字典
        """
        action = {
            'type': None,
            'target': None,
            'variable': None,
            'thought': output,
            'verdict': {}
        }
        
        output_lower = output.lower()
        
        if 'forward' in output_lower or '前进' in output_lower:
            action['type'] = 'Move_Forward'
        elif 'backward' in output_lower or '后退' in output_lower:
            action['type'] = 'Move_Backward'
        elif 'def' in output_lower or '定义' in output_lower:
            action['type'] = 'Jump_to_Def'
        elif 'usage' in output_lower or '使用' in output_lower:
            action['type'] = 'Jump_to_Usage'
        else:
            # 默认前进
            action['type'] = 'Move_Forward'
        
        return action
    
    def _record_step(self, observation: Dict[str, Any], action: Dict[str, Any]):
        """
        记录推理步骤
        
        参数：
            observation: 观察
            action: 动作
        """
        step_record = {
            'step': self.stats['total_steps'] + 1,
            'timestamp': time.time(),
            'node_id': observation['current_node']['id'],
            'node_code': observation['current_node']['raw_code'],
            'thought': action.get('thought', ''),
            'action_type': action.get('type', ''),
            'action_target': action.get('target'),
            'action_variable': action.get('variable'),
            'retrieved_cases': [
                {
                    'cve_id': case.get('cve_id'),
                    'similarity': case.get('similarity'),
                    'type': case.get('vulnerability_type')
                }
                for case in observation.get('retrieved_cases', [])
            ]
        }
        
        self.reasoning_trace.append(step_record)
        self.action_history.append((observation['current_node']['id'], action['type']))
    
    def _detect_loop_status(self, node_id: int, action: Dict[str, Any]) -> str:
        """
        增强版循环检测
        
        参数：
            node_id: 当前节点ID
            action: 拟执行的动作
        
        返回：
            'NORMAL' | 'WARNING' | 'CRITICAL'
        """
        action_type = action['type']
        target = str(action.get('target', 'None'))
        variable = str(action.get('variable', 'None'))
        
        # 构造上下文感知的键：(节点, 动作类型, 目标, 变量)
        # 注意：不包含thought，因为thought是生成的，我们想检测行为的重复
        key = (node_id, action_type, target, variable)
        
        self.loop_detection[key] = self.loop_detection.get(key, 0) + 1
        count = self.loop_detection[key]
        
        if count >= 5:
            return 'CRITICAL'  # 严重循环，必须强制干预
        elif count >= 3:
            return 'WARNING'   # 潜在循环，发出警告
        
        return 'NORMAL'

    def _force_random_walk(self, observation: Dict[str, Any]) -> Dict[str, Any]:
        """
        强制随机游走策略 (Forced Recovery)
        当陷入死循环时，系统接管并强制执行一个动作，以跳出局部最优解。
        
        策略优先级：
        1. 跳转到尚未访问的函数入口 (提高覆盖率)
        2. 随机选择一个未访问的邻居
        3. 随机回退
        """
        # 策略1: 优先跳转到未访问的函数入口
        contract_overview = observation.get('contract_overview', {})
        if contract_overview:
            all_functions = contract_overview.get('functions', {})
            
            # 查找所有未访问的函数入口
            # 我们需要获取已访问的节点ID集合
            visited_nodes = set(step['node_id'] for step in self.reasoning_trace)
            
            unvisited_funcs = []
            for func_name, func_info in all_functions.items():
                # 检查该函数的节点是否被访问过
                func_nodes = set(func_info.get('nodes', []))
                if not func_nodes.intersection(visited_nodes):
                    # 该函数尚未被访问
                    unvisited_funcs.append(func_name)
            
            if unvisited_funcs:
                # 优先选择包含关键操作的函数
                high_risk_funcs = [
                    fname for fname in unvisited_funcs
                    if all_functions[fname].get('has_external_call') or 
                       all_functions[fname].get('has_state_change')
                ]
                
                target_func = random.choice(high_risk_funcs) if high_risk_funcs else random.choice(unvisited_funcs)
                
                logger.info(f"强制跳转到未访问函数: {target_func}")
                return {
                    'type': 'Jump_to_Function',
                    'function_name': target_func,
                    'target': None,
                    'variable': None,
                    'thought': f'SYSTEM_OVERRIDE: 检测到死循环且存在未访问的函数。\n强制跳转到未审计的函数 {target_func}，以提高覆盖率。',
                    'verdict': {}
                }

        # 策略2 & 3: 原有的随机邻居选择
        neighbors = observation.get('neighbors', [])
        
        if not neighbors:
            return {
                'type': 'Move_Backward',
                'thought': 'SYSTEM_OVERRIDE: 陷入死循环且无前向邻居，强制执行回退。',
                'target': None,
                'verdict': {}
            }
        
        unvisited = [n for n in neighbors if not n.get('visited')]
        candidates = unvisited if unvisited else neighbors
        
        target_node = random.choice(candidates)
        
        logger.info(f"随机游走选择: {target_node['action']} -> 节点 {target_node['id']}")
        
        return {
            'type': target_node['action'],
            'target': target_node['id'],
            'variable': target_node.get('variable'),
            'thought': f'SYSTEM_OVERRIDE: 检测到死循环 (Count >= 5)。\n系统强制执行随机游走策略，跳出当前思维定势。\n目标: 节点 {target_node["id"]} ({target_node.get("code", "")[:20]}...)',
            'verdict': {}
        }

    def _is_looping(self, node_id: int, action_type: str, threshold: int = 5) -> bool:
        """保留旧接口以兼容（不再使用）"""
        return False
    
    def _force_verdict(self, observation: Dict[str, Any]) -> Dict[str, Any]:
        """
        强制生成判断（当检测到循环时）
        
        参数：
            observation: 当前观察
        
        返回：
            判断字典
        """
        logger.info("生成强制判断...")
        
        # 分析推理历史
        visited_nodes = set(step['node_id'] for step in self.reasoning_trace)
        has_critical_ops = any(
            step.get('retrieved_cases') for step in self.reasoning_trace
        )
        
        verdict = {
            'vulnerable': has_critical_ops,
            'type': 'Unknown',
            'severity': 'MEDIUM',
            'description': f'审计过程中访问了{len(visited_nodes)}个节点，'
                          f'但未能得出明确结论（可能陷入循环）',
            'evidence': f'访问的节点: {list(visited_nodes)[:10]}',
            'fix_suggestion': '建议人工审查',
            'confidence': 'LOW'
        }
        
        return verdict
    
    def _generate_report(self, verdict: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """
        生成最终审计报告
        
        参数：
            verdict: 判断结果
        
        返回：
            完整报告
        """
        if verdict is None:
            verdict = {
                'vulnerable': False,
                'type': 'Unknown',
                'severity': 'UNKNOWN',
                'description': '审计未完成或超时',
                'evidence': '',
                'fix_suggestion': '',
                'confidence': 'NONE'
            }
        
        # 环境统计
        env_stats = self.env.get_statistics()
        
        report = {
            'verdict': verdict,
            'verification_tasks': self.verification_tasks,
            'statistics': {
                'total_steps': self.stats['total_steps'],
                'api_calls': self.stats['api_calls'],
                'total_tokens': self.stats['total_tokens'],
                'duration_seconds': self.stats.get('duration', 0),
                'nodes_visited': env_stats['visited_nodes'],
                'coverage': env_stats['coverage']
            },
            'reasoning_trace': self.reasoning_trace,
            'graph_info': {
                'total_nodes': env_stats['total_nodes'],
                'total_edges': env_stats['total_edges']
            },
            'config': {
                'model': self.model_name,
                'max_steps': self.max_steps,
                'k_hop': self.env.k_hop
            }
        }
        
        return report
    
    def save_report(self, report: Dict[str, Any], output_path: str):
        """
        保存审计报告到文件
        
        参数：
            report: 报告字典
            output_path: 输出文件路径
        """
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            
            logger.info(f"报告已保存到: {output_path}")
            
        except Exception as e:
            logger.error(f"保存报告失败: {e}")
    
    def print_verdict(self, verdict: Dict[str, Any]):
        """
        打印判断结果（格式化输出）
        
        参数：
            verdict: 判断字典
        """
        print("\n" + "=" * 60)
        print("审计结果")
        print("=" * 60)
        
        is_vulnerable = verdict.get('vulnerable', False)
        all_vulnerabilities = verdict.get('all_vulnerabilities', [])
        
        print(f"是否存在漏洞: {'是 ⚠️' if is_vulnerable else '否 ✓'}")
        
        if is_vulnerable:
            # 如果有多个漏洞,显示所有漏洞
            if all_vulnerabilities and len(all_vulnerabilities) > 1:
                print(f"\n发现 {len(all_vulnerabilities)} 个漏洞:")
                print("-" * 60)
                
                for i, vuln in enumerate(all_vulnerabilities, 1):
                    print(f"\n漏洞 #{i}:")
                    print(f"  类型: {vuln.get('violation_type', 'Unknown')}")
                    print(f"  严重程度: {vuln.get('severity', 'UNKNOWN')}")
                    print(f"  置信度: {vuln.get('confidence', 'MEDIUM')}")
                    
                    location = vuln.get('location', {})
                    if location.get('function'):
                        print(f"  位置: {location.get('function')} (行 {location.get('lines', [])})")
                    
                    cwe_id = vuln.get('cwe_id', '')
                    if cwe_id:
                        print(f"  CWE ID: {cwe_id}")
                    
                    desc = vuln.get('description', '')
                    if desc:
                        print(f"  描述: {desc[:200]}{'...' if len(desc) > 200 else ''}")
                    
                    if i < len(all_vulnerabilities):
                        print("-" * 60)
            else:
                # 单个漏洞,显示详细信息
                print(f"漏洞类型: {verdict.get('type', 'Unknown')}")
                print(f"严重程度: {verdict.get('severity', 'UNKNOWN')}")
                print(f"\n描述:")
                print(f"  {verdict.get('description', 'N/A')}")
                
                evidence = verdict.get('evidence', '')
                if evidence:
                    print(f"\n证据:")
                    if isinstance(evidence, (dict, list)):
                        evidence_text = json.dumps(evidence, ensure_ascii=False, indent=2)
                    else:
                        evidence_text = str(evidence)
                    for line in evidence_text.split('\n'):
                        if line.strip():
                            print(f"  {line}")
                
                fix = verdict.get('fix_suggestion', '')
                if fix:
                    print(f"\n修复建议:")
                    for line in fix.split('\n'):
                        if line.strip():
                            print(f"  {line}")
                
                confidence = verdict.get('confidence', '')
                if confidence:
                    print(f"\n置信度: {confidence}")
        
        print("=" * 60)


if __name__ == "__main__":
    # 测试代码
    import sys
    import yaml
    from pathlib import Path
    
    from src.core.slither_parser import SlitherParser
    from src.core.canonicalizer import CodeNormalizer
    from src.core.retrieval_engine import SubgraphRetriever
    from src.core.environment import GraphEnv
    
    print("=== ReasoningAgent推理引擎测试 ===\n")
    
    # 检查参数
    if len(sys.argv) < 2:
        print("用法: python reasoning_engine.py <solidity_file> [config_file]")
        sys.exit(1)
    
    contract_file = sys.argv[1]
    config_file = sys.argv[2] if len(sys.argv) > 2 else "configs/default.yaml"
    
    # 加载配置
    with open(config_file, 'r') as f:
        config = yaml.safe_load(f)
    
    print(f"合约文件: {contract_file}")
    print(f"配置文件: {config_file}\n")
    
    # 1. 解析合约
    print("步骤1: 解析合约...")
    parser = SlitherParser(contract_file)
    graph = parser.build_graph()
    print(f"  节点数: {graph.number_of_nodes()}")
    print(f"  边数: {graph.number_of_edges()}\n")
    
    # 2. 规范化
    print("步骤2: 代码规范化...")
    normalizer = CodeNormalizer()
    graph = normalizer.normalize_graph(graph, parser.slither)
    stats = normalizer.get_normalization_stats()
    print(f"  状态变量: {stats['total_state_vars']}")
    print(f"  函数: {stats['total_functions']}\n")
    
    # 3. 初始化检索引擎
    print("步骤3: 加载知识库...")
    kb_path = config.get('knowledge_base', {}).get('path', 'knowledge_base/default_patterns.json')
    retriever = SubgraphRetriever(kb_path)
    kb_stats = retriever.get_statistics()
    print(f"  漏洞案例: {kb_stats['total_cases']}\n")
    
    # 4. 创建环境
    print("步骤4: 创建图遍历环境...")
    k_hop = config.get('agent', {}).get('k_hop', 3)
    env = GraphEnv(graph, retriever, k_hop=k_hop)
    print(f"  k-hop: {k_hop}\n")
    
    # 5. 运行Agent
    print("步骤5: 启动ReasoningAgent...\n")
    agent = ReasoningAgent(env, config)
    result = agent.run()
    
    # 6. 输出结果
    agent.print_verdict(result['verdict'])
    
    # 7. 保存报告
    output_dir = Path("outputs/logs")
    output_dir.mkdir(parents=True, exist_ok=True)
    
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    contract_name = Path(contract_file).stem
    report_path = output_dir / f"{contract_name}_{timestamp}.json"
    
    agent.save_report(result, str(report_path))
