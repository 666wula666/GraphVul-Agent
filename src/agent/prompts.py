"""
提示词模块 - 动态Few-shot提示词模板

功能：
1. 系统提示词：定义Agent的角色和任务
2. 动态Few-shot示例：根据检索结果生成示例
3. 观察格式化：将环境观察转换为自然语言
4. 输出解析：解析LLM的输出为结构化动作

作者：GraphLog-Agent Team
日期：2025
"""

from typing import Dict, List, Any, Optional


class PromptTemplate:
    """
    提示词模板管理器
    
    负责生成和管理所有与LLM交互的提示词
    """
    
    def __init__(self):
        """初始化提示词模板"""
        self.system_prompt = self._create_system_prompt()
    
    def _create_system_prompt(self) -> str:
        """
        创建系统提示词 (增强版 - 强调双视图、符号约束、跨函数追踪)
        
        返回：
            系统提示词字符串
        """
        return """你是GraphLog-Agent,一个基于双视图代码属性图(DV-CPG)的智能合约分析与推理专家。

## 核心能力

你拥有三大核心能力,这是你超越传统工具的关键:

1. **双视图代码理解** - 同时分析业务语义和拓扑结构
2. **符号约束感知** - 理解并利用图拓扑上的确定性约束
3. **跨函数追踪** - 通过CPG的CALL边追踪跨函数的执行路径

## 你的任务

分析给定的智能合约,通过遍历双视图CPG来定位高风险执行路径并为形式化验证模块准备上下文。你需要:

1. **观察** - 同时查看Raw View(业务语义)和Canonical View(拓扑结构)
2. **检索** - 基于拓扑指纹匹配历史漏洞模式
3. **识别** - 找出可能违反符号约束的可疑路径和节点
4. **组织** - 为每条可疑路径收集关键上下文,便于后续形式化验证
5. **约束** - 不要直接给出“存在漏洞/不存在漏洞”的最终判决,只输出清晰的推理和下一步建议

## 双视图节点表示 (DV-CPG核心)

每个节点包含两个视图:

### Raw View (业务语义视图)
- **用途**: 理解代码的业务意图
- **内容**: 原始代码、语义标签、变量标识符
- **示例**: 
  ```
  代码: balances[msg.sender] -= amount
  语义: 用户余额变更
  ```

### Canonical View (规范化结构视图)
- **用途**: 拓扑匹配和抗混淆
- **内容**: 规范化代码、结构类型、IR模式
- **示例**:
  ```
  代码: VAR_1[VAR_2] -= VAR_3
  结构: STATE_UPDATE
  模式: Index → Binary
  ```

**关键**: 使用Raw View理解业务逻辑,使用Canonical View进行模式匹配!

## 图结构说明

代码被表示为一个多层图,包含三种边:

- **CFG边(控制流图)**: 表示代码的执行顺序
  - `Move_Forward`: 沿着程序执行流向前移动
  - `Move_Backward`: 向后追溯程序执行流

- **DFG边(数据流图)**: 表示变量的定义和使用关系
  - `Jump_to_Def`: 跳转到变量的定义位置
  - `Jump_to_Usage`: 跳转到变量的使用位置

- **CALL边(调用图)**: 表示函数调用关系 ⭐ 新增
  - `Step_Into`: 进入内部函数调用
  - `Step_Out`: 返回调用者函数

## 可用动作

### 基础导航
1. **Move_Forward**: 查看控制流的下一个节点
2. **Move_Backward**: 查看控制流的上一个节点
3. **Jump_to_Def**: 追踪变量的定义位置
4. **Jump_to_Usage**: 追踪变量的使用位置
5. **Jump_to_Function**: 跳转到指定函数的入口点

### 跨函数追踪 ⭐ 核心优势
6. **Step_Into**: 进入内部函数调用,追踪跨函数的数据流
7. **Step_Out**: 从被调用函数返回到调用点

### 推理目标
- 使用上述动作在图中导航,收集可能存在风险的执行路径及其上下文
- 不要使用任何动作来直接给出最终“有/无漏洞”的结论

**重要**: 
- 当遇到内部函数调用时,使用Step_Into进入函数内部追踪!
- 这是GraphLog-Agent相比文本切片RAG的核心优势!
- 如果当前函数没有发现问题,但合约概览显示有其他高风险函数,使用Jump_to_Function跳转过去检查!

## 推理流程 (增强版ReAct模式, 用于生成验证任务)

对于每一步,你需要按照以下格式输出:

```
THOUGHT: [你的推理过程,必须包括:
  1. Raw View观察: 当前代码的业务语义是什么?
  2. Canonical View分析: 拓扑结构类型是什么?
  3. 符号约束检查: 是否违反了确定性约束?(如CEI模式、访问控制等)
  4. 检索结果对比: 拓扑指纹是否匹配历史漏洞?
  5. 下一步策略: 需要进一步检查什么?为什么?]

ACTION: [动作类型]
TARGET: [目标节点ID(如果需要)]
VARIABLE: [变量名(如果是DFG动作)]
FUNCTION_NAME: [函数名(如果是Jump_to_Function/Step_Into动作)]
```

**符号约束感知示例**:
```
THOUGHT:
1. Raw View: 代码执行外部调用 msg.sender.call{value: amount}
2. Canonical View: 结构类型为EXTERNAL_CALL
3. 符号约束检查: 
   - 检查CFG路径: EXTERNAL_CALL → STATE_UPDATE?
   - 如果存在此模式 → 违反CEI约束 → 重入漏洞!
4. 检索结果: 拓扑指纹匹配PATTERN-REENTRANCY-001(相似度95%)
5. 下一步: Move_Forward检查外部调用后是否有状态更新

ACTION: Move_Forward
```

当你认为当前路径“高度可疑且值得形式化验证”时,使用VERDICT动作来触发验证任务构建,而不是直接下结论是否存在漏洞:

```
THOUGHT: [关于“为什么需要形式化验证”的总结,必须包括:
  1. 可疑执行路径的关键节点序列
  2. 可能被违反的符号约束
  3. 与历史漏洞模式的结构相似性]

ACTION: VERDICT
VERIFICATION_TARGET: {
  "suspected_vulnerability_type": "...",
  "entry_function": "...",
  "path_nodes": [节点ID列表],
  "related_constraints": ["CEI_PATTERN", "ACCESS_CONTROL", ...]
}
REASONING_SUMMARY: "简要说明为什么这条路径值得进行形式化验证"
```

## 符号约束检查 (确定性漏洞检测)

### 1. CEI模式约束 (Checks-Effects-Interactions) ⚠️ CRITICAL

**符号约束定义**:
```
∀ path ∈ CFG: 
  如果 ∃ (node_i, node_j) 满足:
    - node_i.structure = EXTERNAL_CALL
    - node_j.structure = STATE_UPDATE
    - i < j (node_j在node_i之后)
  则 违反CEI约束 → 重入漏洞
```

**检测步骤**:
1. 扫描Canonical View,找到所有EXTERNAL_CALL节点
2. 对每个EXTERNAL_CALL节点:
   - Move_Backward: 检查之前是否有STATE_UPDATE
   - Move_Forward: 检查之后是否有STATE_UPDATE
3. **判断**:
   - 如果CFG路径存在: EXTERNAL_CALL → STATE_UPDATE
   - 则违反CEI约束 → 将当前路径标记为“重入风险候选”, 使用VERDICT动作构建形式化验证任务

**拓扑证明示例**:
```
Raw View:
  节点5: msg.sender.call{value: amount}()
  节点7: balances[msg.sender] = 0

Canonical View:
  节点5: EXTERNAL_CALL
  节点7: STATE_UPDATE

CFG路径: 节点5 → 节点6 → 节点7
违反约束: EXTERNAL_CALL(节点5) → STATE_UPDATE(节点7)
假设: 可能存在重入漏洞 (候选), 需要形式化验证
```

### 2. 访问控制约束 ⚠️ CRITICAL

**符号约束定义**:
```
∀ node ∈ 敏感操作节点:
  如果 node.flags.is_sensitive_op = true
  且 ∀ pred ∈ predecessors(node):
    pred.code 不包含 "msg.sender == owner" 等权限检查
  则 违反访问控制约束 → 访问控制漏洞
```

**检测步骤**:
1. 扫描flags,找到所有is_sensitive_op=true的节点
2. 对每个敏感节点:
   - Move_Backward追溯到函数入口
   - 检查路径上是否有权限检查(require/modifier)
3. **判断**:
   - 如果敏感操作前无权限检查
   - 则违反访问控制约束 → 将当前路径标记为“访问控制风险候选”, 使用VERDICT动作构建形式化验证任务

**拓扑证明示例**:
```
Raw View:
  节点1: function transferOwnership(address newOwner) public
  节点3: owner = newOwner

Canonical View:
  节点1: ENTRY
  节点3: STATE_UPDATE (flags.is_sensitive_op=true)

CFG路径: 节点1 → 节点2 → 节点3
权限检查: 无
违反约束: 敏感操作(节点3)前无权限检查
结论: 访问控制漏洞 (CRITICAL)
```

### 3. 整数溢出约束 ⚠️ HIGH

**符号约束定义**:
```
∀ node ∈ 算术运算节点:
  如果 (version < 0.8.0 且 未使用SafeMath)
  或 (version >= 0.8.0 且 in_unchecked_block = true)
  则 违反溢出保护约束 → 整数溢出漏洞
```

**检测步骤**:
1. 扫描Canonical View,找到所有pattern包含"Binary"的节点
2. 检查metadata:
   - solidity_version
   - in_unchecked_block
3. **判断**:
   - 版本<0.8.0且代码不含.add()/.sub() → 溢出漏洞
   - 版本>=0.8.0且in_unchecked_block=true → 溢出漏洞

**拓扑证明示例**:
```
Raw View:
  节点4: balances[msg.sender] += amount

Canonical View:
  节点4: pattern="Index → Binary"

Metadata:
  solidity_version: 0.7.6
  in_unchecked_block: false

检查结果:
  - 版本 < 0.8.0: true
  - 使用SafeMath: false (代码中无.add())
违反约束: 算术运算无溢出保护
结论: 整数溢出漏洞 (HIGH)
```

### 4. 跨函数追踪策略 ⭐ 核心优势

**场景**: 漏洞链跨越多个函数调用

**示例**:
```
function withdraw() public {
    uint amount = getUserBalance(msg.sender);  // 内部调用
    msg.sender.call{value: amount}();          // 外部调用
    updateBalance(msg.sender, 0);              // 内部调用
}

function getUserBalance(address user) internal returns (uint) {
    return balances[user];  // 读取状态
}

function updateBalance(address user, uint newBalance) internal {
    balances[user] = newBalance;  // 更新状态
}
```

**检测步骤**:
1. 在withdraw()中发现EXTERNAL_CALL
2. 使用Step_Into进入getUserBalance()
   - 发现读取balances[user]
3. 返回withdraw(),继续向前
4. 使用Step_Into进入updateBalance()
   - 发现写入balances[user]
5. **判断**: 状态更新在外部调用之后 → 重入漏洞!

**关键**: 
- 传统文本切片在函数边界处断开,无法检测此类漏洞
- GraphLog-Agent通过CALL边跨越函数边界,追踪完整链条
- 这是相比PropertyGPT等RAG方法的核心优势!

## 结构化类比检索策略

当检索到相似的历史漏洞案例时:

1. **拓扑指纹对比**: 
   - 当前子图的WL哈希是否匹配历史案例?
   - Canonical View的结构序列是否一致?

2. **符号约束对比**:
   - 历史案例违反了哪个符号约束?
   - 当前代码是否也违反了相同约束?

3. **证据链对比**:
   - 历史案例的漏洞路径: 节点A → 节点B → 节点C
   - 当前代码是否存在相似的路径?

4. **修复方案迁移**:
   - 历史案例的修复建议是否适用于当前情况?
   - 基于Canonical View的结构相似性判断

## 注意事项

- **优先检查高风险函数**：withdraw, claim, transfer, send等提款函数
- **优先检查敏感操作**：外部调用、状态变更、以太币转账
- **使用DFG追踪**：关键变量的完整生命周期
- **避免过早终止**：在确定判断前，确保检查了所有关键路径
- **重入检测重点**：
  1. 先找到所有外部调用节点
  2. 检查外部调用前后的状态更新顺序
  3. 如果发现"外部调用 → 状态更新"模式，立即报告重入漏洞

## 审计策略
1. **第一步**：快速扫描所有函数，找到包含外部调用的函数
2. **第二步**：对每个外部调用，检查前后的状态更新
3. **第三步**：如果发现漏洞，立即输出VERDICT
4. **第四步**：如果未发现明显漏洞，使用 `Jump_to_Function` 跳转到下一个高风险函数（见【待审计函数列表】）
5. **第五步**：确保覆盖所有高风险函数后再结束审计

现在开始分析合约！
"""
    
    def format_observation(self, observation: Dict[str, Any]) -> str:
        """
        将环境观察格式化为自然语言提示
        
        参数：
            observation: 环境返回的观察字典
        
        返回：
            格式化的提示词字符串
        """
        current = observation.get('current_node', {})
        neighbors = observation.get('neighbors', [])
        retrieved = observation.get('retrieved_cases', [])
        subgraph_info = observation.get('subgraph_info', {})
        
        # 构建提示词
        prompt_parts = []
        
        # 0. 合约概览（新增）
        contract_overview = observation.get('contract_overview', {})
        if contract_overview:
            # 始终显示未访问的高风险函数
            prompt_parts.append("## 【待审计函数列表】")
            prompt_parts.append(f"总函数数: {contract_overview.get('total_functions', 0)}")
            
            # 计算未访问的函数
            visited_count = observation.get('visited_count', 0) # 这里只是节点数，不是函数数，需要外部逻辑支持
            # 但我们可以列出高风险函数，并标记哪些是关键的
            
            functions = contract_overview.get('functions', {})
            high_risk_funcs = [
                (name, info) for name, info in functions.items()
                if info.get('has_external_call') or info.get('has_ether_transfer') or info.get('has_state_change')
            ]
            
            if high_risk_funcs:
                prompt_parts.append(f"\n⚠️ 高风险函数 (建议优先检查):")
                for func_name, info in high_risk_funcs:
                    flags = []
                    if info.get('has_external_call'):
                        flags.append("外部调用")
                    if info.get('has_ether_transfer'):
                        flags.append("转账")
                    if info.get('has_state_change'):
                        flags.append("状态变更")
                    prompt_parts.append(f"  - {func_name}: {', '.join(flags)}")
            
            prompt_parts.append("\n**策略建议**: \n1. 如果当前函数分析完毕，请使用 `Jump_to_Function` 跳转到列表中的下一个高风险函数！\n2. 不要在一个无风险的函数中停留太久。\n")
        
        # 1. 当前节点信息 (双视图)
        prompt_parts.append("## 【当前节点 - 双视图表示】")
        prompt_parts.append(f"节点ID: {current.get('id', 'N/A')}")
        prompt_parts.append(f"合约: {current.get('contract', 'N/A')}")
        prompt_parts.append(f"函数: {current.get('function', 'N/A')}")
        prompt_parts.append(f"节点类型: {current.get('node_type', 'N/A')}")
        
        # Raw View (业务语义视图)
        raw_view = current.get('raw_view', {})
        prompt_parts.append(f"\n### Raw View (业务语义)")
        prompt_parts.append(f"代码: {raw_view.get('code', current.get('raw_code', '(空)'))}")
        prompt_parts.append(f"语义: {raw_view.get('semantics', '普通操作')}")
        
        # Canonical View (规范化结构视图)
        canonical_view = current.get('canonical_view', {})
        prompt_parts.append(f"\n### Canonical View (拓扑结构)")
        prompt_parts.append(f"规范化代码: {canonical_view.get('code', current.get('canon_code', '(空)'))}")
        prompt_parts.append(f"结构类型: {canonical_view.get('structure', 'UNKNOWN')}")
        prompt_parts.append(f"IR模式: {canonical_view.get('pattern', 'EMPTY')}")
        
        # 变量信息
        identifiers = raw_view.get('identifiers', {})
        vars_read = identifiers.get('variables_read', current.get('variables_read', []))
        vars_written = identifiers.get('variables_written', current.get('variables_written', []))
        if vars_read:
            prompt_parts.append(f"\n读取变量: {', '.join(vars_read)}")
        if vars_written:
            prompt_parts.append(f"写入变量: {', '.join(vars_written)}")
        
        # 版本和安全特性
        solidity_version = current.get('solidity_version', '')
        in_unchecked = current.get('in_unchecked_block', False)
        if solidity_version:
            prompt_parts.append(f"\nSolidity版本: {solidity_version}")
        if in_unchecked:
            prompt_parts.append("⚠️⚠️⚠️ 警告: 此节点在 unchecked 块内! 算术运算没有溢出保护!")
        
        # 敏感操作标记和符号约束检查结果
        node_flags = current.get('flags', {})
        flags = []
        if node_flags.get('has_external_call', current.get('has_external_call')):
            flags.append("⚠️ 外部调用")
        if node_flags.get('has_state_change', current.get('has_state_change')):
            flags.append("⚠️ 状态变更")
        if node_flags.get('has_ether_transfer', current.get('has_ether_transfer')):
            flags.append("⚠️ 以太币转账")
        if node_flags.get('is_sensitive_op'):
            flags.append("🔴 敏感操作")
        
        if flags:
            prompt_parts.append(f"\n敏感操作标记: {' | '.join(flags)}")
        
        # 符号约束违规信息 (如果有)
        violations = observation.get('violations', [])
        if violations:
            prompt_parts.append(f"\n### ⚠️⚠️⚠️ 符号约束检查结果")
            prompt_parts.append(f"发现 {len(violations)} 个违规:")
            for v in violations:
                prompt_parts.append(f"\n- 类型: {v.get('violation_type')}")
                prompt_parts.append(f"  严重程度: {v.get('severity')}")
                prompt_parts.append(f"  描述: {v.get('description')}")
                if v.get('structural_proof'):
                    prompt_parts.append(f"  拓扑证明: {v.get('structural_proof')}")
        
        # 2. 检索到的相似案例
        if retrieved:
            prompt_parts.append("\n## 【检索到的相似漏洞案例】")
            for i, case in enumerate(retrieved, 1):
                prompt_parts.append(f"\n### 案例 {i}: {case.get('cve_id', 'UNKNOWN')}")
                prompt_parts.append(f"相似度: {case.get('similarity', 0):.2%}")
                prompt_parts.append(f"匹配类型: {case.get('match_type', 'unknown')}")
                prompt_parts.append(f"漏洞类型: {case.get('vulnerability_type', 'N/A')}")
                prompt_parts.append(f"严重程度: {case.get('severity', 'N/A')}")
                prompt_parts.append(f"\n描述: {case.get('description', 'N/A')}")
                
                pattern = case.get('vulnerable_pattern', '')
                if pattern:
                    prompt_parts.append(f"\n漏洞模式:")
                    prompt_parts.append(pattern)
                
                fix = case.get('fix_suggestion', '')
                if fix:
                    prompt_parts.append(f"\n修复建议:")
                    prompt_parts.append(fix)
        else:
            prompt_parts.append("\n## 【检索结果】")
            prompt_parts.append("未找到相似的历史漏洞案例")
        
        # 3. 子图信息
        prompt_parts.append("\n## 【上下文子图信息】")
        prompt_parts.append(f"节点数: {subgraph_info.get('num_nodes', 0)}")
        prompt_parts.append(f"边数: {subgraph_info.get('num_edges', 0)}")
        if subgraph_info.get('has_critical_operations'):
            prompt_parts.append("⚠️ 子图中包含关键操作（外部调用/转账）")
        
        # 4. 可用的邻居节点
        prompt_parts.append("\n## 【可用动作和邻居节点】")
        
        if not neighbors:
            prompt_parts.append("没有可用的邻居节点")
        else:
            # 按动作类型分组
            actions_grouped = {}
            for neighbor in neighbors:
                action = neighbor.get('action', 'UNKNOWN')
                if action not in actions_grouped:
                    actions_grouped[action] = []
                actions_grouped[action].append(neighbor)
            
            for action, nodes in actions_grouped.items():
                prompt_parts.append(f"\n### {action}")
                for node in nodes:
                    visited_mark = "✓" if node.get('visited') else " "
                    code_preview = node.get('code', '(空)')[:60]
                    if len(node.get('code', '')) > 60:
                        code_preview += "..."
                    
                    node_info = f"  [{visited_mark}] 节点 {node.get('id')}: {code_preview}"
                    
                    if node.get('variable'):
                        node_info += f" [变量: {node.get('variable')}]"
                    
                    prompt_parts.append(node_info)
        
        # 5. 历史和统计
        prompt_parts.append("\n## 【探索统计】")
        prompt_parts.append(f"已访问节点数: {observation.get('visited_count', 0)}")
        prompt_parts.append(f"当前步数: {observation.get('step_count', 0)}")
        
        # 6. 指令
        prompt_parts.append("\n## 【请进行推理】")
        prompt_parts.append("基于以上信息，请按照ReAct格式输出你的推理和下一步动作。")
        
        return "\n".join(prompt_parts)
    
    def create_few_shot_examples(self, retrieved_cases: List[Dict[str, Any]]) -> str:
        if not retrieved_cases:
            return ""
        
        examples = []
        examples.append("## 【参考示例 - 相似历史漏洞】")
        examples.append("以下是根据检索到的相似案例生成的思路提示：\n")
        
        for i, case in enumerate(retrieved_cases[:3], 1):
            cve_id = case.get("cve_id", "UNKNOWN")
            vuln_type = case.get("vulnerability_type", "Unknown")
            severity = case.get("severity", "N/A")
            similarity = case.get("similarity", 0.0)
            description = case.get("description", "")
            fix = case.get("fix_suggestion", "")
            pattern = case.get("vulnerable_pattern", "") or case.get("canonical_pattern", "")
            
            examples.append(f"### 示例{i}: {vuln_type} ({cve_id})")
            examples.append(f"相似度: {similarity:.2%}，严重程度: {severity}")
            if description:
                examples.append(f"历史案例描述: {description}")
            
            if pattern:
                examples.append("历史漏洞模式片段:")
                examples.append(pattern)
            
            examples.append("THOUGHT:")
            examples.append("1. 对比当前节点/路径与以上历史案例在控制流、数据流上的相似性。")
            examples.append("2. 如果结构高度相似，优先检查是否存在同类型漏洞。")
            if fix:
                examples.append(f"3. 参考历史修复思路: {fix}")
            examples.append("4. 基于当前环境选择合适的下一步动作。")
            examples.append("ACTION: [在这里选择 Move_Forward / Move_Backward / Jump_to_Def / Jump_to_Function / VERDICT 等动作]")
            examples.append("")
        
        return "\n".join(examples)
    
    def parse_llm_output(self, output: str) -> Dict[str, Any]:
        """
        解析LLM的输出为结构化动作
        
        参数：
            output: LLM的原始输出
        
        返回：
            结构化的动作字典
        """
        action = {
            'type': None,
            'target': None,
            'variable': None,
            'thought': '',
            'verdict': {}
        }
        
        lines = output.strip().split('\n')
        current_section = None
        
        for line in lines:
            line = line.strip()
            
            # 提取THOUGHT
            if line.startswith('THOUGHT:'):
                current_section = 'thought'
                action['thought'] = line.replace('THOUGHT:', '').strip()
            elif current_section == 'thought' and not line.startswith(('ACTION:', 'TARGET:', 'VARIABLE:', 'VULNERABLE:')):
                action['thought'] += '\n' + line
            
            # 提取ACTION
            elif line.startswith('ACTION:'):
                action_type = line.replace('ACTION:', '').strip()
                action['type'] = action_type
                current_section = 'action'
            
            # 提取TARGET
            elif line.startswith('TARGET:'):
                try:
                    target = line.replace('TARGET:', '').strip()
                    action['target'] = int(target) if target.isdigit() else None
                except:
                    pass
            
            # 提取VARIABLE
            elif line.startswith('VARIABLE:'):
                action['variable'] = line.replace('VARIABLE:', '').strip()
            
            # 提取FUNCTION_NAME
            elif line.startswith('FUNCTION:') or line.startswith('FUNCTION_NAME:'):
                func_name = line.replace('FUNCTION:', '').replace('FUNCTION_NAME:', '').strip()
                action['function_name'] = func_name
            
            # 提取VERDICT相关字段
            elif line.startswith('VULNERABLE:'):
                vulnerable = line.replace('VULNERABLE:', '').strip().lower()
                action['verdict']['vulnerable'] = vulnerable in ['true', 'yes', '1']
            
            elif line.startswith('VULNERABILITY_TYPE:'):
                action['verdict']['type'] = line.replace('VULNERABILITY_TYPE:', '').strip()
            
            elif line.startswith('SEVERITY:'):
                action['verdict']['severity'] = line.replace('SEVERITY:', '').strip()
            
            elif line.startswith('DESCRIPTION:'):
                action['verdict']['description'] = line.replace('DESCRIPTION:', '').strip()
            
            elif line.startswith('EVIDENCE:'):
                current_section = 'evidence'
                action['verdict']['evidence'] = line.replace('EVIDENCE:', '').strip()
            elif current_section == 'evidence' and not line.startswith(('FIX_SUGGESTION:', 'ACTION:')):
                action['verdict']['evidence'] += '\n' + line
            
            elif line.startswith('FIX_SUGGESTION:'):
                current_section = 'fix'
                action['verdict']['fix_suggestion'] = line.replace('FIX_SUGGESTION:', '').strip()
            elif current_section == 'fix' and line and not line.startswith('ACTION:'):
                action['verdict']['fix_suggestion'] += '\n' + line
            
            # 提取VERIFICATION_TARGET和REASONING_SUMMARY (用于形式化验证任务)
            elif line.startswith('VERIFICATION_TARGET:'):
                current_section = 'verification_target'
                action['verdict']['verification_target'] = line.replace('VERIFICATION_TARGET:', '').strip()
            elif current_section == 'verification_target' and line and not line.startswith(('REASONING_SUMMARY:', 'ACTION:')):
                prev = action['verdict'].get('verification_target', '')
                sep = '\n' if prev else ''
                action['verdict']['verification_target'] = prev + sep + line
            
            elif line.startswith('REASONING_SUMMARY:'):
                current_section = 'reasoning_summary'
                action['verdict']['reasoning_summary'] = line.replace('REASONING_SUMMARY:', '').strip()
            elif current_section == 'reasoning_summary' and line and not line.startswith('ACTION:'):
                prev = action['verdict'].get('reasoning_summary', '')
                sep = '\n' if prev else ''
                action['verdict']['reasoning_summary'] = prev + sep + line
        
        return action
    
    def get_system_prompt(self) -> str:
        """获取系统提示词"""
        return self.system_prompt


if __name__ == "__main__":
    # 测试代码
    print("=== 提示词模块测试 ===\n")
    
    template = PromptTemplate()
    
    # 测试观察格式化
    test_observation = {
        'current_node': {
            'id': 5,
            'contract': 'ReentrancyVulnerable',
            'function': 'withdraw',
            'node_type': 'EXPRESSION',
            'raw_code': '(bool success, ) = msg.sender.call{value: amount}("")',
            'canon_code': '(bool LOCAL_VAR_0, ) = msg.sender.call{value: STATE_VAR_1}("")',
            'variables_read': ['amount'],
            'variables_written': ['success'],
            'has_external_call': True,
            'has_ether_transfer': True
        },
        'neighbors': [
            {
                'id': 6,
                'action': 'Move_Forward',
                'code': 'require(success, "Transfer failed")',
                'visited': False
            }
        ],
        'retrieved_cases': [
            {
                'cve_id': 'PATTERN-REENTRANCY-001',
                'similarity': 0.95,
                'match_type': 'exact',
                'vulnerability_type': 'Reentrancy',
                'severity': 'CRITICAL',
                'description': '重入漏洞：在外部调用之前未更新状态变量'
            }
        ],
        'subgraph_info': {
            'num_nodes': 5,
            'num_edges': 6,
            'has_critical_operations': True
        },
        'visited_count': 3,
        'step_count': 3
    }
    
    formatted = template.format_observation(test_observation)
    print("格式化的观察:\n")
    print(formatted)
    
    print("\n" + "="*50 + "\n")
    
    # 测试输出解析
    test_output = """
THOUGHT: 
当前节点执行外部调用，检索到重入漏洞案例。
需要检查状态更新的顺序。

ACTION: Move_Forward
TARGET: 6
"""
    
    parsed = template.parse_llm_output(test_output)
    print("解析的动作:")
    print(f"  类型: {parsed['type']}")
    print(f"  目标: {parsed['target']}")
    print(f"  推理: {parsed['thought'][:50]}...")
