<p align="center">
  <img src="assets/logo.svg" width="120" alt="GraphLog-Agent Logo" />
</p>

<h1 align="center">GraphLog-Agent</h1>

<p align="center">
  基于代码属性图（CPG）的图引导推理智能合约审计原型（CFG/DFG + ReAct + 验证层）
</p>

<p align="center">
  <img alt="python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" />
  <img alt="solidity" src="https://img.shields.io/badge/Solidity-Smart%20Contracts-363636?logo=solidity&logoColor=white" />
  <img alt="slither" src="https://img.shields.io/badge/Slither-Analyzer-111827" />
  <img alt="openrouter" src="https://img.shields.io/badge/LLM-OpenRouter-111827" />
  <img alt="cpg" src="https://img.shields.io/badge/CPG-CFG%2FDFG-0f766e" />
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#核心创新点">创新点</a> ·
  <a href="#评估与消融">评估</a> ·
  <a href="#安全与密钥">密钥安全</a>
</p>

---

GraphLog-Agent 是一个面向 Solidity 智能合约安全审计的研究/工程原型：用代码属性图（CPG）把“可疑行为”的结构化证据串起来，再让大模型（LLM）在图引导的上下文中做逐步推理，最终输出结构化漏洞报告与可复现的推理轨迹。

- **定位**：LLM + 图结构（CFG/DFG）+ 约束验证的智能合约审计流水线
- **目标**：降低误报/漏报，提升可解释性与可复现性

| 模块 | 做什么 | 带来的收益 |
|---|---|---|
| 双视图 CPG（CFG/DFG） | 将控制流/数据流显式化、可遍历 | 定位证据更快、更可复现 |
| ReAct 图遍历推理 | 以动作序列逐步收集证据 | 推理轨迹可审计、可回放 |
| Global-Local Fusion | 合约骨架 + 关键路径融合 | 长上下文更稳、噪声更少 |
| 约束验证层 | 确定性检查/二次确认 | 抑制纯 LLM 误报 |

---

## 目录

- [核心创新点](#核心创新点)
- [系统流程](#系统流程)
- [快速开始](#快速开始)
- [LLM 配置（可上传 GitHub 的安全做法）](#llm-配置可上传-github-的安全做法)
- [配置优先级](#配置优先级)
- [输出与结果格式](#输出与结果格式)
- [评估与消融](#评估与消融)
- [目录结构](#目录结构)
- [安全与密钥](#安全与密钥)

---

## 核心创新点

GraphLog-Agent 不是“把完整源码丢给 LLM”，而是把审计过程拆成可控、可复现的阶段，让 LLM 在更少噪声、更强结构约束的上下文里工作：

1. **双视图 CPG（CFG + DFG）作为审计工作台**
   - 用控制流/数据流提供可计算的上下文边界：变量流向、外部调用、权限入口、状态写入等行为更易被定位和追溯。

2. **ReAct 风格的图遍历推理（Graph-Guided Reasoning）**
   - LLM 不直接输出“最终结论”，而是通过一系列动作（跳转节点、检查数据流、检索案例、请求验证）逐步收集证据，形成推理轨迹（reasoning trace）。

3. **Global-Local Fusion（全局-局部融合）的上下文构造**
   - **Global**：保留合约全局骨架（状态变量、函数签名、结构信息）
   - **Local**：展开 agent 访问/判为可疑的关键路径与函数体
   - **Fusion**：合成语法结构可读的 skeleton，既保留上下文，又显著降低 token 噪声与成本

4. **符号/确定性约束作为“验证层”（Verifier Layer）**
   - 在 LLM 的语义判断之外，引入可执行的约束检查与验证代理，减少纯语言模型带来的不稳定误报。

5. **可选检索增强（RAG / 类比推理）**
   - 基于知识库检索相似漏洞子图/模式，为 LLM 提供“可迁移的历史证据”。

---

## 系统流程

高层工作流（对应 `main.py` 入口）：

1. **解析**：Slither 解析 Solidity → 构建 CPG（CFG/DFG）
2. **探索**：ReAct Agent 在图上游走 → 收集证据并记录访问轨迹
3. **融合**：根据访问轨迹生成 Contract Skeleton（Global-Local Fusion）
4. **深度分析**：LLM 在 skeleton + 证据上下文中输出候选漏洞
5. **验证与报告**：约束验证/二次确认 → 生成结构化报告 + 推理轨迹 + 可视化

```mermaid
flowchart TD
  A[Solidity 合约] --> B[Slither 解析]
  B --> C[构建 CPG: CFG/DFG]
  C --> D[ReAct Agent 图上探索]
  D --> E[证据轨迹 + 关键子图]
  E --> F[Global-Local Fusion Skeleton]
  F --> G[LLM 候选漏洞]
  G --> H[约束验证层]
  H --> I[结构化报告 + 可视化 + 推理轨迹]
```

---

## 快速开始

### 1) 安装依赖

```bash
pip install -r requirements.txt
```

依赖说明：

- Python 3.10+
- Slither（需要系统层依赖与 solc/solc-select，具体以你的环境为准）

如果你用 `solc-select` 管理编译器版本：

```bash
pip install solc-select
solc-select install 0.4.24 0.4.25 0.4.26 0.5.16 0.6.12 0.7.6 0.8.0
```

### 2) 运行单个合约

```bash
python main.py --contract data/example.sol
```

运行测试合约：

```bash
python main.py --contract data/test_contracts/complex_defi.sol
```

常用参数：

- `--config configs/default.yaml`：指定配置
- `--visualize`：生成可视化结果
- `--verbose`：更详细日志
- `--target-contract <Name>`：文件含多个合约时指定目标

---

## LLM 配置（可上传 GitHub 的安全做法）

仓库不保存任何真实 API Key。默认配置文件中 `api_key` 固定为空字符串（见 `configs/default.yaml`），运行时请用环境变量注入：

```bash
export OPENROUTER_API_KEY="YOUR_KEY"
export BASE_URL="https://llm.onerouter.pro/v1"
export DEFAULT_MODEL_NAME="gpt-4o"
```

兼容变量名（如果你已有现成配置）：

- `OPENAI_API_KEY`
- `OPENAI_BASE_URL`
- `MODEL_NAME`

---

## 配置优先级

- `configs/default.yaml` 提供默认值（推荐把 `model.api_key` 留空）
- 运行时用环境变量注入密钥：`OPENROUTER_API_KEY` / `OPENAI_API_KEY`
- 当配置文件里对应字段为空/未设置时，会自动回退到环境变量

---

## 输出与结果格式

输出目录（默认）：

- `outputs/logs/`：审计报告与推理轨迹（JSON）
- `outputs/visualizations/`：可视化文件（HTML/PNG，取决于配置）

报告（JSON）通常包含：

```json
{
  "contract": {"path": "data/example.sol", "name": "MyContract"},
  "verdict": {"vulnerable": true, "severity": "high"},
  "findings": [
    {
      "type": "reentrancy",
      "summary": "External call before state update",
      "evidence": {"nodes": [12, 19, 33], "functions": ["withdraw", "fallback"]},
      "confidence": 0.82
    }
  ],
  "reasoning_trace": [
    {"step": 1, "action": "Step_Into", "observation": "enter withdraw()"},
    {"step": 2, "action": "Follow_DFG", "observation": "value flows to external call"}
  ]
}
```

---

## 评估与消融

SmartBugs-Curated 相关脚本位于 `evaluation/`：

```bash
python evaluation/evaluate_smartbugs.py
```

对比基线（baseline_gpt）：

```bash
python evaluation/run_experiment.py
```

支持从命令行关闭关键组件做消融（见 `python main.py -h`）：

- `--no-rag`：禁用检索增强
- `--no-constraints`：禁用确定性约束验证层
- `--no-loop-detection`：禁用 ReAct 循环检测与干预

---

## 目录结构

```
GraphLog-Agent/
├── configs/                 # 配置文件
├── src/
│   ├── core/                # CPG、骨架生成、检索、符号约束等
│   └── agent/               # 推理引擎（ReAct）
├── evaluation/              # 评估脚本与数据集入口
├── knowledge_base/          # 漏洞模式/案例库
├── data/                    # 示例合约与测试合约
└── main.py                  # 入口
```

---

## 安全与密钥

- `configs/default.yaml` 中 `model.api_key` 固定为空字符串
- 所有 LLM 调用从环境变量读取 `OPENROUTER_API_KEY`（或兼容 `OPENAI_API_KEY`）
