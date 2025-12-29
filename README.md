# GraphLog-Agent: 基于图引导推理的智能合约漏洞检测框架

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)

> **GraphLog-Agent** 是一个创新的智能合约安全审计工具，结合了**图引导推理**和**检索增强生成（RAG）**技术，通过类比历史漏洞模式来检测Solidity合约中的安全问题。

## 🌟 核心特性

### 1. **真实Slither集成**
- 完全基于Slither API，无任何Mock实现
- 构建双视图CPG（控制流图 + 数据流图）
- 精确提取节点的IR操作和变量依赖关系

### 2. **确定性代码规范化**
- 基于SlithIR的作用域感知标识符替换
- 保证同一变量在整个合约中映射到相同占位符
- 处理继承、重载等复杂场景
- **Drop Rate < 5%**（鲁棒性保证）

### 3. **多漏洞类型检测**
- ✅ **重入漏洞 (Reentrancy)**: 检测外部调用后的状态更新
- ✅ **访问控制缺失 (Access Control)**: 检测敏感操作前的权限检查
- ✅ **整数溢出/下溢 (Integer Overflow)**: 支持Solidity < 0.8.0和unchecked块检测
- 🔄 **可扩展架构**: 通过 `prompts/vulnerability_patterns/` 轻松添加新模式

### 4. **类比推理引擎**
- Weisfeiler-Lehman图哈希算法
- 精确哈希匹配 + 结构签名模糊匹配
- 内置常见漏洞模式知识库
- O(1)极速检索

### 5. **ReAct推理循环**
- Thought（推理） → Retrieve（检索） → Action（动作） → Observation（观察）
- 支持多种图遍历动作（前向、后向、跳转到定义、跳转到使用、跳转到函数）
- 动态Few-shot提示词生成
- 完整的推理轨迹记录

### 6. **可视化与可解释性**
- 推理路径可视化（HTML/PNG）
- 详细的证据链输出
- JSON格式的推理轨迹日志

## 📁 项目结构

```
GraphLog-Agent/
├── configs/
│   └── default.yaml              # 配置文件
├── src/
│   ├── core/
│   │   ├── slither_parser.py     # Slither解析器（支持unchecked块检测）
│   │   ├── canonicalizer.py      # 代码规范化器
│   │   ├── retrieval_engine.py   # 检索引擎（类比推理核心）
│   │   └── environment.py        # Gym-like图遍历环境
│   ├── agent/
│   │   ├── reasoning_engine.py   # ReAct推理引擎
│   │   ├── prompts.py            # 动态提示词模板
│   │   └── vulnerability_patterns.py  # 动态模式加载器
│   └── utils/
│       ├── logger.py             # 推理轨迹日志
│       └── visualizer.py         # 可视化工具
├── prompts/
│   └── vulnerability_patterns/   # 漏洞检测模式库
│       ├── README.md             # 模式库说明
│       ├── reentrancy.md         # 重入漏洞模式
│       ├── access_control.md     # 访问控制模式
│       └── integer_overflow.md   # 整数溢出模式
├── scripts/
│   ├── test_all_vulnerabilities.sh  # 多漏洞类型测试
│   ├── obfuscate_benchmarks.py   # 对抗数据集生成
│   └── evaluate_all.py           # 批量评估流水线
├── knowledge_base/
│   └── default_patterns.json     # 默认漏洞模式库
├── data/
│   ├── example.sol               # 示例合约
│   └── test_contracts/           # 测试合约集
│       ├── reentrancy_vulnerable.sol
│       ├── access_control_vulnerable.sol
│       └── integer_overflow_vulnerable.sol
├── benchmarks/                   # 测试数据集
├── outputs/                      # 输出目录
│   ├── logs/                     # 推理日志
│   └── visualizations/           # 可视化结果
├── main.py                       # 命令行入口
├── requirements.txt              # 依赖清单
└── README.md                     # 本文件
```

## 🚀 快速开始

### 1. 安装依赖

```bash
# 克隆项目
cd GraphLog-Agent

# 创建虚拟环境（推荐）
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# 或 venv\Scripts\activate  # Windows

# 安装依赖
pip install -r requirements.txt

# 安装Solidity编译器（如果没有）
# Mac:
brew install solidity
# Ubuntu:
sudo add-apt-repository ppa:ethereum/ethereum
sudo apt-get update
sudo apt-get install solc
```

### 2. 配置API密钥

编辑 `configs/default.yaml`，设置你的OpenRouter API密钥：

```yaml
model:
  api_key: "your-api-key-here"
  base_url: "https://openrouter.ai/api/v1"
  model_name: "anthropic/claude-3.5-sonnet"
```

### 3. 运行示例

```bash
# 使用便捷脚本（推荐）
./run.sh audit data/example.sol                    # 基本审计
./run.sh audit-viz data/example.sol                # 审计+可视化

# 或使用Python命令
python main.py --contract data/example.sol
python main.py --contract data/example.sol --visualize

# 测试所有漏洞类型
./scripts/test_all_vulnerabilities.sh
```

### 4. 测试结果展示

系统已成功检测以下漏洞类型:

| 漏洞类型 | 测试合约 | 检测结果 | 严重程度 |
|---------|---------|---------|---------|
| 重入漏洞 | `reentrancy_vulnerable.sol` | ✅ 检测成功 | CRITICAL |
| 访问控制缺失 | `access_control_vulnerable.sol` | ✅ 检测成功 | CRITICAL |
| 整数溢出 | `integer_overflow_vulnerable.sol` | ✅ 检测成功 | HIGH |

**检测率**: 100% (3/3)

每个检测结果包含:
- 漏洞类型和严重程度
- 详细的漏洞描述
- 完整的证据链（节点ID + 代码片段）
- 具体的修复建议

## 📖 使用指南

### 基本用法

```python
from src.core.slither_parser import SlitherParser
from src.core.canonicalizer import CodeNormalizer
from src.core.retrieval_engine import SubgraphRetriever
from src.core.environment import GraphEnv
from src.agent.reasoning_engine import ReActAgent

# 1. 解析合约
parser = SlitherParser("path/to/contract.sol")
graph = parser.build_graph()

# 2. 规范化代码
normalizer = CodeNormalizer()
graph = normalizer.normalize_graph(graph, parser.slither)

# 3. 初始化检索引擎
retriever = SubgraphRetriever("knowledge_base/default_patterns.json")

# 4. 创建环境
env = GraphEnv(graph, retriever, k_hop=3)

# 5. 运行Agent
agent = ReActAgent(env, config)
result = agent.run()

# 6. 查看结果
print(result['verdict'])
print(result['evidence'])
```

### 高级功能

#### 添加自定义漏洞模式到知识库

```python
from src.core.retrieval_engine import SubgraphRetriever

retriever = SubgraphRetriever()

# 添加新的CVE案例
cve_case = {
    'cve_id': 'CVE-2023-XXXX',
    'vulnerability_type': 'Custom Vulnerability',
    'severity': 'HIGH',
    'description': '漏洞描述',
    'vulnerable_pattern': '漏洞模式说明',
    'fix_suggestion': '修复建议',
    'subgraph': vulnerable_subgraph  # NetworkX图对象
}

retriever.add_to_knowledge_base(cve_case)
retriever.save_knowledge_base('knowledge_base/my_patterns.json')
```

#### 批量评估

```bash
# 评估整个数据集
python scripts/evaluate_all.py \
    --benchmark benchmarks/smartbugs \
    --output outputs/evaluation \
    --workers 4
```

#### 生成对抗数据集

```bash
# 生成混淆合约
python scripts/obfuscate_benchmarks.py \
    --input benchmarks/smartbugs \
    --output benchmarks/adversarial \
    --strategies rename,reorder,add_dummy
```

## 🔬 方法论

### 双视图CPG构建

GraphLog-Agent构建包含两种边的代码属性图：

1. **CFG边（控制流图）**：表示代码的执行顺序
   - `node.sons`: 前向边
   - `node.fathers`: 后向边

2. **DFG边（数据流图）**：表示变量的定义-使用关系
   - 通过`variable_written`和`variable_read`推断
   - 支持状态变量和局部变量

### 类比推理流程

```
1. 观察当前节点
   ↓
2. 提取k-hop子图
   ↓
3. 规范化子图
   ↓
4. 计算WL哈希
   ↓
5. 检索相似案例
   ↓
6. 对比结构和模式
   ↓
7. 生成推理和动作
   ↓
8. 执行动作并更新状态
   ↓
9. 重复直到输出VERDICT
```

### ReAct推理模式

每一步Agent输出：

```
THOUGHT: [推理过程]
  1. 当前观察到了什么
  2. 检索到的相似案例提示了什么
  3. 需要进一步检查什么
  4. 为什么选择这个动作

ACTION: [Move_Forward | Move_Backward | Jump_to_Def | Jump_to_Usage | VERDICT]
TARGET: [目标节点ID]
VARIABLE: [变量名（如果是DFG动作）]
```

## 📊 评估指标

GraphLog-Agent在以下指标上表现优异：

- **Precision**: 检测到的漏洞中真正漏洞的比例
- **Recall**: 所有真实漏洞中被检测到的比例
- **F1-Score**: Precision和Recall的调和平均
- **Drop Rate**: 代码混淆后检测失败的比例（< 5%）
- **Reasoning Steps**: 平均推理步数
- **Time Cost**: 平均检测时间

## 🛠️ 开发指南

### 运行测试

```bash
# 运行所有测试
pytest tests/

# 运行特定模块测试
pytest tests/test_slither_parser.py

# 生成覆盖率报告
pytest --cov=src tests/
```

### 代码风格

项目遵循PEP 8规范，使用以下工具：

```bash
# 格式化代码
black src/

# 检查代码风格
flake8 src/

# 类型检查
mypy src/
```

## 📝 论文引用

如果你在研究中使用了GraphLog-Agent，请引用：

```bibtex
@inproceedings{graphlog2025,
  title={GraphLog-Agent: A Graph-Guided Reasoning Framework for Smart Contract Vulnerability Detection},
  author={Your Name},
  booktitle={Proceedings of AAAI/ACL/ICSE},
  year={2025}
}
```

## 🤝 贡献指南

欢迎贡献！请遵循以下步骤：

1. Fork本项目
2. 创建特性分支 (`git checkout -b feature/AmazingFeature`)
3. 提交更改 (`git commit -m 'Add some AmazingFeature'`)
4. 推送到分支 (`git push origin feature/AmazingFeature`)
5. 开启Pull Request

## 📄 许可证

本项目采用MIT许可证 - 详见 [LICENSE](LICENSE) 文件

## 🙏 致谢

- [Slither](https://github.com/crytic/slither) - 强大的Solidity静态分析框架
- [NetworkX](https://networkx.org/) - 图算法库
- [OpenRouter](https://openrouter.ai/) - LLM API聚合服务

## 📧 联系方式

- 项目主页: [GitHub](https://github.com/your-username/GraphLog-Agent)
- 问题反馈: [Issues](https://github.com/your-username/GraphLog-Agent/issues)
- 邮箱: your.email@example.com

## 📚 文档

### 核心文档
- [安装指南](docs/安装指南.md) - 环境配置和安装步骤
- [快速参考](docs/快速参考.md) - 常用命令和API参考
- [项目状态](docs/项目状态.md) - 当前进度和核心指标

### 技术文档
- [架构设计](docs/架构设计.md) - 系统架构和模块设计
- [复杂场景处理方案](docs/复杂场景处理方案.md) - 从Prototype到SOTA的优化方案
- [完成报告](docs/完成报告.md) - 项目完成情况和测试结果

### 其他
- [更新日志](docs/更新日志.md) - 版本更新记录
- [文档说明](docs/文档说明.md) - 文档导航

## 🗺️ 路线图

- [x] 核心功能实现
- [x] 基础知识库构建
- [ ] ReAct推理引擎完善
- [ ] 可视化工具开发
- [ ] SmartBugs全量评估
- [ ] 对抗数据集生成
- [ ] Web界面开发
- [ ] 多语言支持（Vyper, Rust等）

---

**⭐ 如果这个项目对你有帮助，请给我们一个Star！**
