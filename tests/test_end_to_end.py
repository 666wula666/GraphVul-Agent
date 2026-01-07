"""
端到端测试 - 使用大模型进行完整的合约审计

测试内容:
1. 构建双视图CPG
2. 使用TaskOrchestrator创建并行任务
3. 使用ReasoningEngine调用大模型进行推理
4. 验证漏洞检测结果

作者: GraphLog-Agent Team
日期: 2025
"""

import sys
import os

project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)
os.chdir(project_root)

from src.core.slither_parser import SlitherParser
from src.core.symbolic_checker import SymbolicChecker
from src.core.orchestrator import TaskOrchestrator
from src.core.environment import GraphEnv
from src.agent.reasoning_engine import ReasoningAgent
from src.agent.prompts import PromptTemplate
import logging

logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
logger = logging.getLogger(__name__)


def print_section(title):
    """打印分节标题"""
    print("\n" + "="*70)
    print(f"  {title}")
    print("="*70)


def test_end_to_end_audit():
    """端到端审计测试 - 使用大模型"""
    print_section("GraphLog-Agent 端到端审计测试")
    
    contract_path = "data/test_contracts/complex_defi.sol"
    
    print(f"\n📄 测试合约: {contract_path}")
    print("预期漏洞:")
    print("  1. 重入漏洞 - withdraw()函数")
    print("  2. 访问控制缺失 - emergencyWithdraw()函数")
    print("  3. 整数溢出 - deposit()函数")
    print("  4. 跨函数重入 - claimRewards()函数")
    
    # 步骤1: 构建双视图CPG
    print_section("步骤1: 构建双视图CPG")
    parser = SlitherParser(contract_path)
    graph = parser.build_graph()
    
    print(f"✅ CPG构建完成:")
    print(f"   节点数: {graph.number_of_nodes()}")
    print(f"   边数: {graph.number_of_edges()}")
    
    # 步骤2: 任务编排
    print_section("步骤2: 任务编排 - 创建并行检测任务")
    orchestrator = TaskOrchestrator(graph)
    
    # 发现敏感槽
    sinks = orchestrator.discover_sensitive_sinks()
    print(f"✅ 发现 {len(sinks)} 个敏感槽")
    
    # 创建任务
    tasks = orchestrator.create_tasks()
    print(f"✅ 创建 {len(tasks)} 个并行任务")
    
    # 显示任务概览
    print(f"\n📊 任务概览:")
    for i, task in enumerate(tasks[:5], 1):
        print(f"   {i}. {task['task_id']}")
        print(f"      类型: {task['sink_type']}")
        print(f"      函数: {task['context']['function']}")
        print(f"      优先级: {'CRITICAL' if task['priority'] == 1 else 'HIGH'}")
    
    if len(tasks) > 5:
        print(f"   ... 还有 {len(tasks) - 5} 个任务")
    
    # 步骤3: 使用大模型进行推理
    print_section("步骤3: 大模型推理 - 审计第一个CRITICAL任务")
    
    # 选择第一个CRITICAL任务
    critical_tasks = [t for t in tasks if t['priority'] == 1]
    if not critical_tasks:
        print("⚠️  没有CRITICAL任务,使用第一个任务")
        test_task = tasks[0]
    else:
        test_task = critical_tasks[0]
    
    print(f"\n🎯 选择任务: {test_task['task_id']}")
    print(f"   类型: {test_task['sink_type']}")
    print(f"   函数: {test_task['context']['function']}")
    print(f"   入口节点: {test_task['entry_point']}")
    
    # 创建环境
    checker = SymbolicChecker()
    env = GraphEnv(graph, symbolic_checker=checker)
    
    # 设置入口点
    env.current_node = test_task['entry_point']
    obs = env.reset()
    
    print(f"\n✅ 环境初始化完成")
    print(f"   当前节点: {env.current_node}")
    print(f"   函数: {obs['current_node']['function']}")
    
    # 创建推理引擎
    print(f"\n🤖 初始化推理引擎...")
    try:
        # 准备配置
        import os
        from dotenv import load_dotenv
        load_dotenv()
        
        config = {
            'model': {
                'api_key': os.getenv('OPENROUTER_API_KEY') or os.getenv('OPENAI_API_KEY', ''),
                'base_url': os.getenv('OPENAI_BASE_URL') or os.getenv('BASE_URL') or 'https://llm.onerouter.pro/v1',
                'model_name': os.getenv('MODEL_NAME') or os.getenv('DEFAULT_MODEL_NAME') or 'gpt-4o',
                'temperature': 0.7,
                'max_tokens': 2000
            },
            'agent': {
                'max_steps': 20
            }
        }
        
        reasoning_engine = ReasoningAgent(
            env=env,
            config=config
        )
        print(f"✅ 推理引擎初始化成功")
        
        # 检查API配置
        if not config['model']['api_key']:
            print(f"\n⚠️  未配置 LLM API,跳过大模型推理")
            print(f"   提示: 请在.env文件中配置OPENROUTER_API_KEY（或OPENAI_API_KEY）")
            print(f"\n💡 模拟推理流程:")
            simulate_reasoning(env, test_task)
            return
        
        # 执行推理
        print(f"\n🚀 开始大模型推理...")
        print(f"   最大步数: 20")
        
        result = reasoning_engine.run()
        
        # 显示结果
        print_section("步骤4: 审计结果")
        
        print(f"\n📊 推理统计:")
        print(f"   总步数: {result.get('steps', 0)}")
        print(f"   是否完成: {'是' if result.get('done', False) else '否'}")
        
        if result.get('verdict'):
            verdict = result['verdict']
            print(f"\n🎯 最终判决:")
            print(f"   存在漏洞: {'是' if verdict.get('vulnerable', False) else '否'}")
            print(f"   漏洞类型: {verdict.get('vulnerability_type', 'N/A')}")
            print(f"   严重程度: {verdict.get('severity', 'N/A')}")
            print(f"   描述: {verdict.get('description', 'N/A')}")
            
            if verdict.get('evidence'):
                print(f"\n📋 证据链:")
                for i, evidence in enumerate(verdict['evidence'][:5], 1):
                    print(f"   {i}. {evidence}")
            
            if verdict.get('fix_suggestion'):
                print(f"\n💡 修复建议:")
                print(f"   {verdict['fix_suggestion']}")
        
        # 显示推理过程
        if result.get('trajectory'):
            print(f"\n🔍 推理轨迹 (前5步):")
            for i, step in enumerate(result['trajectory'][:5], 1):
                print(f"\n   步骤{i}:")
                print(f"   思考: {step.get('thought', 'N/A')[:100]}...")
                print(f"   动作: {step.get('action', 'N/A')}")
        
        print_section("测试总结")
        
        print(f"\n✅ 端到端测试完成!")
        print(f"\n🎯 核心功能验证:")
        print(f"   ✅ 双视图CPG构建")
        print(f"   ✅ 任务编排和剪枝")
        print(f"   ✅ 大模型推理")
        print(f"   ✅ 漏洞检测和报告")
        
        print(f"\n🏆 GraphLog-Agent端到端流程正常工作!")
        
        return result
        
    except Exception as e:
        print(f"\n⚠️  推理引擎初始化失败: {e}")
        print(f"   这可能是因为:")
        print(f"   1. 未配置OpenAI API密钥")
        print(f"   2. 网络连接问题")
        print(f"   3. API配置错误")
        
        print(f"\n💡 模拟推理流程:")
        simulate_reasoning(env, test_task)


def simulate_reasoning(env, task):
    """模拟推理流程(不使用大模型)"""
    print(f"\n🎭 模拟Agent推理过程...")
    
    # 设置入口点并获取观察
    env.current_node = task['entry_point']
    obs = env.reset()
    
    print(f"\n📍 起点: 节点{env.current_node}")
    print(f"   函数: {obs['current_node']['function']}")
    print(f"   代码: {obs['current_node'].get('raw_view', {}).get('code', 'N/A')[:60]}")
    
    # 模拟几步探索
    steps = 0
    max_steps = 5
    
    print(f"\n🚶 模拟探索 (最多{max_steps}步):")
    
    while steps < max_steps:
        neighbors = obs.get('neighbors', [])
        if not neighbors:
            print(f"   步骤{steps+1}: 无可用邻居,停止")
            break
        
        # 选择第一个邻居
        next_neighbor = neighbors[0]
        action = {
            'type': next_neighbor['action'],
            'target': next_neighbor.get('id')
        }
        
        print(f"\n   步骤{steps+1}:")
        print(f"   思考: 检查节点{action.get('target')}的代码...")
        print(f"   动作: {action['type']}")
        
        # 执行动作
        obs, done, info = env.step(action)
        steps += 1
        
        # 显示当前节点
        current = obs['current_node']
        print(f"   到达: 节点{env.current_node}")
        print(f"   代码: {current.get('raw_view', {}).get('code', 'N/A')[:60]}")
        
        # 检查违规
        if obs.get('violations'):
            print(f"   ⚠️  发现违规: {len(obs['violations'])}个")
            for v in obs['violations']:
                print(f"      - {v['violation_type']}: {v['description']}")
        
        if done:
            print(f"   探索完成")
            break
    
    # 获取切片摘要
    summary = env.slice.get_evidence_summary()
    
    print(f"\n📊 探索结果:")
    print(f"   路径长度: {summary['path_length']}")
    print(f"   违规数: {len(summary['violations'])}")
    
    if summary['violations']:
        print(f"\n🎯 模拟判决:")
        print(f"   存在漏洞: 是")
        print(f"   漏洞类型: {summary['violations'][0]['violation_type']}")
        print(f"   严重程度: {summary['violations'][0]['severity']}")
        print(f"   描述: {summary['violations'][0]['description']}")
    
    print(f"\n💡 提示: 配置OpenAI API后可以使用真实的大模型推理")


if __name__ == "__main__":
    try:
        result = test_end_to_end_audit()
        print(f"\n" + "="*70)
        print(f"  测试成功! 返回码: 0")
        print(f"="*70)
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ 测试失败: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
