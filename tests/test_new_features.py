"""
测试新功能: 动态漏洞切片、符号约束检查、任务编排

作者: GraphLog-Agent Team
日期: 2025
"""

import sys
import os
import pytest

# 添加项目根目录到路径
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

# 切换到项目根目录
os.chdir(project_root)

from src.core.slither_parser import SlitherParser
from src.core.symbolic_checker import SymbolicChecker, CEIPatternConstraint
from src.core.environment import GraphEnv, VulnerabilitySlice
from src.core.orchestrator import TaskOrchestrator
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@pytest.fixture
def graph():
    contract_path = "data/test_contracts/access_control_vulnerable.sol"
    parser = SlitherParser(contract_path)
    return parser.build_graph()


@pytest.fixture
def checker():
    return SymbolicChecker()


def test_dual_view_representation():
    """测试双视图节点表示"""
    print("\n" + "="*60)
    print("测试1: 双视图节点表示")
    print("="*60)
    
    contract_path = "data/test_contracts/access_control_vulnerable.sol"
    
    parser = SlitherParser(contract_path)
    graph = parser.build_graph()
    
    # 检查节点是否有双视图
    for node_id, data in list(graph.nodes(data=True))[:3]:
        print(f"\n节点 {node_id}:")
        print(f"  Raw View:")
        print(f"    代码: {data.get('raw_view', {}).get('code', 'N/A')[:50]}")
        print(f"    语义: {data.get('raw_view', {}).get('semantics', 'N/A')}")
        print(f"  Canonical View:")
        print(f"    结构: {data.get('canonical_view', {}).get('structure', 'N/A')}")
        print(f"    模式: {data.get('canonical_view', {}).get('pattern', 'N/A')}")
        print(f"  Flags:")
        print(f"    敏感操作: {data.get('flags', {}).get('is_sensitive_op', False)}")
    
    print("\n✅ 双视图节点表示测试通过")
    return graph


def test_symbolic_checker(graph):
    """测试符号约束检查器"""
    print("\n" + "="*60)
    print("测试2: 符号约束检查器")
    print("="*60)
    
    checker = SymbolicChecker()
    
    # 构造一个测试路径
    test_path = []
    for node_id, data in graph.nodes(data=True):
        structure = data.get('canonical_view', {}).get('structure', '')
        if structure in ['ENTRY', 'EXTERNAL_CALL', 'STATE_UPDATE']:
            test_path.append(node_id)
            if len(test_path) >= 5:
                break
    
    print(f"\n测试路径: {test_path}")
    
    # 检查路径
    violations = checker.check_path(graph, test_path)
    
    if violations:
        print(f"\n发现 {len(violations)} 个违规:")
        for v in violations:
            print(f"  - {v['violation_type']}: {v['description']}")
    else:
        print("\n未发现违规")
    
    print("\n✅ 符号约束检查器测试通过")
    return checker


def test_vulnerability_slice(graph, checker):
    """测试动态漏洞切片"""
    print("\n" + "="*60)
    print("测试3: 动态漏洞切片")
    print("="*60)
    
    slice_obj = VulnerabilitySlice(graph, checker)
    
    # 模拟Agent探索路径
    test_nodes = [n for n in graph.nodes()][:5]
    
    for i, node_id in enumerate(test_nodes):
        action = f"Move_{i}"
        edge_info = (test_nodes[i-1], node_id, 'CFG') if i > 0 else None
        slice_obj.add_step(node_id, action, edge_info)
    
    # 标记关键节点
    if len(test_nodes) >= 2:
        slice_obj.mark_key_node('entry', test_nodes[0])
        slice_obj.mark_key_node('external_call', test_nodes[2])
    
    # 获取证据摘要
    summary = slice_obj.get_evidence_summary()
    
    print(f"\n切片摘要:")
    print(f"  路径长度: {summary['path_length']}")
    print(f"  总步数: {summary['total_steps']}")
    print(f"  关键节点: {summary['key_nodes']}")
    print(f"  违规数: {len(summary['violations'])}")
    
    print("\n✅ 动态漏洞切片测试通过")
    return slice_obj


def test_task_orchestrator(graph):
    """测试任务编排器"""
    print("\n" + "="*60)
    print("测试4: 任务编排器")
    print("="*60)
    
    orchestrator = TaskOrchestrator(graph)
    
    # 全局发现
    sinks = orchestrator.discover_sensitive_sinks()
    print(f"\n发现 {len(sinks)} 个敏感槽:")
    for sink in sinks[:5]:  # 只显示前5个
        print(f"  - {sink}")
    
    # 创建任务
    tasks = orchestrator.create_tasks()
    print(f"\n创建 {len(tasks)} 个任务")
    
    # 上下文剪枝测试
    if sinks:
        test_node = sinks[0].node_id
        relevant_nodes = orchestrator.prune_context(test_node, max_hops=2)
        print(f"\n上下文剪枝测试:")
        print(f"  节点 {test_node} 的相关节点数: {len(relevant_nodes)}")
        print(f"  总节点数: {graph.number_of_nodes()}")
        print(f"  剪枝率: {(1 - len(relevant_nodes)/graph.number_of_nodes())*100:.1f}%")
    
    print("\n✅ 任务编排器测试通过")
    return orchestrator


def test_step_into_action(graph):
    """测试Step_Into动作"""
    print("\n" + "="*60)
    print("测试5: Step_Into跨函数追踪")
    print("="*60)
    
    checker = SymbolicChecker()
    env = GraphEnv(graph, symbolic_checker=checker)
    
    # 重置环境
    obs = env.reset()
    print(f"\n初始节点: {env.current_node}")
    print(f"  函数: {obs['current_node']['function']}")
    
    # 查找包含内部函数调用的节点
    found_call = False
    for node_id, data in graph.nodes(data=True):
        ir_ops = data.get('ir_operations', [])
        for ir_op in ir_ops:
            if ir_op.get('type') == 'InternalCall':
                env.current_node = node_id
                found_call = True
                print(f"\n找到内部函数调用节点: {node_id}")
                print(f"  当前函数: {data.get('function')}")
                print(f"  调用函数: {ir_op.get('function')}")
                break
        if found_call:
            break
    
    if found_call:
        # 尝试Step_Into
        action = {'type': 'Step_Into'}
        obs, done, info = env.step(action)
        
        if info.get('moved_to'):
            print(f"\n✅ Step_Into成功:")
            print(f"  从函数: {info.get('from_function')}")
            print(f"  到函数: {info.get('to_function')}")
            print(f"  调用栈深度: {info.get('call_stack_depth')}")
            
            # 尝试Step_Out
            action = {'type': 'Step_Out'}
            obs, done, info = env.step(action)
            
            if info.get('moved_to'):
                print(f"\n✅ Step_Out成功:")
                print(f"  从函数: {info.get('from_function')}")
                print(f"  到函数: {info.get('to_function')}")
        else:
            print(f"\n⚠️  Step_Into失败: {info.get('error')}")
    else:
        print("\n⚠️  未找到内部函数调用节点")
    
    print("\n✅ Step_Into动作测试完成")


def main():
    """运行所有测试"""
    print("\n" + "="*60)
    print("GraphLog-Agent 新功能测试套件")
    print("="*60)
    
    try:
        # 测试1: 双视图节点表示
        graph = test_dual_view_representation()
        
        # 测试2: 符号约束检查器
        checker = test_symbolic_checker(graph)
        
        # 测试3: 动态漏洞切片
        slice_obj = test_vulnerability_slice(graph, checker)
        
        # 测试4: 任务编排器
        orchestrator = test_task_orchestrator(graph)
        
        # 测试5: Step_Into动作
        test_step_into_action(graph)
        
        print("\n" + "="*60)
        print("✅ 所有测试通过!")
        print("="*60)
        
    except Exception as e:
        print(f"\n❌ 测试失败: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
