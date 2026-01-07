"""
可视化模块 - 推理路径可视化

功能：
1. 将Agent访问的节点路径渲染为图
2. 高亮显示漏洞节点和关键操作
3. 标注每一步的推理思考
4. 导出为HTML（交互式）或PNG（静态图）

作者：GraphLog-Agent Team
日期：2025
"""

import networkx as nx
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
import json


class ReasoningVisualizer:
    """
    推理轨迹可视化器

    功能：
    1. 可视化Agent的推理路径
    2. 高亮显示访问过的节点
    3. 标注推理思考和检索结果
    4. 支持HTML和PNG格式导出
    """

    def __init__(self, output_dir: str = "outputs/visualizations"):
        """
        初始化可视化器

        参数：
            output_dir: 输出目录
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def visualize_trace(
        self,
        graph: nx.MultiDiGraph,
        reasoning_trace: List[Dict[str, Any]],
        verdict: Dict[str, Any],
        output_name: str = "reasoning_trace",
        format: str = "html",
    ) -> str:
        """
        可视化推理轨迹

        参数：
            graph: 完整的CPG图
            reasoning_trace: 推理轨迹列表
            verdict: 最终判断
            output_name: 输出文件名
            format: 输出格式（html或png）

        返回：
            输出文件路径
        """
        # 提取访问过的节点
        visited_nodes = set(step["node_id"] for step in reasoning_trace)

        # 构建节点标注
        node_annotations = {}
        for step in reasoning_trace:
            node_id = step["node_id"]
            if node_id not in node_annotations:
                node_annotations[node_id] = []

            annotation = {
                "step": step["step"],
                "thought": step.get("thought", "")[:100],  # 截断长文本
                "action": step.get("action_type", ""),
                "retrieved": len(step.get("retrieved_cases", [])),
            }
            node_annotations[node_id].append(annotation)

        if format == "html":
            output_path = self._visualize_html(
                graph, visited_nodes, node_annotations, verdict, output_name
            )
        elif format == "png":
            output_path = self._visualize_png(
                graph, visited_nodes, node_annotations, verdict, output_name
            )
        else:
            raise ValueError(f"不支持的格式: {format}")

        return output_path

    def _visualize_html(
        self,
        graph: nx.MultiDiGraph,
        visited_nodes: set,
        node_annotations: Dict[int, List[Dict]],
        verdict: Dict[str, Any],
        output_name: str,
    ) -> str:
        """
        生成HTML交互式可视化

        使用pyvis库生成交互式网络图
        """
        try:
            from pyvis.network import Network
        except ImportError:
            print("警告: pyvis未安装，无法生成HTML可视化")
            print("请运行: pip install pyvis")
            return ""

        # 创建网络
        net = Network(
            height="800px",
            width="100%",
            directed=True,
            notebook=False,
            bgcolor="#ffffff",
            font_color="#000000",
        )

        # 设置物理引擎参数
        net.set_options(
            """
        {
            "physics": {
                "enabled": true,
                "barnesHut": {
                    "gravitationalConstant": -8000,
                    "centralGravity": 0.3,
                    "springLength": 95,
                    "springConstant": 0.04
                }
            },
            "nodes": {
                "font": {"size": 12}
            },
            "edges": {
                "arrows": {"to": {"enabled": true}},
                "smooth": {"type": "continuous"}
            }
        }
        """
        )

        # 添加节点
        for node_id in graph.nodes():
            node_data = graph.nodes[node_id]

            # 确定节点颜色
            if node_id in visited_nodes:
                # 访问过的节点
                if node_data.get("has_external_call") or node_data.get(
                    "has_ether_transfer"
                ):
                    color = "#ff6b6b"  # 红色：关键操作
                else:
                    color = "#4ecdc4"  # 青色：普通访问
            else:
                color = "#e0e0e0"  # 灰色：未访问

            # 构建节点标签
            code = node_data.get("raw_code", "")[:40]
            if len(node_data.get("raw_code", "")) > 40:
                code += "..."

            label = f"Node {node_id}\n{code}"

            # 构建悬停提示
            title_parts = [
                f"<b>节点 {node_id}</b>",
                f"函数: {node_data.get('function', 'N/A')}",
                f"类型: {node_data.get('node_type', 'N/A')}",
                f"<br>代码: {node_data.get('raw_code', 'N/A')}",
            ]

            # 添加推理标注
            if node_id in node_annotations:
                title_parts.append("<br><b>推理步骤:</b>")
                for ann in node_annotations[node_id]:
                    title_parts.append(
                        f"<br>步骤{ann['step']}: {ann['action']} "
                        f"(检索到{ann['retrieved']}个案例)"
                    )
                    if ann["thought"]:
                        title_parts.append(f"<br>  思考: {ann['thought']}")

            title = "<br>".join(title_parts)

            # 确定节点大小
            size = 30 if node_id in visited_nodes else 20

            net.add_node(node_id, label=label, title=title, color=color, size=size)

        # 添加边
        for u, v, data in graph.edges(data=True):
            edge_type = data.get("edge_type", "UNKNOWN")

            # 确定边的颜色和样式
            if edge_type == "CFG":
                color = "#95a5a6"
                dashes = False
            elif edge_type == "DFG":
                color = "#3498db"
                dashes = True
            else:
                color = "#bdc3c7"
                dashes = False

            # 边标签
            label = edge_type
            if data.get("variable"):
                label += f"\n{data['variable']}"

            net.add_edge(u, v, title=label, color=color, dashes=dashes)

        # 添加图例
        legend_html = self._create_legend_html(verdict)

        # 保存
        output_path = self.output_dir / f"{output_name}.html"
        net.save_graph(str(output_path))

        # 在HTML中添加图例
        self._inject_legend(output_path, legend_html)

        print(f"HTML可视化已保存到: {output_path}")
        return str(output_path)

    def _visualize_png(
        self,
        graph: nx.MultiDiGraph,
        visited_nodes: set,
        node_annotations: Dict[int, List[Dict]],
        verdict: Dict[str, Any],
        output_name: str,
    ) -> str:
        """
        生成PNG静态图

        使用matplotlib和graphviz生成静态图
        """
        try:
            import matplotlib.pyplot as plt
            import matplotlib.patches as mpatches
        except ImportError:
            print("警告: matplotlib未安装，无法生成PNG可视化")
            print("请运行: pip install matplotlib")
            return ""

        # 创建图形
        fig, ax = plt.subplots(figsize=(16, 12))

        # 使用spring布局
        pos = nx.spring_layout(graph, k=2, iterations=50)

        # 绘制未访问的节点
        unvisited = [n for n in graph.nodes() if n not in visited_nodes]
        nx.draw_networkx_nodes(
            graph,
            pos,
            nodelist=unvisited,
            node_color="lightgray",
            node_size=300,
            alpha=0.3,
            ax=ax,
        )

        # 绘制访问过的节点
        visited_normal = [
            n
            for n in visited_nodes
            if not graph.nodes[n].get("has_external_call")
            and not graph.nodes[n].get("has_ether_transfer")
        ]
        visited_critical = [
            n
            for n in visited_nodes
            if graph.nodes[n].get("has_external_call")
            or graph.nodes[n].get("has_ether_transfer")
        ]

        if visited_normal:
            nx.draw_networkx_nodes(
                graph,
                pos,
                nodelist=visited_normal,
                node_color="lightblue",
                node_size=500,
                alpha=0.8,
                ax=ax,
            )

        if visited_critical:
            nx.draw_networkx_nodes(
                graph,
                pos,
                nodelist=visited_critical,
                node_color="red",
                node_size=600,
                alpha=0.8,
                ax=ax,
            )

        # 绘制边
        cfg_edges = [
            (u, v) for u, v, d in graph.edges(data=True) if d.get("edge_type") == "CFG"
        ]
        dfg_edges = [
            (u, v) for u, v, d in graph.edges(data=True) if d.get("edge_type") == "DFG"
        ]

        if cfg_edges:
            nx.draw_networkx_edges(
                graph,
                pos,
                edgelist=cfg_edges,
                edge_color="gray",
                arrows=True,
                arrowsize=10,
                width=1,
                ax=ax,
            )

        if dfg_edges:
            nx.draw_networkx_edges(
                graph,
                pos,
                edgelist=dfg_edges,
                edge_color="blue",
                arrows=True,
                arrowsize=10,
                width=1,
                style="dashed",
                ax=ax,
            )

        # 绘制节点标签
        labels = {n: str(n) for n in graph.nodes()}
        nx.draw_networkx_labels(
            graph, pos, labels, font_size=8, font_weight="bold", ax=ax
        )

        # 添加图例
        legend_elements = [
            mpatches.Patch(color="lightgray", label="未访问节点"),
            mpatches.Patch(color="lightblue", label="已访问节点"),
            mpatches.Patch(color="red", label="关键操作节点"),
            mpatches.Patch(color="gray", label="CFG边"),
            mpatches.Patch(color="blue", label="DFG边（虚线）"),
        ]
        ax.legend(handles=legend_elements, loc="upper left", fontsize=10)

        # 添加标题
        title = f"推理路径可视化"
        if verdict.get("vulnerable"):
            title += f"\n⚠️ 发现漏洞: {verdict.get('type', 'Unknown')}"
        else:
            title += "\n✓ 未发现漏洞"

        ax.set_title(title, fontsize=14, fontweight="bold")
        ax.axis("off")

        # 保存
        output_path = self.output_dir / f"{output_name}.png"
        plt.tight_layout()
        plt.savefig(output_path, dpi=150, bbox_inches="tight")
        plt.close()

        print(f"PNG可视化已保存到: {output_path}")
        return str(output_path)

    def _create_legend_html(self, verdict: Dict[str, Any]) -> str:
        """创建HTML图例"""
        is_vulnerable = verdict.get("vulnerable", False)

        legend = f"""
        <div style="position: fixed; top: 10px; right: 10px; background: white; 
                    padding: 15px; border: 2px solid #333; border-radius: 5px; 
                    font-family: Arial; z-index: 1000;">
            <h3 style="margin-top: 0;">推理轨迹图例</h3>
            <div style="margin: 5px 0;">
                <span style="display: inline-block; width: 20px; height: 20px; 
                             background: #4ecdc4; border-radius: 50%;"></span>
                已访问节点
            </div>
            <div style="margin: 5px 0;">
                <span style="display: inline-block; width: 20px; height: 20px; 
                             background: #ff6b6b; border-radius: 50%;"></span>
                关键操作节点
            </div>
            <div style="margin: 5px 0;">
                <span style="display: inline-block; width: 20px; height: 20px; 
                             background: #e0e0e0; border-radius: 50%;"></span>
                未访问节点
            </div>
            <hr>
            <div style="margin: 5px 0;">
                <span style="display: inline-block; width: 30px; height: 2px; 
                             background: #95a5a6;"></span>
                CFG边
            </div>
            <div style="margin: 5px 0;">
                <span style="display: inline-block; width: 30px; height: 2px; 
                             background: #3498db; border-top: 2px dashed #3498db;"></span>
                DFG边
            </div>
            <hr>
            <div style="margin-top: 10px; padding: 10px; 
                        background: {'#ffebee' if is_vulnerable else '#e8f5e9'}; 
                        border-radius: 3px;">
                <strong>审计结果:</strong><br>
                {'⚠️ 发现漏洞' if is_vulnerable else '✓ 未发现漏洞'}<br>
                {f"类型: {verdict.get('type', 'Unknown')}<br>" if is_vulnerable else ""}
                {f"严重程度: {verdict.get('severity', 'UNKNOWN')}" if is_vulnerable else ""}
            </div>
        </div>
        """
        return legend

    def _inject_legend(self, html_path: Path, legend_html: str):
        """将图例注入到HTML文件中"""
        try:
            with open(html_path, "r", encoding="utf-8") as f:
                content = f.read()

            # 在</body>之前插入图例
            content = content.replace("</body>", f"{legend_html}</body>")

            with open(html_path, "w", encoding="utf-8") as f:
                f.write(content)
        except Exception as e:
            print(f"注入图例失败: {e}")

    def create_summary_report(
        self,
        reasoning_trace: List[Dict[str, Any]],
        verdict: Dict[str, Any],
        statistics: Dict[str, Any],
        output_name: str = "summary_report",
    ) -> str:
        """
        创建HTML摘要报告

        参数：
            reasoning_trace: 推理轨迹
            verdict: 判断结果
            statistics: 统计信息
            output_name: 输出文件名

        返回：
            输出文件路径
        """
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <meta charset="UTF-8">
            <title>审计报告 - {output_name}</title>
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    max-width: 1200px;
                    margin: 0 auto;
                    padding: 20px;
                    background: #f5f5f5;
                }}
                .header {{
                    background: #2c3e50;
                    color: white;
                    padding: 20px;
                    border-radius: 5px;
                    margin-bottom: 20px;
                }}
                .section {{
                    background: white;
                    padding: 20px;
                    margin-bottom: 20px;
                    border-radius: 5px;
                    box-shadow: 0 2px 4px rgba(0,0,0,0.1);
                }}
                .verdict {{
                    padding: 15px;
                    border-radius: 5px;
                    margin: 10px 0;
                }}
                .vulnerable {{
                    background: #ffebee;
                    border-left: 4px solid #f44336;
                }}
                .safe {{
                    background: #e8f5e9;
                    border-left: 4px solid #4caf50;
                }}
                .step {{
                    border-left: 3px solid #3498db;
                    padding-left: 15px;
                    margin: 10px 0;
                }}
                table {{
                    width: 100%;
                    border-collapse: collapse;
                }}
                th, td {{
                    padding: 10px;
                    text-align: left;
                    border-bottom: 1px solid #ddd;
                }}
                th {{
                    background: #34495e;
                    color: white;
                }}
                .code {{
                    background: #f8f8f8;
                    padding: 10px;
                    border-radius: 3px;
                    font-family: monospace;
                    overflow-x: auto;
                }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>智能合约安全审计报告</h1>
                <p>生成时间: {statistics.get('timestamp', 'N/A')}</p>
            </div>
            
            <div class="section">
                <h2>审计结果</h2>
                <div class="verdict {'vulnerable' if verdict.get('vulnerable') else 'safe'}">
                    <h3>{'⚠️ 发现漏洞' if verdict.get('vulnerable') else '✓ 未发现漏洞'}</h3>
                    {f"<p><strong>漏洞类型:</strong> {verdict.get('type', 'Unknown')}</p>" if verdict.get('vulnerable') else ""}
                    {f"<p><strong>严重程度:</strong> {verdict.get('severity', 'UNKNOWN')}</p>" if verdict.get('vulnerable') else ""}
                    {f"<p><strong>描述:</strong> {verdict.get('description', 'N/A')}</p>" if verdict.get('vulnerable') else ""}
                    {f"<p><strong>修复建议:</strong></p><div class='code'>{verdict.get('fix_suggestion', 'N/A')}</div>" if verdict.get('vulnerable') and verdict.get('fix_suggestion') else ""}
                </div>
            </div>
            
            <div class="section">
                <h2>统计信息</h2>
                <table>
                    <tr><th>指标</th><th>值</th></tr>
                    <tr><td>总步数</td><td>{statistics.get('total_steps', 0)}</td></tr>
                    <tr><td>API调用次数</td><td>{statistics.get('api_calls', 0)}</td></tr>
                    <tr><td>Token使用量</td><td>{statistics.get('total_tokens', 0)}</td></tr>
                    <tr><td>耗时（秒）</td><td>{statistics.get('duration_seconds', 0):.2f}</td></tr>
                    <tr><td>访问节点数</td><td>{statistics.get('nodes_visited', 0)}</td></tr>
                    <tr><td>覆盖率</td><td>{statistics.get('coverage', 0):.2%}</td></tr>
                </table>
            </div>
            
            <div class="section">
                <h2>推理轨迹</h2>
                {"".join([f'''
                <div class="step">
                    <h4>步骤 {step['step']}</h4>
                    <p><strong>节点:</strong> {step['node_id']}</p>
                    <div class="code">{step.get('node_code', 'N/A')}</div>
                    <p><strong>动作:</strong> {step.get('action_type', 'N/A')}</p>
                    {f"<p><strong>检索到:</strong> {len(step.get('retrieved_cases', []))} 个相似案例</p>" if step.get('retrieved_cases') else ""}
                </div>
                ''' for step in reasoning_trace[:20]])}  <!-- 只显示前20步 -->
                {f"<p><em>... 共 {len(reasoning_trace)} 步，仅显示前20步</em></p>" if len(reasoning_trace) > 20 else ""}
            </div>
        </body>
        </html>
        """

        output_path = self.output_dir / f"{output_name}.html"
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        print(f"摘要报告已保存到: {output_path}")
        return str(output_path)


if __name__ == "__main__":
    # 测试代码
    print("=== 可视化模块测试 ===\n")

    # 创建测试图
    test_graph = nx.MultiDiGraph()

    # 添加节点
    for i in range(10):
        test_graph.add_node(
            i,
            function="testFunction",
            node_type="EXPRESSION",
            raw_code=f"statement_{i}",
            has_external_call=(i == 5),
            has_ether_transfer=(i == 5),
        )

    # 添加边
    for i in range(9):
        test_graph.add_edge(i, i + 1, edge_type="CFG", direction="forward")

    test_graph.add_edge(3, 5, edge_type="DFG", variable="amount")

    # 模拟推理轨迹
    test_trace = [
        {
            "step": 1,
            "node_id": 0,
            "node_code": "statement_0",
            "thought": "开始分析",
            "action_type": "Move_Forward",
            "retrieved_cases": [],
        },
        {
            "step": 2,
            "node_id": 1,
            "node_code": "statement_1",
            "thought": "继续前进",
            "action_type": "Move_Forward",
            "retrieved_cases": [],
        },
        {
            "step": 3,
            "node_id": 5,
            "node_code": "statement_5",
            "thought": "发现外部调用",
            "action_type": "VERDICT",
            "retrieved_cases": [{"cve_id": "TEST-001"}],
        },
    ]

    test_verdict = {
        "vulnerable": True,
        "type": "Reentrancy",
        "severity": "CRITICAL",
        "description": "测试漏洞描述",
        "fix_suggestion": "测试修复建议",
    }

    test_stats = {
        "total_steps": 3,
        "api_calls": 3,
        "total_tokens": 450,
        "duration_seconds": 5.2,
        "nodes_visited": 3,
        "coverage": 0.3,
    }

    # 创建可视化器
    visualizer = ReasoningVisualizer()

    # 生成HTML可视化
    print("生成HTML可视化...")
    html_path = visualizer.visualize_trace(
        test_graph, test_trace, test_verdict, output_name="test_trace", format="html"
    )

    # 生成摘要报告
    print("\n生成摘要报告...")
    report_path = visualizer.create_summary_report(
        test_trace, test_verdict, test_stats, output_name="test_summary"
    )

    print("\n测试完成！")
