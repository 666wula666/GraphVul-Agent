import os
import sys
import json
import logging
import networkx as nx
import subprocess
import re
from pathlib import Path
from collections import defaultdict
import yaml

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.slither_parser import SlitherParser
from src.core.retrieval_engine import SubgraphRetriever
from src.core.canonicalizer import CodeNormalizer, SubgraphNormalizer
from src.core.llm_symbolic_checker import LLMSymbolicChecker

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Constants
PROJECT_ROOT = Path(__file__).parent.parent
SMARTBUGS_DIR = PROJECT_ROOT / "evaluation" / "smartbugs-curated"
VULNS_JSON = SMARTBUGS_DIR / "vulnerabilities.json"
KB_OUTPUT_PATH = PROJECT_ROOT / "knowledge_base" / "smartbugs_patterns_refined.json"

# Load config to get API Key for Expert Logic
def load_config():
    try:
        config_path = PROJECT_ROOT / "configs" / "default.yaml"
        with open(config_path, 'r') as f:
            return yaml.safe_load(f)
    except Exception as e:
        logger.warning(f"Failed to load config: {e}")
        return {}

CONFIG = load_config()

# Category to Fix Suggestion Mapping (Fallback)
FIX_SUGGESTIONS = {
    "access_control": "Ensure proper access control checks (e.g., require(msg.sender == owner)) are in place for sensitive functions.",
    "arithmetic": "Use SafeMath or Solidity 0.8+ to prevent integer overflows/underflows.",
    "reentrancy": "Apply the Checks-Effects-Interactions pattern or use a ReentrancyGuard.",
    "denial_of_service": "Avoid unbounded loops and external calls that can fail or consume excessive gas.",
    "bad_randomness": "Do not use block properties (timestamp, blockhash) for randomness. Use Chainlink VRF.",
    "front_running": "Use commit-reveal schemes or avoid transaction ordering dependencies.",
    "time_manipulation": "Avoid using block.timestamp for critical logic or allow a tolerance of 15-900 seconds.",
    "unchecked_low_level_calls": "Always check the return value of low-level calls (call, delegatecall, send).",
    "short_addresses": "Validate input data length to prevent short address attacks.",
    "other": "Review the logic carefully for specific implementation bugs."
}

def get_solc_version(contract_path: str) -> str:
    """Extract solc version from contract file and normalize to installed versions"""
    try:
        with open(contract_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            
        match = re.search(r'pragma\s+solidity\s+([\^><=]*)\s*(\d+\.\d+\.\d+)', content)
        if match:
            version = match.group(2)
            if version.startswith("0.4"): return "0.4.26"
            elif version.startswith("0.5"): return "0.5.17"
            elif version.startswith("0.6"): return "0.6.12"
            elif version.startswith("0.7"): return "0.7.6"
            elif version.startswith("0.8"): return "0.8.20"
            return version
        return "0.4.26"
    except Exception:
        return "0.4.26"

def switch_solc_version(solc_ver: str):
    """Switch solc version using solc-select"""
    try:
        solc_select_cmd = "solc-select"
        if os.path.exists("/opt/anaconda3/envs/graphlog-agent/bin/solc-select"):
            solc_select_cmd = "/opt/anaconda3/envs/graphlog-agent/bin/solc-select"
        elif os.path.exists("/opt/anaconda3/bin/solc-select"):
            solc_select_cmd = "/opt/anaconda3/bin/solc-select"
            
        subprocess.run([solc_select_cmd, "use", solc_ver], 
                       capture_output=True, check=False)
    except Exception as e:
        logger.warning(f"Failed to switch solc version: {e}")

def load_vulnerabilities():
    with open(VULNS_JSON, 'r') as f:
        return json.load(f)

def extract_subgraph(graph: nx.MultiDiGraph, center_nodes: list, k: int = 2) -> nx.MultiDiGraph:
    """Extract k-hop subgraph around center nodes"""
    nodes_to_include = set(center_nodes)
    current_frontier = set(center_nodes)
    
    for _ in range(k):
        next_frontier = set()
        for node in current_frontier:
            if node in graph:
                for neighbor in graph.successors(node):
                    if neighbor not in nodes_to_include:
                        nodes_to_include.add(neighbor)
                        next_frontier.add(neighbor)
                for neighbor in graph.predecessors(node):
                    if neighbor not in nodes_to_include:
                        nodes_to_include.add(neighbor)
                        next_frontier.add(neighbor)
        current_frontier = next_frontier
        
    return graph.subgraph(list(nodes_to_include)).copy()

def generate_expert_logic(code_snippet: str, vuln_type: str, canon_code: str) -> str:
    """Use LLM to generate expert logic description"""
    # Initialize LLM Checker (reuse logic)
    # We will construct a direct prompt here instead of using the full checker class for simplicity
    
    from openai import OpenAI
    
    api_key = os.getenv('OPENROUTER_API_KEY') or os.getenv('OPENAI_API_KEY') or CONFIG.get('model', {}).get('api_key')
    base_url = os.getenv('OPENAI_BASE_URL') or os.getenv('BASE_URL') or CONFIG.get('model', {}).get('base_url') or 'https://llm.onerouter.pro/v1'
    model_name = os.getenv('MODEL_NAME') or os.getenv('DEFAULT_MODEL_NAME') or CONFIG.get('model', {}).get('model_name') or 'gpt-4o'
    
    if not api_key:
        return "Expert logic generation skipped (No API Key)"
        
    client = OpenAI(api_key=api_key, base_url=base_url)
    
    prompt = f"""
You are a top-tier smart contract security expert.
Analyze the following vulnerable code snippet and its canonical form.
Vulnerability Type: {vuln_type}

Original Code:
```solidity
{code_snippet}
```

Canonical Code (Variables normalized):
```
{canon_code}
```

Task:
Generate a concise "Expert Logic Description" that explains the vulnerability pattern structurally.
Focus on the data flow and control flow that leads to the vulnerability.
Do not mention specific variable names from the original code, use general terms (e.g., "state variable", "external call").
Example Output: "The function performs an external call to an untrusted address before updating the user's balance, violating the Checks-Effects-Interactions pattern."

Expert Logic Description:
"""
    try:
        logger.info("Expert Logic LLM 提示词:\n%s", prompt)
        response = client.chat.completions.create(
            model=model_name,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
            max_tokens=150
        )
        return response.choices[0].message.content.strip()
    except Exception as e:
        logger.warning(f"LLM generation failed: {e}")
        return "Expert logic generation failed."

def build_refined_kb():
    vulns_data = load_vulnerabilities()
    retriever = SubgraphRetriever()
    
    kb_entries = []
    total = len(vulns_data)
    
    # Limit for demonstration/quota purposes? The user implies "build it", so we try all.
    # But to be safe with time, we process carefully.
    
    for idx, entry in enumerate(vulns_data):
        file_path = SMARTBUGS_DIR / entry['path']
        contract_name = entry.get('name', 'Unknown')
        
        if not file_path.exists():
            continue
            
        logger.info(f"[{idx+1}/{total}] Processing {contract_name}...")
        
        # 1. Switch solc
        solc_ver = get_solc_version(str(file_path))
        switch_solc_version(solc_ver)
        
        try:
            # 2. Parse & Normalize
            parser = SlitherParser(str(file_path.absolute()))
            graph = parser.build_graph()
            
            # Initialize CodeNormalizer for this contract
            normalizer = CodeNormalizer()
            if parser.slither:
                graph = normalizer.normalize_graph(graph, parser.slither)
            
            subgraph_normalizer = SubgraphNormalizer(normalizer)
            
            # 3. Process Vulnerabilities
            for vuln in entry['vulnerabilities']:
                category = vuln['category']
                lines = set(vuln['lines'])
                
                # Heuristic Node Selection based on lines
                target_nodes = []
                for node_id, data in graph.nodes(data=True):
                    slither_node = data.get('slither_node')
                    if not slither_node: continue
                    
                    source_lines = set()
                    if slither_node.source_mapping and slither_node.source_mapping.lines:
                        source_lines = set(slither_node.source_mapping.lines)
                    
                    # Exact or fuzzy match
                    if not source_lines.isdisjoint(lines) or any(abs(sl - vl) <= 1 for sl in source_lines for vl in lines):
                        target_nodes.append(node_id)
                
                if not target_nodes:
                    continue
                
                # 4. Extract Subgraph
                # Use 2-hop context as requested/default
                subgraph = extract_subgraph(graph, target_nodes, k=2)
                
                # 5. Neuro-Symbolic Processing
                # Normalize subgraph structure
                norm_subgraph = subgraph_normalizer.normalize_subgraph(subgraph)
                
                # Compute Fingerprints
                wl_hash = retriever.compute_wl_hash(norm_subgraph)
                structure_sig = retriever.compute_structure_signature(norm_subgraph)
                
                # Extract Code Snippets
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    file_lines = f.readlines()
                
                min_line = max(1, min(lines) - 2)
                max_line = min(len(file_lines), max(lines) + 2)
                original_snippet = "".join(file_lines[min_line-1:max_line])
                
                # Generate Canonical Code Snippet (from graph nodes)
                canon_snippet_lines = []
                for n in norm_subgraph.nodes():
                    code = norm_subgraph.nodes[n].get('canon_code', '')
                    if code: canon_snippet_lines.append(code)
                canon_snippet = "\n".join(canon_snippet_lines)
                
                # 6. Expert Enrichment (LLM)
                # Only generate if we haven't seen this specific hash/pattern before to save quota
                # But here we want high quality, so we generate.
                # To avoid excessive calls, maybe we skip if code is too short or empty
                expert_logic = "Pending generation..."
                if len(canon_snippet) > 10:
                     expert_logic = generate_expert_logic(original_snippet, category, canon_snippet)
                
                kb_entry = {
                    "cve_id": f"SB-{contract_name}-{category}-{min(lines)}",
                    "vulnerability_type": category,
                    "severity": "HIGH",
                    "description": f"Vulnerability in {contract_name}",
                    "vulnerable_pattern": original_snippet,
                    "canonical_pattern": canon_snippet,
                    "expert_logic": expert_logic,
                    "fix_suggestion": FIX_SUGGESTIONS.get(category, "Review code."),
                    "wl_hash": wl_hash,
                    "structure_signature": structure_sig,
                    "source_file": str(entry['path']),
                    "source_lines": list(lines)
                }
                
                kb_entries.append(kb_entry)
                
        except Exception as e:
            logger.error(f"Error processing {contract_name}: {e}")
            continue

    # Load default patterns
    default_patterns_path = PROJECT_ROOT / "knowledge_base" / "default_patterns.json"
    if default_patterns_path.exists():
        try:
            with open(default_patterns_path, 'r') as f:
                default_patterns = json.load(f)
                kb_entries.extend(default_patterns)
        except: pass

    # Save
    with open(KB_OUTPUT_PATH, 'w') as f:
        json.dump(kb_entries, f, indent=2)
    
    logger.info(f"Refined Knowledge Base saved to {KB_OUTPUT_PATH} with {len(kb_entries)} entries.")

if __name__ == "__main__":
    build_refined_kb()
