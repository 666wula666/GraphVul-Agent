import os
import sys
import json
import logging
import networkx as nx
import subprocess
import re
from pathlib import Path
from collections import defaultdict

# Add project root to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.slither_parser import SlitherParser
from src.core.retrieval_engine import SubgraphRetriever

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Constants
PROJECT_ROOT = Path(__file__).parent.parent
SMARTBUGS_DIR = PROJECT_ROOT / "evaluation" / "smartbugs-curated"
VULNS_JSON = SMARTBUGS_DIR / "vulnerabilities.json"
KB_OUTPUT_PATH = PROJECT_ROOT / "knowledge_base" / "smartbugs_patterns.json"

# Category to Fix Suggestion Mapping (Default fallback)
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
            
        # Match pragma solidity ^0.4.24; or pragma solidity 0.4.24;
        match = re.search(r'pragma\s+solidity\s+([\^><=]*)\s*(\d+\.\d+\.\d+)', content)
        if match:
            # operator = match.group(1)
            version = match.group(2)
            
            # Normalize to stable/installed versions
            if version.startswith("0.4"):
                return "0.4.26"
            elif version.startswith("0.5"):
                return "0.5.17"
            elif version.startswith("0.6"):
                return "0.6.12"
            elif version.startswith("0.7"):
                return "0.7.6"
            elif version.startswith("0.8"):
                return "0.8.20" # Assuming recent
                
            return version
        
        # Fallback to 0.4.26 for this dataset as it is very common
        return "0.4.26"
    except Exception:
        return "0.4.26"

def switch_solc_version(solc_ver: str):
    """Switch solc version using solc-select"""
    try:
        # Check if solc-select is in path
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
            # Add neighbors (both incoming and outgoing)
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

def build_knowledge_base():
    vulns_data = load_vulnerabilities()
    retriever = SubgraphRetriever() # Helper to compute hashes
    
    kb_entries = []
    
    total = len(vulns_data)
    
    for idx, entry in enumerate(vulns_data):
        file_path = SMARTBUGS_DIR / entry['path']
        contract_name = entry.get('name', 'Unknown')
        
        if not file_path.exists():
            logger.warning(f"File not found: {file_path}")
            continue
            
        logger.info(f"[{idx+1}/{total}] Processing {contract_name}...")
        
        # 1. Switch solc version
        solc_ver = get_solc_version(str(file_path))
        switch_solc_version(solc_ver)
        
        try:
            # Parse contract
            parser = SlitherParser(str(file_path.absolute()))
            graph = parser.build_graph()
            
            # Map lines to nodes
            for vuln in entry['vulnerabilities']:
                category = vuln['category']
                lines = set(vuln['lines'])
                
                # Find nodes matching lines
                target_nodes = []
                for node_id, data in graph.nodes(data=True):
                    slither_node = data.get('slither_node')
                    if not slither_node:
                        continue
                    
                    # Check source mapping
                    source_lines = set()
                    if slither_node.source_mapping and slither_node.source_mapping.lines:
                        source_lines = set(slither_node.source_mapping.lines)
                    
                    if not source_lines.isdisjoint(lines):
                        target_nodes.append(node_id)
                
                if not target_nodes:
                    # Try fuzzy matching: check if node lines are close to vuln lines (+/- 1 line)
                    for node_id, data in graph.nodes(data=True):
                        slither_node = data.get('slither_node')
                        if not slither_node or not slither_node.source_mapping or not slither_node.source_mapping.lines:
                            continue
                        source_lines = set(slither_node.source_mapping.lines)
                        if any(abs(sl - vl) <= 1 for sl in source_lines for vl in lines):
                             target_nodes.append(node_id)
                
                if not target_nodes:
                    logger.warning(f"No nodes found for lines {lines} in {contract_name} (Category: {category})")
                    continue
                
                # Extract subgraph
                subgraph = extract_subgraph(graph, target_nodes, k=2)
                
                # Compute signatures
                wl_hash = retriever.compute_wl_hash(subgraph)
                structure_sig = retriever.compute_structure_signature(subgraph)
                
                # Extract code snippet (naive approach: read file lines)
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    file_lines = f.readlines()
                    
                # Get min/max lines with context
                min_line = max(1, min(lines) - 2)
                max_line = min(len(file_lines), max(lines) + 2)
                
                code_snippet = "".join(file_lines[min_line-1:max_line])
                
                # Create KB entry
                kb_entry = {
                    "cve_id": f"SB-{contract_name}-{category}-{min(lines)}",
                    "vulnerability_type": category,
                    "severity": "HIGH", # Default
                    "description": f"Vulnerability found in {contract_name} at lines {list(lines)}",
                    "vulnerable_pattern": code_snippet,
                    "fix_suggestion": FIX_SUGGESTIONS.get(category, "Review code carefully."),
                    "wl_hash": wl_hash,
                    "structure_signature": structure_sig,
                    "source_file": str(entry['path']),
                    "source_lines": list(lines)
                }
                
                kb_entries.append(kb_entry)
                
        except Exception as e:
            logger.error(f"Failed to process {contract_name}: {e}")
            continue

    # Load default patterns if available
    default_patterns_path = PROJECT_ROOT / "knowledge_base" / "default_patterns.json"
    if default_patterns_path.exists():
        try:
            with open(default_patterns_path, 'r') as f:
                default_patterns = json.load(f)
                kb_entries.extend(default_patterns)
                logger.info(f"Merged {len(default_patterns)} default patterns")
        except Exception as e:
            logger.warning(f"Failed to load default patterns: {e}")

    # Save to file
    with open(KB_OUTPUT_PATH, 'w') as f:
        json.dump(kb_entries, f, indent=2)
        
    logger.info(f"Knowledge base built with {len(kb_entries)} entries at {KB_OUTPUT_PATH}")

if __name__ == "__main__":
    build_knowledge_base()
