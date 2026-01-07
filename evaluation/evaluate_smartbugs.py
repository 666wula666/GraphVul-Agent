import os
import sys
import json
import yaml
import glob
import subprocess
import logging
import argparse
from typing import Dict, List, Set, Any
from pathlib import Path
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

# Add the current directory to sys.path to allow imports from local modules
current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

# Import BaselineGPT for comparison
try:
    from baseline_gpt import BaselineGPT
except ImportError:
    # Fallback if running from root
    sys.path.append(os.path.join(os.getcwd(), 'evaluation'))
    from baseline_gpt import BaselineGPT

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Constants
EVAL_ROOT = Path(__file__).parent
PROJECT_ROOT = EVAL_ROOT.parent
DATASET_ROOT = EVAL_ROOT / "smartbugs-curated"
VULNS_JSON = DATASET_ROOT / "vulnerabilities.json"
PYTHON_PATH = "/opt/anaconda3/envs/graphlog-agent/bin/python"

# Category Mapping
# Maps SmartBugs category to a normalized set of keywords
CATEGORY_MAPPING = {
    "access_control": ["accesscontrol", "access_control", "authorization", "permission", "owner", "delegatecall_injection", "delegatecall_to_untrusted"],
    "arithmetic": ["arithmetic", "integer_overflow", "integer_underflow", "overflow", "underflow", "arithmetic_issues"],
    "reentrancy": ["reentrancy", "reentrance"],
    "denial_of_service": ["denial_of_service", "dos", "denialofservice", "gas_limit", "gas_limit_issues", "out_of_gas"],
    "bad_randomness": ["bad_randomness", "randomness", "random"],
    "front_running": ["front_running", "frontrunning", "transaction_ordering", "transaction_ordering_dependency", "tod"],
    "time_manipulation": ["time_manipulation", "timestamp", "block_timestamp"],
    "unchecked_low_level_calls": ["unchecked_low_level_calls", "unchecked_call", "unchecked_return", "low_level_call"],
    "short_addresses": ["short_addresses", "short_address", "short_address_attack", "shortaddress"],
    "other": ["other", "logic", "business_logic", "unknown", "uninitialized_storage_pointer", "uninitialized_storage", "storage_pointer"]
}

def normalize_type(vuln_type: str) -> str:
    """Normalize vulnerability type string"""
    s = vuln_type.lower().replace(" ", "").replace("_", "")
    return s

def map_agent_vuln_to_category(agent_vuln_type: str) -> str:
    """Map agent output type to SmartBugs category"""
    norm = normalize_type(agent_vuln_type)

    # Priority check for specific keywords to avoid overlapping
    if "delegatecall" in norm:
        return "access_control" # Map Delegatecall Injection to Access Control (matches proxy.sol)
    if "storage" in norm and "pointer" in norm:
        return "other" # Map Uninitialized Storage Pointer to Other (matches name_registrar.sol)

    # Deterministic CEI pattern violations should be counted as Reentrancy
    if "ceipattern" in norm or "cei" in norm:
        return "reentrancy"

    for cat, keywords in CATEGORY_MAPPING.items():
        for k in keywords:
            if normalize_type(k) in norm:
                return cat
    return "other"

def load_ground_truth() -> Dict[str, Set[str]]:
    """
    Load ground truth from vulnerabilities.json
    Returns: Dict[filename, Set[categories]]
    """
    with open(VULNS_JSON, 'r') as f:
        data = json.load(f)
    
    gt = {}
    for entry in data:
        path = entry['path'] # e.g. dataset/access_control/FibonacciBalance.sol
        filename = os.path.basename(path)
        
        categories = set()
        for v in entry['vulnerabilities']:
            categories.add(v['category'])
            
        gt[filename] = categories
        # Also map full relative path just in case
        gt[path] = categories
        
    return gt

def get_solc_version(contract_path: str) -> str:
    """Extract solc version from contract file and normalize to installed versions"""
    try:
        with open(contract_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            
        import re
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

import shutil


def run_agent_on_contract(contract_path: str, ablation: str = "none") -> Dict[str, Any]:
    """Run agent and return result dict"""
    
    # 1. Determine solc version
    solc_ver = get_solc_version(contract_path)
    
    # 2. Switch solc version globally (best effort)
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

    # 3. Run Agent
    # Pass the full path to the solc executable (which solc-select manages)
    solc_path = shutil.which("solc") or "/opt/anaconda3/bin/solc"
    
    cmd = [PYTHON_PATH, "main.py", "--contract", str(contract_path), "--solc-version", solc_path]
    
    # 消融实验参数传递给主程序
    if ablation == "no_rag":
        cmd.append("--no-rag")
    elif ablation == "no_constraints":
        cmd.append("--no-constraints")
    elif ablation == "no_loop":
        cmd.append("--no-loop-detection")
    
    try:
        # Run process
        result = subprocess.run(
            cmd, 
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True
        )
        
        if result.returncode not in [0, 2]:
            logger.error(f"Agent failed for {contract_path}: {result.stderr}")
            return None

        # Parse stdout to find report path or find latest log
        # Searching for "JSON报告: ...json"
        for line in result.stdout.splitlines():
            if "JSON报告:" in line:
                json_path = line.split("JSON报告:")[1].strip()
                if os.path.exists(json_path):
                    with open(json_path, 'r') as f:
                        return json.load(f)
        
        # Fallback: Find latest json in outputs/logs matching filename
        filename = os.path.basename(contract_path).split('.')[0]
        logs = list(PROJECT_ROOT.glob(f"outputs/logs/{filename}_*.json"))
        if logs:
            latest = max(logs, key=os.path.getmtime)
            with open(latest, 'r') as f:
                return json.load(f)
                
        return None
            
    except Exception as e:
        logger.error(f"Exception running agent: {e}")
        return None

def run_baseline_on_contract(contract_path: str) -> Dict[str, Any]:
    """Run baseline GPT and return result dict"""
    try:
        baseline = BaselineGPT()
        return baseline.detect(str(contract_path))
    except Exception as e:
        logger.error(f"Baseline failed for {contract_path}: {e}")
        return None

def evaluate(limit: int = 0, ablation: str = "none", category: str = ""):
    gt_data = load_ground_truth()
    
    # Collect all contracts
    contracts = []
    # Use glob to find all .sol files in dataset
    dataset_path = DATASET_ROOT / "dataset"
    if category:
        dataset_path = dataset_path / category
    for sol_file in dataset_path.rglob("*.sol"):
        contracts.append(sol_file)
        
    logger.info(f"Found {len(contracts)} contracts in dataset.")
    
    if limit > 0:
        contracts = contracts[:limit]
        logger.info(f"Limiting to first {limit} contracts.")
        
    results = {
        "GraphLog": {
            "TP": defaultdict(int),
            "FP": defaultdict(int),
            "FN": defaultdict(int),
            "Total": defaultdict(int)
        },
        "Baseline": {
            "TP": defaultdict(int),
            "FP": defaultdict(int),
            "FN": defaultdict(int),
            "Total": defaultdict(int)
        }
    }
    
    detailed_results = []
    
    for i, contract_path in enumerate(contracts):
        filename = contract_path.name
        rel_path = str(contract_path.relative_to(DATASET_ROOT))
        
        logger.info(f"[{i+1}/{len(contracts)}] Evaluating {filename}...")
        
        # Get Ground Truth
        # Try filename first, then relative path
        gt_categories = gt_data.get(filename) or gt_data.get(rel_path) or set()
        
        # Count total GT
        for c in gt_categories:
            results["GraphLog"]["Total"][c] += 1
            results["Baseline"]["Total"][c] += 1
            
        # 1. Run GraphLog Agent
        agent_output = run_agent_on_contract(contract_path, ablation=ablation)
        
        detected_categories_agent = set()
        if agent_output and "verdict" in agent_output:
            verdict = agent_output["verdict"]
            vulns = verdict.get("all_vulnerabilities", [])
            if not vulns and verdict.get("vulnerable"):
                # Single vulnerability case
                vulns = [{
                    "violation_type": verdict.get("type", "Unknown"),
                    "description": verdict.get("description", "")
                }]
            
            for v in vulns:
                cat = map_agent_vuln_to_category(v.get("violation_type", ""))
                detected_categories_agent.add(cat)

        # 2. Run Baseline GPT
        baseline_output = run_baseline_on_contract(contract_path)
        
        detected_categories_baseline = set()
        if baseline_output:
            vulns = []
            if "vulnerabilities" in baseline_output:
                vulns = baseline_output["vulnerabilities"]
            elif "verdict" in baseline_output:
                vulns = baseline_output["verdict"].get("all_vulnerabilities", [])

            for v in vulns:
                v_type = v.get("type") or v.get("violation_type") or ""
                cat = map_agent_vuln_to_category(v_type)
                detected_categories_baseline.add(cat)
        
        # Compare GraphLog
        tp_agent = gt_categories.intersection(detected_categories_agent)
        for c in tp_agent: results["GraphLog"]["TP"][c] += 1
        
        fn_agent = gt_categories - detected_categories_agent
        for c in fn_agent: results["GraphLog"]["FN"][c] += 1
        
        fp_agent = detected_categories_agent - gt_categories
        for c in fp_agent: results["GraphLog"]["FP"][c] += 1

        # Compare Baseline
        tp_baseline = gt_categories.intersection(detected_categories_baseline)
        for c in tp_baseline: results["Baseline"]["TP"][c] += 1
        
        fn_baseline = gt_categories - detected_categories_baseline
        for c in fn_baseline: results["Baseline"]["FN"][c] += 1
        
        fp_baseline = detected_categories_baseline - gt_categories
        for c in fp_baseline: results["Baseline"]["FP"][c] += 1
            
        detailed_results.append({
            "contract": filename,
            "gt": list(gt_categories),
            "agent_detected": list(detected_categories_agent),
            "baseline_detected": list(detected_categories_baseline)
        })
        
    # Calculate Metrics
    print_comparison_metrics(results, category_filter=category)
    save_comparison_report(results, detailed_results, ablation=ablation, category_filter=category)

def calculate_f1(tp, fp, fn):
    p = tp / (tp + fp) if (tp + fp) > 0 else 0
    r = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * p * r / (p + r) if (p + r) > 0 else 0
    return p, r, f1

def print_comparison_metrics(results, category_filter: str = ""):
    # Combine categories from both
    categories = set(results["GraphLog"]["Total"].keys()) | \
                 set(results["GraphLog"]["FP"].keys()) | \
                 set(results["Baseline"]["FP"].keys())

    if category_filter:
        if category_filter in categories:
            categories = {category_filter}
        else:
            categories = set()
    
    print("\n" + "="*120)
    print(f"{'Category':<25} | {'GraphLog F1':<12} | {'Baseline F1':<12} | {'GraphLog P/R':<15} | {'Baseline P/R':<15}")
    print("-" * 120)
    
    total_tp_g, total_fp_g, total_fn_g = 0, 0, 0
    total_tp_b, total_fp_b, total_fn_b = 0, 0, 0
    
    for cat in sorted(categories):
        # GraphLog Stats
        tp_g = results["GraphLog"]["TP"][cat]
        fp_g = results["GraphLog"]["FP"][cat]
        fn_g = results["GraphLog"]["FN"][cat]
        p_g, r_g, f1_g = calculate_f1(tp_g, fp_g, fn_g)
        
        total_tp_g += tp_g
        total_fp_g += fp_g
        total_fn_g += fn_g
        
        # Baseline Stats
        tp_b = results["Baseline"]["TP"][cat]
        fp_b = results["Baseline"]["FP"][cat]
        fn_b = results["Baseline"]["FN"][cat]
        p_b, r_b, f1_b = calculate_f1(tp_b, fp_b, fn_b)
        
        total_tp_b += tp_b
        total_fp_b += fp_b
        total_fn_b += fn_b
        
        print(f"{cat:<25} | {f1_g:.2f}         | {f1_b:.2f}         | {p_g:.2f}/{r_g:.2f}         | {p_b:.2f}/{r_b:.2f}")
        
    print("-" * 120)
    
    # Overall Micro Average
    mp_g, mr_g, mf1_g = calculate_f1(total_tp_g, total_fp_g, total_fn_g)
    mp_b, mr_b, mf1_b = calculate_f1(total_tp_b, total_fp_b, total_fn_b)
    
    print(f"{'OVERALL (Micro)':<25} | {mf1_g:.2f}         | {mf1_b:.2f}         | {mp_g:.2f}/{mr_g:.2f}         | {mp_b:.2f}/{mr_b:.2f}")
    print("="*120 + "\n")

def save_comparison_report(results, detailed_results, ablation: str = "none", category_filter: str = ""):
    if ablation and ablation != "none":
        report_path = EVAL_ROOT / "results" / f"smartbugs_comparison_report_{ablation}.md"
    else:
        report_path = EVAL_ROOT / "results" / "smartbugs_comparison_report.md"
    
    with open(report_path, 'w') as f:
        f.write("# GraphLog-Agent vs Baseline Comparison Report\n\n")
        
        f.write("## Metrics Comparison\n\n")
        f.write("| Category | GraphLog F1 | Baseline F1 | GraphLog P/R | Baseline P/R |\n")
        f.write("|----------|-------------|-------------|--------------|--------------|\n")
        
        categories = set(results["GraphLog"]["Total"].keys()) | \
                     set(results["GraphLog"]["FP"].keys()) | \
                     set(results["Baseline"]["FP"].keys())

        if category_filter:
            if category_filter in categories:
                categories = {category_filter}
            else:
                categories = set()
        
        for cat in sorted(categories):
            tp_g = results["GraphLog"]["TP"][cat]
            fp_g = results["GraphLog"]["FP"][cat]
            fn_g = results["GraphLog"]["FN"][cat]
            p_g, r_g, f1_g = calculate_f1(tp_g, fp_g, fn_g)
            
            tp_b = results["Baseline"]["TP"][cat]
            fp_b = results["Baseline"]["FP"][cat]
            fn_b = results["Baseline"]["FN"][cat]
            p_b, r_b, f1_b = calculate_f1(tp_b, fp_b, fn_b)
            
            f.write(f"| {cat} | {f1_g:.2f} | {f1_b:.2f} | {p_g:.2f}/{r_g:.2f} | {p_b:.2f}/{r_b:.2f} |\n")
            
    logger.info(f"Report saved to {report_path}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, default=0, help="Limit number of contracts")
    parser.add_argument(
        "--ablation",
        type=str,
        default="none",
        choices=["none", "no_rag", "no_constraints", "no_loop"],
        help="选择要运行的消融设置 (默认: none)",
    )
    parser.add_argument(
        "--category",
        type=str,
        default="",
        help="仅评估指定类别 (例如: reentrancy, access_control)",
    )
    args = parser.parse_args()
    
    evaluate(limit=args.limit, ablation=args.ablation, category=args.category)
