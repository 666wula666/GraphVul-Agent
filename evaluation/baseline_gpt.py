import os
import json
import logging
from openai import OpenAI
from typing import List, Dict, Any

import yaml

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def load_config():
    try:
        config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "configs", "default.yaml")
        with open(config_path, 'r') as f:
            return yaml.safe_load(f)
    except Exception as e:
        logger.warning(f"Failed to load config: {e}")
        return {}

class BaselineGPT:
    def __init__(self, api_key: str = None, base_url: str = None, model_name: str = None):
        config = load_config()
        model_config = config.get('model', {})
        
        self.api_key = api_key or os.getenv('OPENROUTER_API_KEY') or os.getenv('OPENAI_API_KEY') or model_config.get('api_key')
        self.base_url = base_url or os.getenv('OPENAI_BASE_URL') or os.getenv('BASE_URL') or model_config.get('base_url') or 'https://llm.onerouter.pro/v1'
        self.model_name = model_name or os.getenv('MODEL_NAME') or os.getenv('DEFAULT_MODEL_NAME') or model_config.get('model_name') or 'gpt-4o'
        
        if self.api_key:
            self.client = OpenAI(
                api_key=self.api_key,
                base_url=self.base_url
            )
        else:
            self.client = None
            logger.warning("No API Key provided for Baseline GPT")

    def detect(self, file_path: str) -> Dict[str, Any]:
        """
        Detect vulnerabilities using naive full-source strategy
        """
        if not self.client:
            return {"error": "No API Key"}

        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                source_code = f.read()
        except Exception as e:
            return {"error": f"Failed to read file: {str(e)}"}

        prompt = f"""
You are a smart contract security auditor. Analyze the following Solidity code for vulnerabilities.

SOURCE CODE:
```solidity
{source_code}
```

INSTRUCTIONS:
1. Identify all security vulnerabilities.
2. For each vulnerability, provide:
   - Violation Type (e.g., Reentrancy, Overflow)
   - Severity (High/Medium/Low)
   - Description
3. Return the result strictly in the following JSON format:
{{
    "verdict": {{
        "vulnerable": true/false,
        "all_vulnerabilities": [
            {{
                "violation_type": "string",
                "severity": "string",
                "description": "string"
            }}
        ]
    }}
}}
Do not include markdown formatting (like ```json). Just the raw JSON string.
"""

        try:
            logger.info("BaselineGPT 系统提示词:\n%s", "You are a smart contract security expert.")
            logger.info("BaselineGPT 用户提示词:\n%s", prompt)
            response = self.client.chat.completions.create(
                model=self.model_name,
                messages=[
                    {"role": "system", "content": "You are a smart contract security expert."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.0  # Deterministic for baseline
            )
            
            content = response.choices[0].message.content.strip()
            
            # Simple cleaning if LLM adds markdown
            if content.startswith("```"):
                content = content.strip("`").replace("json", "").strip()
            
            try:
                result = json.loads(content)
                
                # Save result to file
                from datetime import datetime
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                contract_name = os.path.basename(file_path).split('.')[0]
                output_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "outputs", "logs")
                os.makedirs(output_dir, exist_ok=True)
                output_file = os.path.join(output_dir, f"baseline_{contract_name}_{timestamp}.json")
                
                with open(output_file, 'w', encoding='utf-8') as f:
                    json.dump(result, f, indent=2, ensure_ascii=False)
                
                logger.info(f"Baseline result saved to {output_file}")
                
                return result
            except json.JSONDecodeError:
                # Fallback: try to find JSON part
                start = content.find("{")
                end = content.rfind("}") + 1
                if start >= 0 and end > start:
                    return json.loads(content[start:end])
                return {"error": "Invalid JSON response", "raw_content": content}
                
        except Exception as e:
            logger.error(f"LLM call failed: {e}")
            return {"error": str(e)}

if __name__ == "__main__":
    # Test run
    import sys
    if len(sys.argv) > 1:
        detector = BaselineGPT()
        print(json.dumps(detector.detect(sys.argv[1]), indent=2, ensure_ascii=False))
