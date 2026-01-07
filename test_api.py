
import os
import yaml
from pathlib import Path
from openai import OpenAI

# Mocking the config loading
config_path = Path(__file__).resolve().parent / "configs" / "default.yaml"
with open(config_path, 'r') as f:
    config = yaml.safe_load(f)

api_key = os.getenv('OPENROUTER_API_KEY') or os.getenv('OPENAI_API_KEY') or config.get('model', {}).get('api_key') or ""
base_url = os.getenv('OPENAI_BASE_URL') or os.getenv('BASE_URL') or config.get('model', {}).get('base_url') or "https://llm.onerouter.pro/v1"
model_name = os.getenv('MODEL_NAME') or os.getenv('DEFAULT_MODEL_NAME') or config.get('model', {}).get('model_name') or "gpt-4o"

if api_key:
    print(f"API Key: {api_key[:5]}...{api_key[-5:]}")
else:
    print("API Key: (not set)")
print(f"Base URL: {base_url}")
print(f"Model: {model_name}")

client = OpenAI(api_key=api_key, base_url=base_url)

try:
    response = client.chat.completions.create(
        model=model_name,
        messages=[{"role": "user", "content": "Hello"}],
        max_tokens=5
    )
    print("Success!")
    print(response.choices[0].message.content)
except Exception as e:
    print(f"Error: {e}")
