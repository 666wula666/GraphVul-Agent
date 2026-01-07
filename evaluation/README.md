# SmartBugs Evaluation for GraphLog-Agent

This directory contains the evaluation framework to benchmark GraphLog-Agent against the [SmartBugs Curated Dataset](https://github.com/smartbugs/smartbugs-curated).

## Setup

1. **Install Dependencies**:
   Ensure you have `solc-select` installed and the necessary solc versions:
   ```bash
   pip install solc-select
   solc-select install 0.4.24 0.4.25 0.4.26 0.5.16 0.6.12 0.7.6 0.8.0
   ```

2. **Dataset**:
   The dataset is automatically cloned into `smartbugs-curated` when running the evaluation script if not present.

3. **API Key**:
   Keep `configs/default.yaml` safe for GitHub (leave `model.api_key` empty) and inject credentials via environment variables:

   ```bash
   export OPENROUTER_API_KEY="YOUR_KEY"
   export BASE_URL="https://llm.onerouter.pro/v1"
   export DEFAULT_MODEL_NAME="gpt-4o"
   ```

## Usage

Run the evaluation script:

```bash
# Run on all contracts (takes a long time)
python evaluate_smartbugs.py

# Run on a subset (e.g., first 10 contracts) for testing
python evaluate_smartbugs.py --limit 10
```

## Metrics

The script calculates:
- **Precision**: TP / (TP + FP)
- **Recall**: TP / (TP + FN)
- **F1-Score**: 2 * (Precision * Recall) / (Precision + Recall)

Results are saved to `results/smartbugs_eval_report.md`.

## Troubleshooting

- **Invalid Compilation**: The script automatically attempts to detect the `solc` version from the contract source and switch `solc-select` globally. If you see compilation errors, ensure the required solc version is installed.
- **Slither Errors**: Some older contracts might trigger internal Slither errors. These are logged and skipped.
