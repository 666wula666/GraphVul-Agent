# SmartBugs-Curated Evaluation Report

## Overall Metrics

| Category | TP | FP | FN | Precision | Recall | F1 |
|----------|----|----|----|-----------|--------|----|
| access_control | 0 | 2 | 0 | 0.00 | 0.00 | 0.00 |
| bad_randomness | 3 | 0 | 2 | 1.00 | 0.60 | 0.75 |
| denial_of_service | 0 | 1 | 0 | 0.00 | 0.00 | 0.00 |
| other | 0 | 2 | 0 | 0.00 | 0.00 | 0.00 |
| reentrancy | 0 | 2 | 0 | 0.00 | 0.00 | 0.00 |
| time_manipulation | 0 | 1 | 0 | 0.00 | 0.00 | 0.00 |
| **TOTAL** | **3** | **8** | **2** | **0.27** | **0.60** | **0.37** |

## Detailed Results

| Contract | Ground Truth | Detected | TP | FN | FP |
|----------|--------------|----------|----|----|----|
| random_number_generator.sol | bad_randomness | bad_randomness, time_manipulation | bad_randomness |  | time_manipulation |
| lottery.sol | bad_randomness | bad_randomness, other, access_control | bad_randomness |  | other, access_control |
| old_blockhash.sol | bad_randomness | bad_randomness, reentrancy | bad_randomness |  | reentrancy |
| etheraffle.sol | bad_randomness |  |  | bad_randomness |  |
| blackjack.sol | bad_randomness | denial_of_service, other, access_control, reentrancy |  | bad_randomness | denial_of_service, other, access_control, reentrancy |
