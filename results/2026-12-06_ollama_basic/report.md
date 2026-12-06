# AI Sigma Generator: results

- **Run:** `2026-12-06_ollama_basic`  
- **Prompt style:** `basic` · **Runs per scenario:** 2 · **Scenarios:** 12 · **Temperature:** 0.2
- **Models:** `gemma3:4b` (openai_compatible: gemma3:4b), `llama3.2:3b` (openai_compatible: llama3.2:3b), `qwen2.5:3b` (openai_compatible: qwen2.5:3b), `qwen2.5-coder:7b` (openai_compatible: qwen2.5-coder:7b)

## Summary

| Model | Valid YAML | Strictly valid Sigma | Correct ATT&CK | Avg recall | Rules with FPs | **Detection logic correct** | **Fully correct** | Median latency | Tokens out | Est. cost |
|---|---|---|---|---|---|---|---|---|---|---|
| `gemma3:4b` | 62% | 0% | 0% | – | – | **0%** | **0%** | 22.4s | 8,884 | – |
| `llama3.2:3b` | 79% | 0% | 0% | – | – | **0%** | **0%** | 25.6s | 12,520 | – |
| `qwen2.5:3b` | 33% | 0% | 0% | – | – | **0%** | **0%** | 168.2s | 29,805 | – |
| `qwen2.5-coder:7b` | 75% | 54% | 8% | 15% | 0% | **0%** | **0%** | 51.2s | 11,345 | – |

*Detection logic correct* = the rule's detection logic catches every hidden attack event with no false positives on the hidden benign events. *Fully correct* = that, **and** the rule passes strict pySigma validation, so it would load into a Sigma toolchain as-is. *Correct ATT&CK* counts exact technique matches only. *Avg recall* and *Rules with FPs* cover rules whose logic could be evaluated.

## Detection logic by scenario

✅ logic correct in every run · 🟡 correct in some runs · ❌ never correct

| Scenario | `gemma3:4b` | `llama3.2:3b` | `qwen2.5:3b` | `qwen2.5-coder:7b` |
|---|---|---|---|---|
| lnx_download_piped_to_shell | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| lnx_reverse_shell_dev_tcp | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_bitsadmin_download | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_certutil_download | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_encoded_powershell | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_event_log_cleared | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_local_admin_added | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_lsass_dump_comsvcs | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_office_spawns_shell | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_regsvr32_remote_scriptlet | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_schtasks_user_writable | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_shadow_copy_deletion | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |

## Why rules failed

| Model | Failure | Count |
|---|---|---|
| `gemma3:4b` | No detection section or condition | 14 |
| `gemma3:4b` | Invalid YAML | 9 |
| `gemma3:4b` | Uses features the harness can't evaluate | 1 |
| `llama3.2:3b` | No detection section or condition | 19 |
| `llama3.2:3b` | Invalid YAML | 5 |
| `qwen2.5:3b` | Invalid YAML | 16 |
| `qwen2.5:3b` | No detection section or condition | 8 |
| `qwen2.5-coder:7b` | Duplicate YAML keys (a condition was silently dropped) | 9 |
| `qwen2.5-coder:7b` | Invalid YAML | 6 |
| `qwen2.5-coder:7b` | Wrong field names (not in the log source) | 5 |
| `qwen2.5-coder:7b` | Misses attack events | 3 |
| `qwen2.5-coder:7b` | Uses features the harness can't evaluate | 1 |

## Why strict Sigma validation failed

| Model | pySigma error | Count |
|---|---|---|
| `gemma3:4b` | SigmaTitleError | 10 |
| `gemma3:4b` | SigmaValueError | 3 |
| `gemma3:4b` | SigmaStatusError | 2 |
| `llama3.2:3b` | SigmaValueError | 10 |
| `llama3.2:3b` | SigmaTitleError | 5 |
| `llama3.2:3b` | SigmaIdentifierError | 4 |
| `qwen2.5:3b` | SigmaTitleError | 3 |
| `qwen2.5:3b` | AttributeError | 2 |
| `qwen2.5:3b` | SigmaValueError | 2 |
| `qwen2.5:3b` | SigmaStatusError | 1 |
| `qwen2.5-coder:7b` | SigmaTypeError | 3 |
| `qwen2.5-coder:7b` | SigmaConditionError | 1 |
| `qwen2.5-coder:7b` | SigmaTagError | 1 |

Every generated rule is saved under `responses/` in this run folder, so you can read the model's exact output for any row in `results.csv`.
