# AI Sigma Generator: results

- **Run:** `2026-12-06_ollama_guided`  
- **Prompt style:** `guided` · **Runs per scenario:** 2 · **Scenarios:** 12 · **Temperature:** 0.2
- **Models:** `gemma3:4b` (openai_compatible: gemma3:4b), `llama3.2:3b` (openai_compatible: llama3.2:3b), `qwen2.5:3b` (openai_compatible: qwen2.5:3b), `qwen2.5-coder:7b` (openai_compatible: qwen2.5-coder:7b)

## Summary

| Model | Valid YAML | Strictly valid Sigma | Correct ATT&CK | Avg recall | Rules with FPs | **Detection logic correct** | **Fully correct** | Median latency | Tokens out | Est. cost |
|---|---|---|---|---|---|---|---|---|---|---|
| `gemma3:4b` | 100% | 0% | 8% | – | – | **0%** | **0%** | 34.4s | 6,264 | – |
| `llama3.2:3b` | 42% | 0% | 4% | – | – | **0%** | **0%** | 16.8s | 7,790 | – |
| `qwen2.5:3b` | 71% | 0% | 8% | – | – | **0%** | **0%** | 38.2s | 14,409 | – |
| `qwen2.5-coder:7b` | 83% | 75% | 8% | 39% | 6% | **12%** | **12%** | 48.6s | 5,104 | – |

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
| win_event_log_cleared | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ✅ 2/2 |
| win_local_admin_added | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_lsass_dump_comsvcs | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_office_spawns_shell | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_regsvr32_remote_scriptlet | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | 🟡 1/2 |
| win_schtasks_user_writable | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |
| win_shadow_copy_deletion | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 | ❌ 0/2 |

## Why rules failed

| Model | Failure | Count |
|---|---|---|
| `gemma3:4b` | Uses features the harness can't evaluate | 24 |
| `llama3.2:3b` | Invalid YAML | 14 |
| `llama3.2:3b` | Malformed detection logic | 4 |
| `llama3.2:3b` | Uses features the harness can't evaluate | 4 |
| `llama3.2:3b` | No detection section or condition | 2 |
| `qwen2.5:3b` | Uses features the harness can't evaluate | 14 |
| `qwen2.5:3b` | Invalid YAML | 7 |
| `qwen2.5:3b` | No detection section or condition | 3 |
| `qwen2.5-coder:7b` | Duplicate YAML keys (a condition was silently dropped) | 12 |
| `qwen2.5-coder:7b` | Invalid YAML | 4 |
| `qwen2.5-coder:7b` | Misses attack events | 3 |
| `qwen2.5-coder:7b` | No detection section or condition | 2 |

## Why strict Sigma validation failed

| Model | pySigma error | Count |
|---|---|---|
| `gemma3:4b` | SigmaConditionError | 13 |
| `gemma3:4b` | SigmaDetectionError | 10 |
| `gemma3:4b` | SigmaLevelError | 1 |
| `llama3.2:3b` | SigmaIdentifierError | 2 |
| `llama3.2:3b` | TypeError | 2 |
| `llama3.2:3b` | SigmaAuthorError | 1 |
| `llama3.2:3b` | SigmaDetectionError | 1 |
| `llama3.2:3b` | SigmaConditionError | 1 |
| `llama3.2:3b` | SigmaLevelError | 1 |
| `llama3.2:3b` | SigmaValueError | 1 |
| `llama3.2:3b` | SigmaTitleError | 1 |
| `qwen2.5:3b` | SigmaIdentifierError | 7 |
| `qwen2.5:3b` | SigmaConditionError | 4 |
| `qwen2.5:3b` | SigmaDetectionError | 3 |
| `qwen2.5:3b` | SigmaTitleError | 1 |
| `qwen2.5:3b` | SigmaValueError | 1 |
| `qwen2.5:3b` | SigmaFalsePositivesError | 1 |
| `qwen2.5-coder:7b` | SigmaConditionError | 2 |

Every generated rule is saved under `responses/` in this run folder, so you can read the model's exact output for any row in `results.csv`.
