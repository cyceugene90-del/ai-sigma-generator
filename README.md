# AI Sigma Generator

![ci](https://github.com/cyceugene90-del/ai-sigma-generator/actions/workflows/ci.yml/badge.svg)
![security](https://github.com/cyceugene90-del/ai-sigma-generator/actions/workflows/security.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Can LLMs write detection rules that actually work?**

This project gives a language model a plain-English description of an attack, asks it to write a [Sigma](https://sigmahq.io/) detection rule, and then tests the rule automatically. I did not want to judge rules by whether they look right, because a rule can look perfectly reasonable and still miss the attack. So every rule is run against hidden attack events that it must catch and hidden benign look-alikes that it must ignore.

The full write-up of my first run is in **[REPORT.md](REPORT.md)**.

## What I wanted to find out

1. How often do LLMs produce Sigma rules that are actually valid?
2. Do the rules detect the attack without raising false positives?
3. Do the models tag the right MITRE ATT&CK technique?
4. How much does a guided prompt, which includes the log schema and Sigma conventions, help compared with a basic one?
5. How do small local open-weight models compare with large hosted ones?
6. How consistent is each model when it is asked the same thing twice?

## How it works

```
 scenario description ──► LLM ──► reply ──► extract YAML ──► score
 (the only thing the                                          │
  model sees)                     ┌───────────────────────────┘
                                  ▼
  1. Valid YAML?               4. Correct ATT&CK technique?
  2. Strictly valid Sigma?     5. Catches the hidden attack events?    ──► results.csv
     (pySigma parses it and       (recall)                                  report.md
      converts it to Splunk)   6. Ignores the hidden benign events?        responses/
  3. Only real field names?       (false positives)
```

The model never sees the test events, so it cannot write a rule that is tailored to them.

Strict validity (step 2) and detection (steps 5 and 6) are scored separately. pySigma rejects a whole rule over metadata alone, for example an `id` that is not a UUID or a made-up `status` or `level`, and small models get these details wrong a lot. So each rule gets two verdicts.

- **Detection logic correct** means the rule catches every attack event and raises no false positives.
- **Fully correct** means that, and it also passes strict Sigma validation, so it would load into a Sigma toolchain as it is.

The gap between the two shows how many of a model's failures are cosmetic and how many are genuinely wrong logic.

### Scenarios

There are 12 process creation scenarios across Windows and Linux. Each one has 2 to 3 hidden attack events and 1 to 2 benign events, chosen to catch careless rules. For example, a certutil download rule must ignore `certutil -hashfile`.

| Scenario | ATT&CK |
|---|---|
| Encoded PowerShell command, including a renamed binary | T1059.001 |
| Certutil download | T1105 |
| LSASS dump through comsvcs.dll, by name or ordinal | T1003.001 |
| Shadow copy deletion with vssadmin or wmic | T1490 |
| Event log cleared with wevtutil | T1070.001 |
| User added to local Administrators | T1098 |
| Office application spawns a shell | T1204.002 |
| Scheduled task in a user-writable folder | T1053.005 |
| Regsvr32 remote scriptlet ("Squiblydoo") | T1218.010 |
| Bitsadmin download | T1197 |
| Linux reverse shell through /dev/tcp | T1059.004 |
| curl or wget piped into a shell | T1105 |

Run `python -m sigmagen scenarios` to list them. To add a scenario, put a YAML file in [`scenarios/`](scenarios/) and a reference rule in [`sigmagen/mock_responses/`](sigmagen/mock_responses/). The tests check that the reference rule passes its own scenario, which shows the scenario is fair.

## Results

My first run was on 6 December 2026, using the free GitHub Actions CPU runners with Ollama 0.40.21. All models were 4-bit quantised (Q4_K_M) and run at a temperature of 0.2. Each model wrote 48 rules (12 scenarios, 2 prompt styles, 2 runs each). The raw replies, CSV files and generated reports are all in [`results/`](results/), and the full write-up is in [REPORT.md](REPORT.md).

### Guided prompt (log schema and Sigma conventions included)

| Model | Params | Valid YAML | Strictly valid Sigma | Correct ATT&CK | Avg recall | **Detection logic correct** | **Fully correct** | Median time |
|---|---|---|---|---|---|---|---|---|
| `qwen2.5-coder:7b` | 7.6B | 83% | 75% | 8% | 39% | **12%** (3/24) | **12%** | 48.6 s |
| `gemma3:4b` | 3.9B | 100% | 0% | 8% | n/a | **0%** | **0%** | 34.4 s |
| `qwen2.5:3b` | 3.1B | 71% | 0% | 8% | n/a | **0%** | **0%** | 38.2 s |
| `llama3.2:3b` | 3.2B | 42% | 0% | 4% | n/a | **0%** | **0%** | 16.8 s |

### Basic prompt (attack description only)

| Model | Valid YAML | Strictly valid Sigma | **Detection logic correct** | Median time |
|---|---|---|---|---|
| `qwen2.5-coder:7b` | 75% | 54% | **0%** | 51.2 s |
| `llama3.2:3b` | 79% | 0% | **0%** | 25.6 s |
| `gemma3:4b` | 62% | 0% | **0%** | 22.4 s |
| `qwen2.5:3b` | 33% | 0% | **0%** | 168.2 s |

The only rules that passed came from Qwen2.5-Coder 7B with the guided prompt. They were event log clearing (both runs) and regsvr32 "Squiblydoo" (one of two runs). As the report explains, none of the three would survive a production review.

### What I took away from it

1. **Small local models cannot yet write working detections.** Of the 144 rules written by the three models in the 3 to 4 billion parameter range, none worked. The 7B coding model got 3 out of 24 right, and only with the guided prompt.
2. **Without guidance, the small models do not know the Sigma format.** They invented their own YAML structures, such as `fields:` with `patterns:`, `rules:` with `filter:`, or `signature:` with `risk_score:`. These look plausible, but no SIEM can run them.
3. **Guidance fixes the structure but not the logic.** With the guided prompt, Gemma 3 produced valid YAML every time. However, more than half of its conditions used a pipe syntax that does not exist in Sigma (`CommandLine | contains "sh"`), and most of the rest had no usable detections, so pySigma rejected all of its rules.
4. **The best model's most common bug was silent.** In 12 of Qwen2.5-Coder's 21 failed guided rules, a YAML key was repeated, for example `CommandLine|contains: "http://"` followed by `CommandLine|contains: "https://"`. YAML only keeps the last one, so the rule quietly stops detecting plain HTTP downloads and nothing reports an error. The scorer now flags this, and I think it is a check worth adding to any Sigma linting pipeline.
5. **ATT&CK mapping was unreliable.** Exact technique matches were 8% at best. Under the guided prompt, Qwen2.5-Coder copied the example tag from my prompt (T1059.001) into all 24 of its rules. That was a flaw in my prompt, which I have since fixed, and it is also a reminder that small models will treat an example as the answer.
6. **The guided prompt cut down on wasted output.** Qwen 2.5 3B's median time per rule fell from 168 seconds to 38 seconds, and its output tokens halved, because it stopped rambling.

### Limitations of this run

These are small 4-bit models running on CPU, which I chose because they run for free on GitHub. They do not represent large hosted models, which the same harness can test through the free Gemini, Groq or OpenRouter tiers described below. Twelve scenarios with two runs each is also a small sample.

## Getting started

```bash
git clone https://github.com/cyceugene90-del/ai-sigma-generator.git
cd ai-sigma-generator
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest                 # 85 tests, no network needed
python -m sigmagen run --models mock-perfect,mock-flawed --runs 1   # offline dry run
```

### Running it for free

You do not need a paid API key. All of these options are free.

| Option | Cost | Key | Good for |
|---|---|---|---|
| **Ollama** (local open-weight models) | Free, with no limits | None | Unlimited runs and comparing small and large models |
| **Google Gemini API free tier** | Free, with no billing account | [AI Studio](https://aistudio.google.com/apikey) | A strong hosted model |
| **Groq free tier** | Free, with no card. Going over the limit returns an error, not a bill | [Groq console](https://console.groq.com/keys) | Fast hosted open-weight models |
| **OpenRouter `:free` models** | Free, with a small daily quota | [OpenRouter](https://openrouter.ai/keys) | Trying extra models now and then |

Free tiers have rate limits, so each hosted model in `config.yaml` has an `rpm` setting that spaces out requests automatically. The limits change from time to time, so it is worth checking each provider's limits page and adjusting `rpm` to match.

```bash
# Ollama (local)
ollama pull llama3.1:8b
ollama pull qwen2.5:7b

# Free hosted keys (optional)
cp .env.example .env       # paste in GEMINI_API_KEY / GROQ_API_KEY / OPENROUTER_API_KEY
                           # .env is git-ignored, so never commit it

# uncomment the free models you want in config.yaml, then:
python -m sigmagen run --prompt basic
python -m sigmagen run --prompt guided
```

Paid APIs such as Anthropic and OpenAI are supported but switched off in the config. Any server that offers an OpenAI-compatible API will work, including LM Studio and vLLM. For paid models you can set `price_in_per_mtok` and `price_out_per_mtok` to get cost estimates.

Each run writes a folder called `results/<timestamp>_<prompt>/`. It contains `report.md`, `results.csv`, `run.json` and every raw model reply under `responses/`. If the scoring changes, `python -m sigmagen rescore <run-folder>` scores the saved replies again without calling any model.

### Running it on GitHub for free, with nothing to install

The [benchmark workflow](.github/workflows/benchmark.yml) runs any set of Ollama models on GitHub's own runners, which are free for public repositories. To start it, go to **Actions**, choose **benchmark** and click **Run workflow**. Each model runs as a separate job, and the results are merged, scored and committed to `results/` automatically. The [publish-results](.github/workflows/publish-results.yml) workflow can publish an earlier run again from its saved artifacts, which are kept for 90 days, using the current scoring and without running any model again.

## Project layout

```
scenarios/                 attack descriptions and hidden test events
sigmagen/
  cli.py                   run, report, merge, rescore and scenarios commands
  providers.py             OpenAI-compatible, Anthropic and offline mock providers, rate-limit pacing
  prompts.py               basic and guided prompt styles
  scoring.py               extraction, validation and detection scoring
  sigma_eval.py            lightweight Sigma evaluator (from detection-as-code)
  report.py                Markdown report
  mock_responses/          reference rules, also used by the offline mock models
scripts/publish_results.py merges per-model CI runs into dated, re-scored result folders
tests/                     85 tests, including mocked API calls and hostile model output
config.yaml                models and settings
```

## Security

Every rule this project scores is written by a language model, so I treat it as untrusted input. When I stress-tested the scorer, I found that a single malicious or broken reply could hang or crash a whole benchmark run. These are the problems I found and how they are handled now.

| Attack | Before | Now |
|---|---|---|
| A regex in a `\|re` field that causes catastrophic backtracking (ReDoS) | hung indefinitely | uses the `regex` engine with a 0.5 second timeout |
| A YAML "billion laughs" alias bomb | hung and used up memory | YAML anchors and aliases are refused |
| Deeply nested YAML | an uncaught `RecursionError` stopped the run | caught, with nesting limited to 12 levels |
| A reply several megabytes long | parsed in full | capped at 64 KB |
| A broken detection section (keys that are not strings, dictionary values, nonsense conditions) | could crash the scoring | reported as a malformed detection |
| Spreadsheet formulas in model output (`=HYPERLINK(...)`) | written to `results.csv` unchanged | neutralised |

All of these cases are covered by regression tests in [`tests/test_security.py`](tests/test_security.py). The [security workflow](.github/workflows/security.yml) also runs Bandit, pip-audit, Semgrep (with code, workflow and secret rules) and actionlint on every change and once a week. Workflow actions are pinned to commit SHAs, workflow inputs are validated, and permissions are read-only except where results need to be committed. See [SECURITY.md](SECURITY.md) for more.

## Limitations

- **The test set is small.** There are 12 scenarios with only a few events each, so a rule can pass here and still be noisy in a real environment.
- **Only process creation logs are covered.** There are no network, registry, cloud or authentication scenarios yet.
- **The evaluator does not cover all of Sigma.** `sigma_eval.py` implements the common features. Rules that use rarer modifiers, such as `base64offset`, are marked as not evaluated rather than failed.
- **The reference rules are one valid answer, not the only one.** Rules are scored on how they behave against the events, never on how similar they are to the reference.
- **Results go out of date** as models are updated, so I always record the model versions and the date.

## Related

[detection-as-code](https://github.com/cyceugene90-del/detection-as-code) is my tested Sigma rule library. This project reuses its evaluator.

## Disclaimer

This is a personal learning and experimentation project and is not intended for production use. All test events are synthetic, and the IP addresses come from documentation ranges (RFC 5737).

## License

[MIT](LICENSE) © Eugene Chiang
