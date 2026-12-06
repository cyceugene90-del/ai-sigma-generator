# AI Sigma Generator

![ci](https://github.com/cyceugene90-del/ai-sigma-generator/actions/workflows/ci.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![security](https://github.com/cyceugene90-del/ai-sigma-generator/actions/workflows/security.yml/badge.svg)
![license](https://img.shields.io/badge/license-MIT-green)

**Can LLMs write detection rules that actually work?**

This experiment gives LLMs a plain-English description of an attack, asks each one to write a
[Sigma](https://sigmahq.io/) detection rule, and then **tests the rule automatically**.
Instead of just checking whether a rule looks right, it checks whether the rule catches hidden attack events and
stays quiet on hidden benign look-alikes.

## Research questions

1. How often do LLMs produce **valid** Sigma rules, both syntactically and semantically?
2. Do the rules **detect the attack** without **false positives**?
3. Do models tag the right **MITRE ATT&CK** technique?
4. How much does a **guided prompt** (log schema + conventions) help over a basic one?
5. How do **small local open-weight models** compare with large hosted models?
6. How **consistent** is each model across repeated runs?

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

The model never sees the test events, so a rule can't be fitted to them.

Steps 2 and 5–6 are scored **independently**. pySigma rejects an entire rule for metadata
alone (an `id` that isn't a UUID, an invented `status` or `level`), and small models get that
wrong a lot. Each rule therefore gets two verdicts:

- **Detection logic correct**: it catches every attack event and raises no false positives.
- **Fully correct**: that, *and* it passes strict Sigma validation, so it would load into a
  Sigma toolchain as-is.

The gap between the two shows how much a model's failures are cosmetic and how much is
wrong detection logic.

### Scenarios

12 process-creation scenarios across Windows and Linux. Each has 2–3 hidden attack events and
1–2 benign events chosen to trip up careless rules (for example, `certutil -hashfile` against a
certutil download).

| Scenario | ATT&CK |
|---|---|
| Encoded PowerShell command (including a renamed binary) | T1059.001 |
| Certutil download | T1105 |
| LSASS dump through comsvcs.dll (by name or ordinal) | T1003.001 |
| Shadow copy deletion (vssadmin / wmic) | T1490 |
| Event log cleared with wevtutil | T1070.001 |
| User added to local Administrators | T1098 |
| Office application spawns a shell | T1204.002 |
| Scheduled task in a user-writable folder | T1053.005 |
| Regsvr32 remote scriptlet ("Squiblydoo") | T1218.010 |
| Bitsadmin download | T1197 |
| Linux reverse shell through /dev/tcp | T1059.004 |
| curl / wget piped into a shell | T1105 |

Run `python -m sigmagen scenarios` to list them. To add one, drop a YAML file in
[`scenarios/`](scenarios/) and a reference rule in
[`sigmagen/mock_responses/`](sigmagen/mock_responses/). The tests check that the reference rule passes, which
proves the scenario is fair.

## Results

📄 **Full write-up: [REPORT.md](REPORT.md)**: method, real examples of each failure, and what it
means for security teams.

**Run:** 2026-12-06 · GitHub Actions CPU runners (free) · Ollama 0.40.21 · all models Q4_K_M ·
temperature 0.2 · 12 scenarios × 2 runs × 2 prompt styles = 48 rules per model.
Raw replies, CSVs and full reports: [`results/`](results/).

### Guided prompt (log schema + Sigma conventions)

| Model | Params | Valid YAML | Strictly valid Sigma | Correct ATT&CK | Avg recall | **Detection logic correct** | **Fully correct** | Median latency |
|---|---|---|---|---|---|---|---|---|
| `qwen2.5-coder:7b` | 7.6B | 83% | 75% | 8% | 39% | **12%** (3/24) | **12%** | 48.6 s |
| `gemma3:4b` | 3.9B | 100% | 0% | 8% | – | **0%** | **0%** | 34.4 s |
| `qwen2.5:3b` | 3.1B | 71% | 0% | 8% | – | **0%** | **0%** | 38.2 s |
| `llama3.2:3b` | 3.2B | 42% | 0% | 4% | – | **0%** | **0%** | 16.8 s |

### Basic prompt (attack description only)

| Model | Valid YAML | Strictly valid Sigma | **Detection logic correct** | Median latency |
|---|---|---|---|---|
| `qwen2.5-coder:7b` | 75% | 54% | **0%** | 51.2 s |
| `llama3.2:3b` | 79% | 0% | **0%** | 25.6 s |
| `gemma3:4b` | 62% | 0% | **0%** | 22.4 s |
| `qwen2.5:3b` | 33% | 0% | **0%** | 168.2 s |

The only working rules came from Qwen2.5-Coder 7B with the guided prompt: event-log clearing
(2/2 runs) and regsvr32 "Squiblydoo" (1/2).

### Key takeaways

1. **Small local models can't yet write working detections.** Of 144 rules from the three
   3–4B models, none worked. The 7B coding model got 3 of 24 right, and only with guidance.
2. **Without guidance, small models don't know the Sigma format.** They invented their own YAML
   schemas (`fields:`/`patterns:`, `rules:`/`filter:`, `signature:`/`risk_score:`) that look
   plausible but no SIEM can run.
3. **Guidance fixes structure, not logic.** With the guided prompt Gemma 3 produced 100% valid
   YAML, but more than half its conditions used invented pipe syntax (`CommandLine | contains "sh"`),
   and most of the rest defined no usable detections, so pySigma rejected every rule.
4. **The best model's #1 bug is silent: duplicate YAML keys.** 12 of Qwen2.5-Coder's 21 failed
   guided rules repeated a key, e.g. `CommandLine|contains: "http://"` then
   `CommandLine|contains: "https://"`. YAML keeps only the last one, so the rule quietly stops
   detecting plain-HTTP downloads with no error anywhere. The scorer now flags this explicitly.
   It's a good check to add to any Sigma linting pipeline.
5. **ATT&CK mapping is unreliable.** Exact technique matches were 8% at best. Under the guided
   prompt, Qwen2.5-Coder copied the prompt's example tag (T1059.001) into all 24 rules. That's a
   flaw in this run's prompt (now fixed), and a reminder that small models treat examples as answers.
6. **A guided prompt cut wasted output.** Qwen 2.5 3B's median time per rule dropped from 168 s to
   38 s, and its output tokens halved, because it stopped rambling.

### Limitations of this run

These are small, 4-bit-quantised models on CPU, chosen because they run free on GitHub. They
are **not** representative of large hosted models, which the same harness can test via the free
Gemini, Groq or OpenRouter tiers (see below). 12 scenarios and 2 runs per cell is a small sample.

## Getting started

```bash
git clone https://github.com/cyceugene90-del/ai-sigma-generator.git
cd ai-sigma-generator
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest                 # 83 tests, no network needed
python -m sigmagen run --models mock-perfect,mock-flawed --runs 1   # offline dry run
```

### Running it for free

**No paid API key is needed.** All of these options are free:

| Option | Cost | Key | Good for |
|---|---|---|---|
| **Ollama** (local open-weight models) | Free, no limits | None | Unlimited runs, small vs. large model comparisons |
| **Google Gemini API free tier** | Free (no billing account) | [AI Studio](https://aistudio.google.com/apikey) | A strong hosted model |
| **Groq free tier** | Free, no card; over the limit returns an error, not a bill | [Groq console](https://console.groq.com/keys) | Fast hosted open-weight models |
| **OpenRouter `:free` models** | Free, small daily quota | [OpenRouter](https://openrouter.ai/keys) | Trying extra models occasionally |

Free tiers have rate limits, so each hosted model in `config.yaml` has an `rpm` setting that
spaces out requests automatically. Free-tier limits change, so check each provider's limits page
and adjust `rpm` to match.

```bash
# Ollama (local)
ollama pull llama3.1:8b
ollama pull qwen2.5:7b

# Free hosted keys (optional)
cp .env.example .env       # paste in GEMINI_API_KEY / GROQ_API_KEY / OPENROUTER_API_KEY
                           # .env is git-ignored: never commit it

# uncomment the free models you want in config.yaml, then:
python -m sigmagen run --prompt basic
python -m sigmagen run --prompt guided
```

Paid APIs (Anthropic, OpenAI) are supported but switched off in the config. Any
OpenAI-compatible server works, including LM Studio and vLLM. For paid models, set
`price_in_per_mtok` / `price_out_per_mtok` to get cost estimates.

Each run writes `results/<timestamp>_<prompt>/` containing `report.md`, `results.csv`, `run.json` and
every raw model reply under `responses/`. After a scoring change, `python -m sigmagen rescore <run-folder>`
re-scores the saved replies without calling any model again.

### Running it on GitHub for free (no local setup)

The [benchmark workflow](.github/workflows/benchmark.yml) runs any set of Ollama models on GitHub's
own runners, free for public repos. Start it from **Actions → benchmark → Run workflow**. Each model
runs as its own job; the results are merged, scored and committed to `results/` automatically.
[publish-results](.github/workflows/publish-results.yml) re-publishes an earlier run from its saved
artifacts (kept 90 days) with the current scoring, without re-running any model.

## Project layout

```
scenarios/                 attack descriptions + hidden test events
sigmagen/
  cli.py                   run / report / scenarios commands
  providers.py             OpenAI-compatible, Anthropic and offline mock providers, rate-limit pacing
  prompts.py               basic and guided prompt styles
  scoring.py               extraction, validation and detection scoring
  sigma_eval.py            lightweight Sigma evaluator (from detection-as-code)
  report.py                Markdown report
  mock_responses/          reference rules, also used by the offline mock models
scripts/publish_results.py merges per-model CI runs into dated, re-scored result folders
tests/                     83 tests, including mocked API calls and hostile model output
config.yaml                models and settings
```

## Security

Every rule this project scores is written by an LLM, so it is **untrusted input**. A stress test
found that a single malicious or broken reply could hang or crash a benchmark run. The fixes:

| Attack | Before | Now |
|---|---|---|
| Catastrophic-backtracking regex in a `\|re` field (ReDoS) | hung indefinitely | `regex` engine with a 0.5 s timeout |
| YAML "billion laughs" alias bomb | hung, memory blow-up | anchors/aliases refused |
| Deeply nested YAML | uncaught `RecursionError` aborted the run | caught; depth limited to 12 |
| Multi-megabyte reply | parsed in full | capped at 64 KB |
| Malformed detection (non-string keys, dict values, garbage conditions) | could crash scoring | reported as "malformed detection" |
| Spreadsheet formulas in model output (`=HYPERLINK(...)`) | written to `results.csv` as-is | neutralised |

All cases are regression-tested in [`tests/test_security.py`](tests/test_security.py). The
[security workflow](.github/workflows/security.yml) runs Bandit, pip-audit, Semgrep (code, workflow
and secret rules) and actionlint on every change and weekly. Workflow actions are pinned to commit
SHAs, workflow inputs are validated, and permissions are read-only except where results are committed.
See [SECURITY.md](SECURITY.md).

## Limitations

- **Small test set.** 12 scenarios with a handful of events each. A rule can pass here and still be
  noisy in a real environment.
- **Process creation only.** No network, registry, cloud or authentication logs yet.
- **Harness coverage.** `sigma_eval.py` implements the common Sigma features. Rules using rarer
  modifiers (e.g. `base64offset`) are flagged as *not evaluated* rather than failed.
- **Reference rules are one valid answer, not the only one.** Scoring is based on behaviour against
  events, never on similarity to the reference.
- **Results go stale** as models are updated. Always record model versions and dates.

## Related

- [detection-as-code](https://github.com/cyceugene90-del/detection-as-code): the tested Sigma rule library
  whose evaluator this project reuses.

## Disclaimer

A personal learning and experimentation project, not intended for production use. All test events are
synthetic, and IP addresses come from documentation ranges (RFC 5737).

## License

[MIT](LICENSE) © Eugene Chiang
