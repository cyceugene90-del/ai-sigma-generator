# AI Sigma Generator

![ci](https://github.com/cyceugene90-del/ai-sigma-generator/actions/workflows/ci.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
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
  1. Valid YAML?           4. Correct ATT&CK technique?
  2. Valid Sigma?          5. Catches the hidden attack events?    ──► results.csv
     (pySigma parses it       (recall)                                  report.md
      and converts it      6. Ignores the hidden benign events?        responses/
      to Splunk)              (false positives)
  3. Only real field names?
```

The model never sees the test events, so a rule can't be fitted to them. A rule counts as
**fully correct** only if it is valid Sigma, catches every attack event and raises no false positives.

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

> **TODO:** run the experiment (see below), then paste the summary table from `report.md` here,
> with model versions and the date. LLMs change quickly, so date-stamp every result.

| Model | Valid Sigma | Correct ATT&CK | Avg recall | Rules with FPs | Fully correct |
|---|---|---|---|---|---|
| *your results here* | | | | | |

### Key takeaways

*Write what you found: common failure modes, whether guidance helped, surprises.*

## Getting started

```bash
git clone https://github.com/cyceugene90-del/ai-sigma-generator.git
cd ai-sigma-generator
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest                 # 59 tests, no network needed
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
every raw model reply under `responses/`.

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
tests/                     59 tests, including mocked API calls
config.yaml                models and settings
```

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
