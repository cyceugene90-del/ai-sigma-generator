# Can Small Open-Weight LLMs Write Working Detection Rules?

**An early benchmark of local language models for Sigma detection engineering**

Eugene Chiang · December 2026 · [Raw data and code](results/)

---

## Summary

Running language models on-premises is attractive for security teams that can't send data to a
cloud API. One appealing use is having an AI write detection rules from a plain-English
description of an attack. This report tests whether small open-weight models that run on
ordinary hardware can do that reliably.

**They can't, yet.**

- **0 of 144** rules from three 3–4 billion-parameter models worked.
- A 7.6B coding model got **3 of 24** right, but only with a detailed prompt, and on closer
  inspection **none of those 3 is fit for production**.
- Without guidance, the small models **didn't produce Sigma at all**. They invented YAML formats
  of their own that look convincing but no tool can run.
- The best model's most common bug was **silent**: repeating a YAML key, which quietly deletes
  part of the rule without any error.
- **ATT&CK technique tags were right at most 8% of the time**, and under the guided prompt the
  best model simply copied the example tag from the prompt into every rule.

**Recommendation:** treat small local models as assistants, not authors. Any AI-written rule
needs automated validation and testing against real events before it goes near production, and
a human review of what it actually matches.

---

## 1. Why this question matters

Detection engineering, which means writing the rules that turn logs into alerts, is skilled,
repetitive work, and most teams have a backlog. Large language models can write code, so it's
natural to ask whether they can write detection rules too.

For many defence, government and regulated organisations, hosted AI services aren't an option:
logs and threat details can't leave the network. The realistic option is an **open-weight model
running on-premises**. In practice that often means a small model, because that's what local
hardware can run. So the useful question isn't "can AI write detections?" but
**"can the models we could actually deploy locally write detections we could actually trust?"**

## 2. Method

### What the models were asked to do

Each model received a short description of an attack, written the way an analyst might phrase
a request, and was asked to write a [Sigma](https://sigmahq.io/) rule for it. Sigma is the open,
vendor-neutral format for detection rules. A Sigma rule converts into Splunk, Elastic, Sentinel
and other SIEM query languages.

There were **12 scenarios** of commonly abused attacker techniques on Windows and Linux:
encoded PowerShell, certutil and bitsadmin downloads, LSASS credential dumping, shadow copy
deletion, event log clearing, adding a local administrator, Office macros launching shells,
persistence through scheduled tasks, regsvr32 "Squiblydoo", reverse shells, and
`curl | sh` downloads.

### How the rules were tested

Every rule was checked automatically, with no human judgement involved:

1. **Is it valid YAML?**
2. **Is it strictly valid Sigma?** The official Sigma library (pySigma) must accept it and
   convert it to a Splunk query.
3. **Does the detection logic work?** The rule is run against **hidden test events** that the
   model never saw: 2–3 real attack command lines it must catch, and 1–2 harmless look-alikes it
   must ignore (for example, `certutil -hashfile` against a certutil download).
4. **Is the ATT&CK technique tag correct?**

A rule counts as **working** if its logic catches every attack event and raises no false alarms.

### Two prompt styles

- **Basic:** only the attack description, as most people would ask.
- **Guided:** the description plus the available log fields, the required Sigma structure and
  key conventions.

### Models and setup

| Model | Parameters | Type |
|---|---|---|
| Llama 3.2 | 3.2B | General |
| Qwen 2.5 | 3.1B | General |
| Gemma 3 | 3.9B | General |
| Qwen2.5-Coder | 7.6B | Code-specialised |

All models were 4-bit quantised (Q4_K_M) and run with Ollama 0.40.21 on free GitHub Actions CPU
runners, at temperature 0.2. Each model wrote **48 rules** (12 scenarios × 2 prompts × 2 runs),
**192 in total**.

## 3. Results

### Guided prompt

| Model | Valid YAML | Strictly valid Sigma | Logic works | Correct ATT&CK |
|---|---|---|---|---|
| Qwen2.5-Coder 7B | 83% | 75% | **12% (3/24)** | 8% |
| Gemma 3 4B | 100% | 0% | **0%** | 8% |
| Qwen 2.5 3B | 71% | 0% | **0%** | 8% |
| Llama 3.2 3B | 42% | 0% | **0%** | 4% |

### Basic prompt

| Model | Valid YAML | Strictly valid Sigma | Logic works |
|---|---|---|---|
| Qwen2.5-Coder 7B | 75% | 54% | **0%** |
| Llama 3.2 3B | 79% | 0% | **0%** |
| Gemma 3 4B | 62% | 0% | **0%** |
| Qwen 2.5 3B | 33% | 0% | **0%** |

**Valid YAML is not a meaningful signal.** Gemma 3 produced valid YAML 100% of the time with the
guided prompt, yet none of its rules would load into a Sigma toolchain.

## 4. How the rules failed

Four failure patterns accounted for almost everything. All examples below are real model output.

### 4.1 Inventing a format (basic prompt)

Asked simply for "a Sigma rule", the small models produced YAML that *looks* like a detection
rule but follows a schema they made up. Llama 3.2's certutil rule:

```yaml
rules:
  - id: certutil_download
    name: Windows certutil Utility Download
    severity: HIGH
    filter:
      all:
        - type: network
          category: outgoing
          protocol: tcp
```

No Sigma field exists here (`rules`, `filter`, `severity`), so no tool can run it. To someone who
doesn't know Sigma well, it looks entirely plausible. That is the risk.

### 4.2 Inventing syntax (guided prompt)

With the guided prompt the structure improved, but the logic didn't. More than half of
Gemma 3's rules wrote conditions in a pipe syntax that doesn't exist in Sigma:

```yaml
detection:
  condition: |
    (
      (Image | contains "winword.exe")
      |
      (Image | contains "excel.exe")
```

The model blends Sigma's field modifiers (`Image|contains`) with query-language syntax from
Splunk or KQL. The result reads naturally and parses as YAML, but it isn't a rule.

### 4.3 Silent duplicate keys: the most dangerous failure

The best model's single most common bug, in **12 of its 21 failed guided rules**, was repeating
a key:

```yaml
detection:
  selection:
    Image|endswith: "\certutil.exe"
    CommandLine|contains: "http://"
    CommandLine|contains: "https://"     # silently replaces the line above
```

The author clearly meant "contains `http://` *or* `https://`". But YAML keeps only the **last**
value for a repeated key, so the rule quietly stops detecting plain-HTTP downloads. **Nothing
reports an error**: the YAML parses, pySigma accepts the rule, and it converts to a valid Splunk
query. A reviewer skimming it would see both lines and assume it works.

This is the most important finding for anyone building an AI-assisted detection pipeline. It's
also easy to catch automatically, so **duplicate-key checking should be a standard lint step for
any Sigma rule, AI-written or not.**

### 4.4 Wrong ATT&CK mapping and copying the prompt

Technique tags were right at most 8% of the time. With the guided prompt, Qwen2.5-Coder tagged
**all 24 rules** as **T1059.001 (PowerShell)**, including event-log clearing, certutil downloads
and Linux reverse shells.

The reason is instructive: the guided prompt showed `attack.t1059.001` as an *example* of the tag
format, and the model copied it verbatim instead of mapping each attack. That is partly a flaw in
this benchmark's prompt (it has since been replaced with a neutral placeholder, see section 7),
but it's also a finding in its own right: **small models will treat an example in a prompt as the
answer.** Anyone writing prompts for AI-assisted security work should keep concrete values out
of format examples.

Without the guided prompt, the same model's tags were scattered across unrelated techniques. Any
reporting or coverage mapping built on AI-assigned tags would be badly wrong.

## 5. A closer look at the three "successes"

Three rules from Qwen2.5-Coder passed the tests. Under the hood, none would survive a
production review:

- **Event log clearing (2 of 2 runs)** matched `wevtutil.exe` with any command line containing the
  letters `cl`. It catches `wevtutil cl Security`, but also anything with "cl" anywhere in it,
  such as a path to `C:\Logs\client.evtx`. It's far too broad, and it passed only because the
  test set had a single benign event that happened not to contain "cl".
- **Regsvr32 "Squiblydoo" (1 of 2 runs)** contained the duplicate-key bug three times over. YAML
  kept only its last condition (`.sct`), which happened to be enough to catch the test events.
  It was **correct by accident**.
- All three were **tagged with the wrong technique**: the T1059.001 copied from the prompt.

The honest headline is therefore **no production-ready rules from any of the four models**.
This also exposes a limitation of the benchmark itself (see section 7).

## 6. What this means for security teams

1. **Don't let small local models write detection rules unsupervised.** On this evidence they
   produce confident-looking rules that are invalid, silently broken or far too broad.
2. **Use them where mistakes are cheap: as assistants.** Explaining an existing rule, suggesting
   evasion variants to test against, drafting documentation and false-positive notes, or
   translating between query languages, all with a human in the loop.
3. **Never judge an AI-written rule by reading it.** Every failure above *looks* reasonable.
   Rules must be validated automatically:
   - strict schema validation (pySigma), not just "is it YAML?";
   - **duplicate-key detection**;
   - testing against known-bad *and* known-good events, including evasion variants;
   - checking that only real field names from the log source are used.
4. **Don't trust AI-assigned ATT&CK tags.** Map techniques by hand or with deterministic tools.
   And keep concrete values out of prompt examples: small models copy them.
5. **Prompting helps the format, not the judgement.** The guided prompt raised the best model's
   strict validity from 54% to 75%, but detection quality stayed poor. Better prompts alone won't
   close the gap at this model size.

The companion project [detection-as-code](https://github.com/cyceugene90-del/detection-as-code)
shows the validation pipeline recommended here applied to human-written rules: schema checks,
attack and benign test events, 26 evasion variants and CI on every change.

## 7. Limitations

- **Small models only.** These are 3–8B models, 4-bit quantised, on CPU. They represent what
  modest local hardware can run, **not** large hosted models, which may do much better.
- **Small sample.** 12 scenarios × 2 runs per prompt style. The patterns are clear, but the exact
  percentages would move with a larger set.
- **Thin test sets.** Each scenario has only 2–3 attack and 1–2 benign events. Section 5 shows
  this let a too-broad rule pass. More benign events per scenario would make scoring stricter.
- **Process-creation logs only.** No network, cloud, authentication or registry scenarios yet.
- **One prompt per style, and a flaw in one of them.** The guided prompt used `attack.t1059.001`
  as a format example, which the best model copied into every rule. That makes the guided ATT&CK
  scores unreliable; the other measures are unaffected. The prompt now uses a neutral
  placeholder for future runs. Few-shot examples (showing the model good Sigma rules first) were
  not tested and could change the results.
- **Point in time.** Models improve quickly. These results describe the models listed, on
  6 December 2026.

## 8. Next steps

1. **Find the size threshold.** Run the same benchmark on larger models through free API tiers
   (Gemini, Groq, OpenRouter) to see at what scale models start writing usable rules. This is the
   question that matters for deciding which hardware or service to invest in.
2. **Strengthen the test sets.** Add more benign look-alikes and evasion variants per scenario,
   as already done in detection-as-code, so too-broad rules can't pass.
3. **Test few-shot prompting** and a "write, test, repair" loop, where the model sees its rule's
   test failures and tries again. Agentic self-correction may matter more than model size.
4. **Test AI as reviewer:** can a model spot the bugs found here (duplicate keys, invented
   syntax, over-broad matches) in rules written by others?

## Reproducing this report

Everything is open and free to run:

- **Code and scenarios:** this repository.
- **Raw results:** every model answer, the score for each one, and the auto-generated reports
  are in [`results/`](results/).
- **Re-run on GitHub, free:** Actions → *benchmark* → Run workflow.
- **Re-run locally:** `python -m sigmagen run` with Ollama (see the [README](README.md)).

---

*A personal research project. All test events are synthetic, and IP addresses come from
documentation ranges (RFC 5737).*
