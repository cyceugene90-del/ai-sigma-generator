# Can Small Open-Weight LLMs Write Working Detection Rules?

**An early benchmark of local language models for Sigma detection engineering**

Eugene Chiang, December 2026. [Raw data and code](results/)

---

## Summary

Many security teams cannot send their data to a cloud AI service, so running a language model on their own hardware is an attractive option. One obvious use is to have the model write detection rules from a plain-English description of an attack. I wanted to know whether the small open-weight models that run on ordinary hardware can actually do this well enough to be trusted.

The short answer is that they cannot, at least not yet.

- None of the 144 rules written by the three models in the 3 to 4 billion parameter range worked.
- A 7.6B coding model got 3 out of 24 rules to pass, but only with a detailed prompt. When I looked at those 3 rules closely, none of them was fit for production.
- Without guidance, the small models did not produce Sigma at all. They made up YAML formats of their own that look convincing but that no tool can run.
- The most common bug from the best model was a silent one. It repeated YAML keys, which quietly deletes part of the rule without any error being raised.
- ATT&CK technique tags were correct at most 8% of the time. Under the guided prompt, the best model simply copied the example tag from my prompt into every rule.

My recommendation is to treat small local models as assistants rather than authors. Any rule written by AI should go through automated validation and testing against real events before it gets anywhere near production, and a person should still review what it actually matches.

---

## 1. Why this question matters

Detection engineering is the work of writing the rules that turn logs into alerts. It takes skill, a lot of it is repetitive, and most teams I know have a backlog. Language models can write code, so it is natural to ask whether they can write detection rules as well.

For many defence, government and regulated organisations, hosted AI services are not an option because logs and threat information cannot leave the network. The realistic choice is an open-weight model running on-premises. In practice that often means a small model, because that is what local hardware can support. So the useful question is not whether AI can write detections in general. It is whether the models we could actually deploy locally can write detections we could actually trust.

## 2. How I tested it

### What the models were asked to do

Each model received a short description of an attack, written the way an analyst might phrase a request, and was asked to write a [Sigma](https://sigmahq.io/) rule for it. Sigma is an open, vendor-neutral format for detection rules, and a Sigma rule can be converted into Splunk, Elastic, Sentinel and other SIEM query languages.

I used 12 scenarios covering attacker techniques that are commonly abused on Windows and Linux. These were encoded PowerShell, certutil and bitsadmin downloads, LSASS credential dumping, shadow copy deletion, event log clearing, adding a local administrator, Office macros launching shells, persistence through scheduled tasks, regsvr32 "Squiblydoo", reverse shells, and `curl | sh` downloads.

### How each rule was scored

Every rule was checked automatically, with no human judgement involved. The checks were:

1. Is it valid YAML?
2. Is it strictly valid Sigma? The official Sigma library (pySigma) has to accept it and convert it into a Splunk query.
3. Does the detection logic work? The rule is run against hidden test events that the model never saw. There are 2 to 3 real attack command lines that it must catch, and 1 to 2 harmless look-alikes that it must ignore. For example, a rule for certutil downloads must catch a download but ignore `certutil -hashfile`.
4. Is the ATT&CK technique tag correct?

I count a rule as working if its logic catches every attack event and raises no false alarms.

### Two prompt styles

The basic prompt contained only the attack description, which is how most people would ask. The guided prompt added the available log fields, the required Sigma structure and the main conventions to follow.

### Models and setup

| Model | Parameters | Type |
|---|---|---|
| Llama 3.2 | 3.2B | General |
| Qwen 2.5 | 3.1B | General |
| Gemma 3 | 3.9B | General |
| Qwen2.5-Coder | 7.6B | Code-specialised |

All four models were 4-bit quantised (Q4_K_M) and run with Ollama 0.40.21 on the free GitHub Actions CPU runners, at a temperature of 0.2. Each model wrote 48 rules (12 scenarios, 2 prompt styles, 2 runs each), which made 192 rules in total.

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

One thing stands out straight away. Valid YAML tells you very little. Gemma 3 produced valid YAML every single time with the guided prompt, and yet not one of its rules would load into a Sigma toolchain.

## 4. How the rules failed

Almost every failure fell into one of four patterns. All of the examples below are real output from the models.

### 4.1 Making up a format

When I simply asked for "a Sigma rule", the small models produced YAML that looks like a detection rule but follows a structure they invented. This is the rule Llama 3.2 wrote for certutil downloads:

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

None of these fields (`rules`, `filter`, `severity`) exist in Sigma, so no tool can run it. To someone who does not know Sigma well, it looks completely believable, and that is exactly the risk.

### 4.2 Making up syntax

The guided prompt improved the structure, but it did not fix the logic. More than half of Gemma 3's rules wrote their conditions in a pipe syntax that does not exist in Sigma:

```yaml
detection:
  condition: |
    (
      (Image | contains "winword.exe")
      |
      (Image | contains "excel.exe")
```

The model mixes Sigma's field modifiers (`Image|contains`) with the syntax of query languages such as Splunk or KQL. It reads naturally and it parses as YAML, but it is not a rule.

### 4.3 Silent duplicate keys

This was the best model's most common bug, and in my view the most dangerous finding in the whole study. It appeared in 12 of the 21 guided rules from Qwen2.5-Coder that failed:

```yaml
detection:
  selection:
    Image|endswith: "\certutil.exe"
    CommandLine|contains: "http://"
    CommandLine|contains: "https://"     # silently replaces the line above
```

The intention is clearly "contains `http://` or `https://`". However, YAML only keeps the last value when a key is repeated, so the rule quietly stops detecting plain HTTP downloads. Nothing reports an error. The YAML parses, pySigma accepts the rule, and it converts into a perfectly valid Splunk query. A reviewer skimming the rule would see both lines and assume it works.

This matters for anyone building an AI-assisted detection pipeline. It is also easy to catch automatically, so I think duplicate key checking should be a standard lint step for every Sigma rule, whether a person or a model wrote it.

### 4.4 Wrong ATT&CK mapping, and copying the prompt

Technique tags were correct at most 8% of the time. With the guided prompt, Qwen2.5-Coder tagged all 24 of its rules as T1059.001 (PowerShell). That included event log clearing, certutil downloads and Linux reverse shells.

The reason turned out to be instructive. My guided prompt showed `attack.t1059.001` as an example of the tag format, and the model copied it word for word instead of working out the right technique for each attack. This is partly a flaw in my own prompt, and I have since replaced the example with a neutral placeholder (see section 7). It is also a finding in its own right, because it shows that small models will treat an example in a prompt as the answer. Anyone writing prompts for security work should keep real values out of format examples.

Without the guided prompt, the same model's tags were scattered across unrelated techniques. Any reporting or coverage mapping built on tags assigned by these models would be badly wrong.

## 5. A closer look at the three passing rules

Three rules from Qwen2.5-Coder passed the tests. When I looked at them properly, none of them would survive a production review.

- **Event log clearing (both runs).** The rule matched `wevtutil.exe` with any command line containing the letters `cl`. It does catch `wevtutil cl Security`, but it would also fire on anything with "cl" anywhere in it, such as a path to `C:\Logs\client.evtx`. It is far too broad, and it only passed because the test set had a single benign event that happened not to contain "cl".
- **Regsvr32 "Squiblydoo" (one of two runs).** This rule had the duplicate key bug three times over. YAML kept only its last condition (`.sct`), and that one condition happened to be enough to catch the test events. It was correct by accident.
- **All three were tagged with the wrong technique**, which was the T1059.001 copied from my prompt.

So the honest headline is that none of the four models produced a rule that was ready for production. This also exposed a weakness in the benchmark itself, which I cover in section 7.

## 6. What this means for security teams

1. **Do not let small local models write detection rules unsupervised.** Based on these results they produce rules that look confident but are invalid, silently broken or far too broad.
2. **Use them where mistakes are cheap.** They are more useful as assistants, for example to explain an existing rule, suggest evasion variants to test against, draft documentation and false positive notes, or translate between query languages. A person should stay in the loop.
3. **Never judge a rule written by AI just by reading it.** Every failure described above looks reasonable at a glance. Rules need automated validation, which should include:
   - strict schema validation with pySigma, not just a check that the file is valid YAML
   - duplicate key detection
   - testing against both known bad and known good events, including evasion variants
   - checking that only real field names from the log source are used
4. **Do not trust ATT&CK tags assigned by these models.** Map techniques by hand or with deterministic tools, and keep real values out of prompt examples because small models will copy them.
5. **Better prompts help the format but not the judgement.** The guided prompt raised the best model's strict validity from 54% to 75%, but the detection quality stayed poor. At this model size, prompting alone will not close the gap.

My other project, [detection-as-code](https://github.com/cyceugene90-del/detection-as-code), applies the validation pipeline I am recommending here to rules written by a person. It includes schema checks, attack and benign test events, 26 evasion variants and CI that runs on every change.

## 7. Limitations

- **Only small models were tested.** These were 3 to 8 billion parameter models, quantised to 4 bits and running on CPU. They represent what modest local hardware can run. They do not represent large hosted models, which may do much better.
- **The sample is small.** There were 12 scenarios with 2 runs per prompt style. The patterns are clear, but the exact percentages would move with a larger set.
- **The test sets are thin.** Each scenario has only 2 to 3 attack events and 1 to 2 benign events. Section 5 shows how this let a rule that was far too broad still pass. More benign events per scenario would make the scoring stricter.
- **Only process creation logs were covered.** There were no network, cloud, authentication or registry scenarios.
- **There was one prompt per style, and one of them had a flaw.** The guided prompt used `attack.t1059.001` as a format example, and the best model copied it into every rule. That makes the guided ATT&CK scores unreliable, although the other measures are not affected. The prompt now uses a neutral placeholder for future runs. I also did not test few-shot prompting, where the model is shown good Sigma rules first, and that could change the results.
- **This is a snapshot.** Models improve quickly, and these results describe the models listed above as they were on 6 December 2026.

## 8. Next steps

1. **Find the size threshold.** I plan to run the same benchmark on larger models through the free tiers of Gemini, Groq and OpenRouter, to see at what size models start to write usable rules. That is the question that matters when deciding what hardware or service to invest in.
2. **Strengthen the test sets.** I will add more benign look-alikes and evasion variants to each scenario, as I have already done in detection-as-code, so that rules which are too broad cannot pass.
3. **Try few-shot prompting and a repair loop.** In a repair loop the model sees which tests its rule failed and gets another attempt. This kind of self-correction may matter more than model size.
4. **Test AI as a reviewer.** I would like to know whether a model can spot the bugs found here, such as duplicate keys, made-up syntax and rules that match too much, in rules written by someone else.

## Reproducing this report

Everything here is open and free to run.

- The code and scenarios are in this repository.
- The raw results, including every answer from every model, the score for each one and the generated reports, are in [`results/`](results/).
- To run it again on GitHub for free, go to Actions, choose *benchmark* and click Run workflow.
- To run it locally, use `python -m sigmagen run` with Ollama, as described in the [README](README.md).

---

*This is a personal research project. All test events are synthetic, and the IP addresses come from documentation ranges (RFC 5737).*
