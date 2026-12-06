# Security policy

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Use GitHub's private
vulnerability reporting instead: **Security → Report a vulnerability** on this repository.
I'll acknowledge reports within a week.

## Scope

This is a personal learning and experimentation project, not a production service. Relevant
reports include:

- code execution, hangs or resource exhaustion triggered by input files (rules, model output, configs)
- secrets or tokens exposed by the code or the GitHub Actions workflows
- workflow weaknesses (script injection, over-broad permissions, unpinned dependencies)

## How the project protects itself

- Automated scanning on every change and weekly: Bandit, pip-audit, Semgrep (code, workflow
  and secret rules) and actionlint (see `.github/workflows/security.yml`).
- GitHub Actions pinned to full commit SHAs and kept current by Dependabot.
- Least-privilege workflow permissions: read-only by default, write only where results are committed.
- YAML is always parsed with a safe loader, and nothing reads `.env` files into logs.
- Model output is treated as untrusted: replies are size-capped, YAML anchors/aliases are
  refused (no "billion laughs" expansion), nesting depth is limited, rule regexes run with a
  timeout (no catastrophic backtracking), and spreadsheet formulas are neutralised in
  `results.csv`. These cases are covered by `tests/test_security.py`.
