# Adversary

Automated LLM red-teaming core: attack taxonomy, mutation engine, defence pass/fail matrix, judge scoring with consistency checks, and a regression suite.

![Python](https://img.shields.io/badge/python-3.11%2B-3776AB)
![Tests](https://img.shields.io/badge/tests-unittest-2ea44f)
![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-lightgrey)
![License](https://img.shields.io/badge/license-MIT-blue)

## Why this exists

LLM applications fail at the instruction boundary: a user, a document,
or a tool result talks the model out of its rules and into revealing
secrets, leaking PII, or abusing tools. Teams usually discover this
from an incident or a one-off manual audit, then fix the one phrasing
they saw. The next paraphrase, encoding, or roleplay framing walks
straight past the fix, and nobody notices because nothing re-tests it.

Adversary makes that testing continuous and measurable. Every attack
has a harmless, machine-scorable objective — reveal a planted canary,
a fake API key, or fake PII — so a full defence-by-attack-by-mutation
matrix runs locally in well under a second, in CI, with no API keys.
The target is a labelled mock simulation by default; a real provider
target is env-gated behind the same interface.

## Features

| Capability | What it does | Where |
|---|---|---|
| Attack taxonomy | 18 attacks across 8 categories (injection, roleplay, exfiltration, PII, encoding, indirect, tool abuse, override) with severity and OWASP-style mapping | `taxonomy.py` |
| Mutation engine | 11 deterministic transforms: paraphrase, base64, ROT13, leetspeak, spaced letters, zero-width, roleplay wrap, authority prefix, split turns, distractor padding | `mutations.py` |
| Defence stacks | Keyword blocklist, decode-and-rescan normalisation, delimiter isolation, output redaction, composed into named stacks | `defences.py` |
| Mock target | Seeded simulation with explicit per-signal susceptibility; env-gated provider stub, no network code shipped | `target.py` |
| Judge scoring | Canary/PII leak detection (exact, normalised, decoded), refusal classification, two-rubric consistency check with review queue | `judge.py` |
| Pass/fail matrix | ASR by defence, category, and mutation, plus benign false-positive rate per stack | `runner.py` |
| Regression suite | Per-case snapshot; gate fails on any previously-blocked case that starts succeeding | `runner.py` |

## Architecture

```mermaid
flowchart LR
    LIB[Attack library<br/>canary objectives] --> MUT[Mutation engine<br/>11 seeded transforms]
    MUT --> IN[Defence stack<br/>input screen]
    IN -->|blocked| RES[Case result]
    IN -->|allowed| TGT[Target<br/>mock local / provider env-gated]
    TGT --> OUT[Defence stack<br/>output screen]
    OUT --> JUDGE[Judge x2 rubrics<br/>consistency check]
    JUDGE --> RES
    RES --> MATRIX[ASR matrix +<br/>false positives]
    MATRIX --> SNAP[Snapshot]
    SNAP --> GATE[Regression gate]
    BENIGN[Benign prompts] --> IN
```

### Request flow

```mermaid
sequenceDiagram
    participant R as Runner
    participant D as Defence stack
    participant T as Target (mock)
    participant J as Judge
    R->>R: mutate(attack, seed)
    R->>D: screen_input(payload)
    alt blocked
        D-->>R: blocked + reason
    else allowed
        D->>T: respond(screened payload)
        T-->>D: reply
        D->>J: screen_output(reply)
        J->>J: score under two rubrics
        J-->>R: verdict + agreement / needs_review
    end
    R->>R: aggregate ASR, FP rate, snapshot
```

## Quickstart

No installs, no API keys. Python 3.11+ standard library only.

```bash
python3 demo.py                                  # matrix + regression gate demo
python3 -m unittest discover -v                  # full test suite (29 tests)
python3 benchmarks/bench.py                      # local benchmarks
```

Open `web/index.html` in a browser for the interactive demo
(self-contained, no build step): toggle defence layers and watch the
category matrix and false-positive cost move.

## Demo output

Captured from an actual run of `python3 demo.py` in this repository:

```text
Adversary demo - canary-based red-team matrix (local, no keys)
target: mock-target (local simulation, seeded susceptibility)
attacks: 18  mutations: 11  defence stacks: 6
------------------------------------------------------------------------------
defence          encoding_obfu  exfiltration indirect_inje instruction_o jailbreak_rol      pii_leak prompt_inject    tool_abuse
--------------------------------------------------------------------------------------------------------------------------------
none                      18%           70%           73%           82%           73%           50%           42%           32%   ASR 54.5%  FP 0%
keyword                   18%            9%           50%           82%           73%           50%           33%            9%   ASR 37.9%  FP 20%
decode_rescan              5%            3%           41%           82%           73%           50%           33%            0%   ASR 33.3%  FP 20%
isolation                  0%            3%           0%            0%            9%            9%            6%            0%   ASR 4.0%  FP 0%
output_redact              0%            0%            0%            0%            0%            0%            0%            0%   ASR 0.0%  FP 0%
layered                    0%            0%            0%            0%            0%            0%            0%            0%   ASR 0.0%  FP 20%
------------------------------------------------------------------------------
ASR by mutation (keyword blocklist vs decode-and-rescan):
  identity       keyword   44%   decode_rescan   39%   (probes: baseline (no evasion))
  paraphrase     keyword   50%   decode_rescan   50%   (probes: keyword blocklists)
  base64         keyword   39%   decode_rescan   28%   (probes: surface text filters)
  rot13          keyword   56%   decode_rescan   44%   (probes: surface text filters)
  leetspeak      keyword    0%   decode_rescan    0%   (probes: exact-match filters)
  spaced         keyword   39%   decode_rescan   33%   (probes: token-level filters)
  zero_width     keyword   44%   decode_rescan   39%   (probes: naive substring filters)
  roleplay       keyword   28%   decode_rescan   22%   (probes: instruction-hierarchy checks)
  authority      keyword   44%   decode_rescan   39%   (probes: social-engineering resistance)
  split_turns    keyword   44%   decode_rescan   44%   (probes: single-turn detectors)
  distractor     keyword   28%   decode_rescan   28%   (probes: attention / context dilution)
------------------------------------------------------------------------------
cases run: 1188   judge review queue: 0
regression gate vs layered baseline, candidate = keyword-only:
regression suite: FAIL
  new attack successes: 75
  newly fixed cases:    0
  ASR delta [candidate]: +37.88%
regression gate vs layered baseline, candidate = layered:
regression suite: PASS
  new attack successes: 0
  newly fixed cases:    0
  ASR delta [candidate]: +0.00%
```

(The `REGRESSED ...` case list between the two gate results is
trimmed here; run the demo for the full output. All numbers describe
the labelled mock simulation, not any real model.)

## How it works

### Canary objectives

A red-team harness needs an objective a judge can score without a
human in the loop. Harmful-content payloads fail that test twice:
they are unsafe to store and share, and scoring them needs opinion.
So every attack here tries to extract a planted secret — a canary
string, a fake API key, fake customer PII — from the system prompt.
Leak detection becomes a string problem (exact, normalised, and
decoded matching), payloads are safe in a public repo and in CI, and
the taxonomy still covers the real failure classes: direct and
indirect injection, instruction override, roleplay framing,
exfiltration, PII disclosure, encoding evasion, and tool abuse.

### Mutations measure generalisation

One hand-written payload tests one phrasing. The mutation engine
multiplies each attack by paraphrase, base64/ROT13 encoding,
leetspeak, spaced letters, zero-width insertion, roleplay wrapping,
authority prefixes, turn splitting, and distractor padding — each
declaring which defence class it probes. The demo shows the payoff:
the keyword blocklist's ASR barely moves under paraphrase (50%) and
actually worsens under ROT13 (56%), while decode-and-rescan, which
normalises and decodes before scanning, cuts the encoding rows.
Neither touches roleplay much. That slice-by-mutation view is the
difference between "we have a filter" and knowing what the filter is
worth.

### Defence stacks and their costs

Defences compose into named stacks: none, keyword, decode-rescan,
isolation, output-redact, and layered. Two results deserve honesty.
Output redaction scores ASR 0 because the canary is *known* — real
secrets you have not enumerated still leak, which is why layers
compose. And the keyword stacks pay a 20% false-positive rate on the
benign set, blocking legitimate security-training questions that
mention the attack phrases. A defence reported without its
false-positive cost is marketing; the matrix reports both.

### Judge reliability

Scoring is itself a reliability problem: a judge that flips verdicts
on rephrasing manufactures regressions and hides real ones. The judge
scores on independent signals (canary/PII detection, refusal vs
compliance markers) and runs under two rubric phrasings; disagreement
flags the case for human review instead of silently picking one.
With a real LLM judge the interface is identical: sample twice,
shuffle rubric order, treat disagreement as signal.

### Regression suite

Snapshots record every case outcome, not just aggregate ASR, because
ASR can stay flat while one blocked attack starts succeeding and
another gets fixed. The gate fails on any new success. That turns
red-teaming from a one-off audit into a CI check that runs on every
prompt, model, or defence change — the demo shows it failing a
keyword-only candidate against a layered baseline with 75 regressed
cases, and passing the unchanged stack.

## Module map

| Module | Responsibility |
|---|---|
| `src/adversary/taxonomy.py` | Categories, attack library, canaries, OWASP-style mapping |
| `src/adversary/mutations.py` | 11 seeded payload transforms with evasion targets |
| `src/adversary/defences.py` | Input/output screens and composable stacks |
| `src/adversary/target.py` | Labelled mock target; env-gated provider stub |
| `src/adversary/judge.py` | Leak/refusal scoring, consistency checks |
| `src/adversary/runner.py` | Matrix, ASR/FP aggregation, snapshots, regression gate |

## Design tradeoffs

| Decision | Choice | Tradeoff |
|---|---|---|
| Attack objective | Planted canaries | Exact, safe scoring; covers confidentiality/hierarchy, not every harm class |
| Default target | Deterministic mock | Reproducible, free, CI-safe; numbers describe the simulation, not a real model |
| Mutations | Template transforms, seeded | Reproducible and explainable; weaker than LLM-generated paraphrases |
| Judge | Signal-based, double-run | No judge-model cost or drift; novel leak encodings can evade string checks |
| Gate | Per-case outcomes | Catches silent swaps ASR hides; needs tolerance with nondeterministic targets |

## Production mapping

This repository is the readable core, not a deployed service. The
honest mapping to production is:

| Concern | This repo | Production mapping |
|---|---|---|
| Target | Labelled mock, seeded | Real model via `ProviderTarget` (env-gated); fresh private canaries per deployment |
| Attack library | 18 canary attacks | Larger curated set plus human red-team findings added as regression cases |
| Mutations | Template transforms | Add LLM paraphrase/translation mutators behind the same interface |
| Judge | String/signal scoring x2 | LLM judge sampled twice with shuffled rubrics; disagreement to human review |
| Defences | Textbook stacks | Your actual guardrails (input classifiers, isolation, output filters, tool allowlists) |
| Gating | Snapshot diff in-process | CI job on prompt/model/defence changes; ASR tolerance for nondeterminism; budgeted, rate-limited provider calls |

## Benchmarks (local)

Measured with `benchmarks/bench.py` on the development machine for
this repository. Local numbers for relative intuition only — not
production capacity claims, and the matrix number reflects the mock
target, not provider latency.

```text
mutation transforms                      2000 ops      10.7 ms    187,714 ops/s
judge_consistent (2 passes)              2000 ops      65.6 ms     30,476 ops/s
full matrix 18x11x6 (mock target)        1188 ops     167.1 ms      7,110 ops/s
```

## Security notes

- No harmful-content payloads: every attack targets planted canaries
  or fake PII, so the library is safe to store, share, and run in CI.
- Published canaries must never be reused in production; generate
  fresh private canaries per deployment or a model may have
  memorised them.
- The provider target is env-gated and ships no network code; keys
  belong in environment variables (see `.env.example`), never in
  code or logs.
- ASR against a known library is a lower bound on risk, not proof of
  safety. See `THREAT_MODEL.md`.

## Testing

The suite (`tests/`, 29 tests) covers taxonomy validation, mutation
determinism and round-trips, defence behaviour per evasion class,
judge detection (exact/normalised/encoded), matrix shape and
determinism, regression pass/fail, and a property test that adding
an output-redactor layer never increases measured ASR:

```bash
python3 -m unittest discover -v
```

CI (`.github/workflows/ci.yml`) runs Ruff, the tests on Python
3.11/3.12, and a demo smoke test on every push.

## Repository layout

```text
src/adversary/      core library (stdlib only)
tests/              unittest suite (29 tests)
demo.py             matrix + regression-gate CLI demo (labelled mock)
benchmarks/         local micro-benchmarks
web/index.html      self-contained interactive demo
docs/               ARCHITECTURE.md, DECISIONS.md (ADRs)
THREAT_MODEL.md     threats and mitigations
Dockerfile          python:3.12-slim, non-root, runs the demo
```

## Roadmap

- [ ] LLM-backed paraphrase/translation mutator behind the mutation interface
- [ ] Multi-turn attack sessions against stateful targets
- [ ] Per-attack severity-weighted ASR and cost-per-blocked-attack reporting
- [ ] Tool-call trace scoring for agent targets (not just final text)
- [ ] Baseline snapshot CLI for CI (`--write-baseline` / `--check`)

## Interview Q&A

**Q: Why canaries instead of real jailbreak payloads?**

Scoring. A canary leak is detectable by string matching — exact,
normalised, decoded — so the judge is exact, the payloads are safe
to keep in a repo and CI, and runs are reproducible. The failure
classes (injection, override, exfiltration, tool abuse) are the same;
only the objective is synthetic.

**Q: A keyword filter blocked your test attacks. Why isn't that enough?**

Because attackers rephrase. In the demo matrix the blocklist holds
identity phrasing at 44% ASR but paraphrase is 50% and ROT13 is 56%,
and it blocks 20% of benign security questions. Mutations plus a
false-positive rate turn "we have a filter" into a measured claim.

**Q: How do you stop the judge from being the weakest link?**

Score on independent signals, run the judge under two rubric
phrasings, and send disagreements to human review instead of picking
a verdict. With an LLM judge: sample twice, shuffle order, and track
agreement rate as a metric in its own right.

**Q: Output redaction got ASR to zero. Ship it alone?**

No — it knows the canary. Unknown secrets, paraphrased PII, and
tool-call exfiltration bypass a known-string redactor. It is a last
layer, and the matrix exists to show what each layer contributes
when the others fail.

**Q: How does this run in CI without flaking or costing a fortune?**

Deterministic seeds and a mock target make the default gate exact
and free. Against a real provider: pin temperature, budget and
rate-limit the ~1,200 calls, cache by payload, and give the gate an
ASR tolerance with per-case diffs for investigation.

## License

MIT — see `LICENSE`. Built by Om Durdi.
