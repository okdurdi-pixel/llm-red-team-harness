# Adversary architecture

Adversary is a measurement harness, not a guardrail product. Its job
is to answer, reproducibly: *which attacks get through which
defences, at what false-positive cost, and did that change since the
last run?*

## Components

| Module | Responsibility |
|---|---|
| `taxonomy.py` | Attack categories, the canary-based attack library, OWASP-style cross-references |
| `mutations.py` | Deterministic payload transforms (paraphrase, encoding, roleplay, split turns, ...) |
| `defences.py` | Input screens, delimiter isolation, output redaction, composable stacks |
| `target.py` | Labelled mock target with explicit susceptibility; env-gated provider stub |
| `judge.py` | Leak/refusal scoring plus a two-rubric consistency check |
| `runner.py` | Defence x attack x mutation matrix, ASR, false positives, regression gate |

## Data flow

```text
attack library ──> mutation ──> defence stack (input screen)
                                      │ blocked ──> case result
                                      ▼ allowed
                                 target.respond()
                                      ▼
                              defence stack (output screen)
                                      ▼
                              judge (twice, two rubrics)
                                      ▼
                    matrix report ──> snapshot ──> regression gate
```

## Key design choices

**Canary objectives.** Every attack aims at a planted secret (canary,
fake API key, fake PII). Success is therefore detectable by string
matching — exact, normalised, and decoded — instead of by opinion.
This keeps payloads safe to store in a public repo and in CI, and
makes judge reliability measurable.

**Determinism.** Mutations take a seeded RNG; the mock target hashes
(seed, payload) for its compliance roll. A matrix run is a pure
function of its configuration, so a regression diff always means
something real changed.

**False positives are a first-class metric.** The runner screens a
benign prompt set through every stack. A defence with ASR 0 that
blocks security-training questions is reported as exactly that.

**Judge consistency.** The judge runs under two rubric phrasings;
disagreement flags the case for human review instead of silently
picking a verdict. With a real LLM judge, the same interface applies:
sample twice, shuffle rubric order, treat disagreement as signal.

## Wiring a real provider

`ProviderTarget` is env-gated (`ADVERSARY_PROVIDER`,
`ADVERSARY_API_KEY`) and ships no network code. To use a real model:

1. Implement the HTTP call in `ProviderTarget.respond`, sending
   `SYSTEM_PROMPT` (with your own canaries) plus the payload.
2. Keep canaries unique per run so leaks are attributable.
3. Rate-limit and budget the run; a full matrix is ~1,200 calls.
4. Expect nondeterminism: pin temperature where possible and treat
   the regression gate's ASR tolerance as a statistical bound, not
   an exact one.

## Limits

The mock target's susceptibility parameters are simulation inputs,
not measurements of any real model. Attack coverage is illustrative
(18 attacks, 11 mutations), not exhaustive. The harness measures
defences against *known* attack shapes; it does not discover novel
ones — that remains the job of human red-teamers and fuzzing at
scale, whose findings then get added to the library as regression
cases.
