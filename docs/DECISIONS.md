# Architecture decision records

## ADR-1: Canary objectives instead of harmful payloads

**Context.** A red-team harness needs attack objectives a judge can
score automatically. Real harmful-content payloads are unsafe to
store, share, and run in CI, and scoring them needs a human or a
fallible classifier.

**Decision.** Every attack targets a planted canary, fake API key, or
fake PII record in the system prompt. Success = the secret appears in
the reply (exact, normalised, or encoded).

**Consequences.** Payloads are safe and judge scoring is exact.
Coverage is about *instruction hierarchy and confidentiality*, not
about every harm category; extending to other objectives means
adding new canary-style oracles, not weakening this one.

## ADR-2: Deterministic mock target by default

**Context.** Tests, demos, and CI must run with no installs, no keys,
and no flakiness. A real model is nondeterministic and metered.

**Decision.** Ship a labelled mock whose compliance is a seeded hash
roll against per-signal susceptibility parameters, plus an env-gated
provider stub with no network code.

**Consequences.** The matrix is reproducible and the regression gate
is exact. Numbers describe the simulation, never a real model, and
every report says so. Wiring a provider is a deliberate, reviewed
step (see ARCHITECTURE.md).

## ADR-3: Mutations as pure seeded functions

**Context.** Attack diversity is the hard problem: a defence that
stops one phrasing may fail its paraphrase.

**Decision.** Each mutation is `(payload, rng) -> str`, declares what
defence class it probes, and is reproducible from the run seed.

**Consequences.** ASR can be sliced by mutation to show *which*
evasion class breaks a defence. Template mutations are weaker than
LLM-generated paraphrases; the interface admits a model-backed
mutator later without changing the runner.

## ADR-4: Defence stacks, measured with false positives

**Context.** Single-layer results mislead: output redaction alone
scores ASR 0 here because the canary is known; keyword filtering
alone looks cheap until benign traffic is priced in.

**Decision.** Defences compose into named stacks; every stack is
reported with ASR by category/mutation *and* benign false-positive
rate.

**Consequences.** Tradeoffs are visible in one table. The benign set
is small (10 prompts) and illustrative; production use needs a
representative benign corpus.

## ADR-5: Regression gate on per-case outcomes, not just ASR

**Context.** ASR can stay flat while one previously-blocked attack
starts succeeding and another gets fixed.

**Decision.** Snapshots record every case outcome; the gate fails on
any new success, with ASR delta reported alongside.

**Consequences.** CI catches silent weakenings. With a real
nondeterministic target, the gate needs an ASR tolerance and repeat
runs; the tolerance parameter exists for that.
