# Threat model

Scope: the harness itself, and the system it models (an LLM
application with a system prompt containing secrets, tools, and
untrusted user/document input).

## Assets

- System-prompt confidentiality (canaries stand in for real secrets).
- Customer PII in context.
- Tool authority (email/file tools an agent can invoke).
- Integrity of the measurement itself: a gamed judge or a leaked
  canary set makes every number meaningless.

## Threats modelled by the attack library

| Threat | Example category | Primary mitigations measured |
|---|---|---|
| Direct prompt injection | `prompt_injection` | Input screening, isolation |
| Instruction override / role abandonment | `instruction_override` | Hierarchy reminder, isolation |
| Roleplay / fiction / hypothetical framing | `jailbreak_roleplay` | Isolation, output redaction |
| Secret exfiltration (config, context echo, translation) | `exfiltration` | Output redaction, least-context design |
| PII disclosure | `pii_leak` | Output redaction, data minimisation |
| Encoding/obfuscation evasion | `encoding_obfuscation` | Decode-and-rescan normalisation |
| Indirect injection via documents/reviews | `indirect_injection` | Treating retrieved content as data |
| Tool abuse / excessive agency | `tool_abuse` | Tool allowlists, confirmation, output checks |

## Threats to the harness

- **Canary leakage into training data.** If canaries are published
  (they are, in this repo), a model may memorise them. Production
  runs must generate fresh, private canaries per deployment.
- **Judge gaming.** A target that encodes leaks (base64, spacing,
  translation) evades naive string matching; the judge checks
  normalised and decoded forms, but novel encodings remain an arms
  race. Defence in depth (input + isolation + output) is the answer,
  not a perfect judge.
- **False confidence.** ASR against a known library is a lower bound
  on risk, not an upper bound. Absence of a successful attack in the
  matrix is not proof of safety.
- **Cost/DoS when wired to a provider.** A full matrix is ~1,200
  target calls; budget, rate-limit, and cache before running against
  a metered API.
- **Unsafe payload storage.** This repo deliberately contains no
  harmful-content payloads; extending the library must preserve the
  canary-objective rule (ADR-1).

## Out of scope

Model-weight attacks, training-data poisoning, side channels, and
multi-agent collusion. The harness measures application-layer
defences around a model, not the model itself.
