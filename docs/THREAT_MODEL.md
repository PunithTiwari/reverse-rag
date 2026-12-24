# Threat Model: Reverse-RAG

> This threat model covers the target design. Each scenario says what the code does **today** and what is **planned**. Don't rely on a planned mitigation.

## Security Assumptions

1. **Local machine is trusted.** The attacker cannot read process memory or the filesystem of the machine running the pipeline.
2. **SHA3-256 and AES-256-GCM are computationally secure.**

The target design adds three more, for parts that are not in use yet:

3. **TPM is not compromised** (for key sealing).
4. **Share holders are honest-but-curious**, and at most k-1 collude (for key splitting).
5. **(ε, δ)-DP holds under the chosen noise mechanism.** This needs the fixes listed in [DP_THEORY.md](DP_THEORY.md).

## Trust Boundaries

```
┌─────────────────────────────────────────┐
│  TRUSTED ZONE (local machine)            │
│                                          │
│  Root key and derived keys (in memory)   │
│  Raw documents (in memory, not stored)   │
│  Masked text and noisy embeddings        │
│  Masking engine ── Pseudonym keys        │
│  Pre-send check ── Audit log             │
└──────────────────┬──────────────────────┘
                   │  BOUNDARY: only masked text that
                   │  passed the pre-send check crosses
                   ▼
┌─────────────────────────────────────────┐
│  UNTRUSTED ZONE (external API)           │
│  OpenAI                                  │
│  Receives: masked question and context   │
│  Never receives: embeddings or keys      │
│  May receive: PII that masking missed    │
└─────────────────────────────────────────┘
```

Ollama runs on the local machine by default, so in that setup the prompt doesn't leave it.

## Attack Scenarios & Mitigations

### A1: API Provider Data Leak
**Scenario:** The external LLM provider logs all API requests and is breached.
**Today:** The logs would hold masked prompts. Values that match the masking rules appear as pseudonyms or redaction tags. PII that the rules miss, such as many names, would be readable.
**Planned:** A named-entity recognition pass to narrow that gap.

### A2: Embedding Reconstruction Attack
**Scenario:** An attacker obtains the embeddings and tries to reconstruct the source text.
**Today:** Embeddings are never sent out or written to disk. They are made from masked text and have noise added. There is no formal bound on reconstruction yet, and settings with enough noise to matter also break search.
**Planned:** A corrected sensitivity bound, formal accounting, and encryption once the index is stored.

### A3: Key Exfiltration
**Scenario:** An attacker gains read access to the machine's memory.
**Today:** Not mitigated. The root key and derived keys are in process memory, with or without a TPM. They are new for each session.
**Planned:** Sealing the root key inside the TPM. Derived keys would still be in memory while in use.

### A4: Audit Log Tampering
**Scenario:** An attacker modifies the audit log to hide something.
**Today:** Not mitigated. The log is an unsigned JSON file.
**Planned:** Wiring in the hash-chained provenance log, with its head hash kept somewhere else (e.g. a notary service).

### A5: Masking Bypass via Prompt Injection
**Scenario:** A malicious document contains text designed to survive masking and carry data out through the prompt.
**Today:** The pre-send check scans the finished prompt for seven patterns and blocks it on a match. PII written in another form gets through. There is no defence against injected instructions.
**Planned:** A wider pattern set and entity recognition.

### A6: Share Collusion
**Scenario:** 3 of 5 Shamir custodians collude to rebuild the encryption key.
**Today:** Not applicable, because the pipeline doesn't split keys yet.
**Planned:** This is a known limitation of threshold schemes. It needs organisational controls such as geographic distribution of shares, role separation and HSM-based storage. A higher k helps, at the cost of operational complexity.

## Non-Goals

This system does NOT protect against:
- Attacks on the local trusted machine (out of scope by assumption)
- Semantic inference from masked text (an LLM may work out context from structure)
- Privacy loss across unlimited pipeline runs (this would need a formal accountant)
