# Threat Model: Reverse-RAG

## Security Assumptions

1. **Local machine is trusted.** The attacker cannot read process memory or the filesystem of the machine running the pipeline.
2. **TPM is not compromised.** Hardware attestation is genuine.
3. **Share holders are honest-but-curious** (at most k-1 collude).
4. **SHA3-256 and AES-256-GCM are computationally secure.**
5. **ε-DP holds under the chosen noise mechanism** (Gaussian mechanism with calibrated σ).

## Trust Boundaries

```
┌─────────────────────────────────────────┐
│  TRUSTED ZONE (local edge machine)       │
│                                          │
│  TPM ── MRK ── AES Keys ── Embeddings   │
│  Raw documents (ephemeral, in-memory)   │
│  Masking engine ── Pseudonym keys       │
│  ZKP verifier ── Audit logs             │
└──────────────────┬──────────────────────┘
                   │  BOUNDARY: Only ZKP-cleared,
                   │  obfuscated, DP-noisy data crosses
                   ▼
┌─────────────────────────────────────────┐
│  UNTRUSTED ZONE (external API)           │
│  OpenAI / Anthropic / Ollama            │
│  Receives: masked text + noisy context  │
│  Cannot receive: raw PII or embeddings  │
└─────────────────────────────────────────┘
```

## Attack Scenarios & Mitigations

### A1 — API Provider Data Leak
**Scenario:** External LLM provider logs all API requests and they are breached.
**Mitigation:** Layer 4+5+6 ensure only obfuscated, DP-noisy text reaches the API. No raw PII ever crosses the boundary. Even with logs, the attacker sees pseudonyms and noisy embeddings.

### A2 — Embedding Reconstruction Attack
**Scenario:** Attacker obtains stored embeddings and attempts to reconstruct source text.
**Mitigation:** ε-DP noise injection provides a formal bound. The probability that any algorithm can distinguish between adjacent documents from their noisy embeddings is bounded by e^ε. With ε=0.5 and 384-dimensional embeddings with Gaussian noise, reconstruction is computationally infeasible.

### A3 — Key Exfiltration
**Scenario:** Attacker gains read access to the application server's memory.
**Mitigation:** With hardware TPM, the MRK never appears in process memory. Derived keys are ephemeral per-session. Without TPM (software fallback), keys ARE in memory — a documented limitation.

### A4 — Audit Log Tampering
**Scenario:** Attacker modifies audit logs to hide a data exfiltration event.
**Mitigation:** Hash chain verification — any modification to an event breaks all subsequent chain hashes. The head hash can be anchored externally (e.g. blockchain, notary service) for stronger guarantees.

### A5 — Masking Bypass via Prompt Injection
**Scenario:** A malicious document contains text designed to survive masking and exfiltrate data through the LLM prompt.
**Mitigation:** The ZKP pre-flight check (Layer 6) independently scans the final assembled prompt before dispatch. Any PII pattern triggers a PrivacyViolationError and the prompt is never sent.

### A6 — Share Collusion
**Scenario:** 3 of 5 Shamir custodians collude to reconstruct the encryption key.
**Mitigation:** This is a known limitation of threshold schemes. Mitigation requires organisational controls: geographic distribution of shares, role separation, HSM-based share storage. The scheme can be tuned (higher k, more n) at the cost of operational complexity.

## Non-Goals

This system does NOT protect against:
- Attacks on the local trusted machine (out of scope by assumption)
- Semantic inference from obfuscated text (LLM may infer context from structure)
- Quantum adversaries (all symmetric/hash primitives remain quantum-resistant; asymmetric components are not used)
- Composition privacy across unlimited pipeline runs (use RDP accountant for formal composition bounds)
