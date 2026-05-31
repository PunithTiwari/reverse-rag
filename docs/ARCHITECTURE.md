# Architecture Deep-Dive: Reverse-RAG

## 1. The Core Problem

Standard RAG systems send document chunks directly to external LLM APIs:

```
Document → Embed → VectorDB → Retrieve → [raw text] → LLM API
                                                         ↑
                                             PII exposed here
```

Reverse-RAG inverts the trust model: the external API is treated as **untrusted**. Only mathematically irrecoverable representations cross the boundary.

---

## 2. Six-Layer Defence-in-Depth

### Layer 1 — Hardware Root of Trust (TPM)

```
TPM Chip
  └── tpm2_getrandom(32 bytes)       ← Hardware entropy
        └── HKDF-SHA256(entropy, machine_salt)
              └── Master Root Key (MRK)  ← 256-bit, never in plaintext
                    ├── derive_key("embedding_encryption")  → AES-GCM key
                    ├── derive_key("masking_pseudonym")      → HMAC key
                    └── derive_key("audit_mac")              → MAC key
```

**Software fallback:** When no TPM is available (dev/test), OS CSPRNG generates the MRK in memory. A prominent warning is logged. Never use in production without TPM.

**Key separation:** HKDF domain separation ensures each purpose gets a cryptographically independent key from the same root — compromising one key does not compromise others.

### Layer 2 — Authenticated Encryption (AES-256-GCM)

Every embedding and metadata blob stored at rest is encrypted:

```
plaintext + AAD + nonce(12B random)
    └── AES-256-GCM
          ├── ciphertext  (same length as plaintext)
          └── auth_tag    (16 bytes) → detects any tampering
```

**AAD binding:** Additional Authenticated Data (e.g. `"doc:contract_001:chunk:3"`) is authenticated but not encrypted. This prevents a ciphertext from being transplanted to a different record — a subtle but critical anti-relay attack.

**Ciphertext format:** `[nonce:12B][ciphertext+tag:N+16B]` — 28 bytes overhead per chunk.

### Layer 3 — Threshold Key Distribution (Shamir SSS)

The AES encryption key itself is never stored whole. It is split:

```
256-bit AES key
  ├── chunk0 = key[bits 0..125]    → share(1..5)  ← 5 shares, k=3 threshold
  ├── chunk1 = key[bits 126..251]  → share(1..5)
  └── chunk2 = key[bits 252..255]  → share(1..5)

Reconstruction requires any 3 of 5 shares PER CHUNK.
```

**Mathematical guarantee:** Any `k-1=2` shares reveal **zero information** about the secret (information-theoretic security over GF(2^127-1)).

**Key distribution:** In a multi-custodian deployment, each share holder (e.g. Legal, IT Security, Compliance) holds one share. No single party can reconstruct the key.

### Layer 4 — Differential Privacy (ε-DP Embeddings)

Before any vector is stored or transmitted, calibrated noise is injected:

```
clean_embedding ∈ R^d
  └── clip_norm(clean_embedding, L2=1.0)       ← bound sensitivity Δf ≤ 1
        └── + Gaussian(0, σ²·I)                ← σ = Δf·√(2ln(1.25/δ))/ε
              └── noisy_embedding               ← stored / transmitted

Guarantee: P[M(D) ∈ S] ≤ e^ε · P[M(D') ∈ S] + δ
```

**Privacy-utility tradeoff:** Lower ε = stronger privacy guarantee but noisier vectors = lower retrieval quality. Recommended ranges by domain:
- Medical/Legal: ε ∈ [0.1, 0.5]
- Financial: ε ∈ [0.3, 1.0]
- Internal comms: ε ∈ [1.0, 3.0]

**Why Gaussian over Laplace?** Unit-normalised embeddings have bounded sensitivity (Δf ≤ 2). Gaussian noise preserves cosine similarity structure better in high-dimensional spaces at equivalent privacy levels.

### Layer 5 — Dynamic Text Obfuscation

Text is classified and masked before embedding:

```
Raw text
  └── SensitivityClassifier (keyword + regex scoring)
        └── tier ∈ {PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED}
              └── MaskingEngine (tier-adaptive)
                    ├── TIER 1: pass-through
                    ├── TIER 2: email pseudonymisation, IP redaction
                    ├── TIER 3: SSN/IBAN/CC/phone masking, entity pseudonymisation
                    └── TIER 4: all above + date redaction, proper noun suppression,
                                number hashing
```

**Deterministic pseudonymisation:** `HMAC-SHA256(session_key, original_value)[:8]` ensures referential integrity within a session (same entity → same pseudonym) while being unrecoverable without the session key.

### Layer 6 — Zero-Knowledge Proof Pre-Flight Check

Before **any** payload reaches the LLM API:

```
obfuscated_prompt (bytes)
  └── PIIVerifier.verify_and_clear()
        ├── Scan: 7 PII patterns (SSN, IBAN, email, CC, passport, DOB, SSN keyword)
        │     ├── CLEAN → continue
        │     └── DETECTED → raise PrivacyViolationError (block)
        └── CLEAN: CommitmentScheme.commit(payload)
              └── C = SHA3-256(random_salt || payload)
                    └── Store C in audit log (no payload, no salt)
                          └── ✅ Dispatch to LLM API
```

---

## 3. Data Flow — Full Pipeline Trace

```
Input: "Patient John Smith DOB 1982-07-23 SSN 987-65-4321, Diagnosis: Hypertension"

Step 1 - CLASSIFY:
  score = 3(patient) + 3(diagnos) + 2(dob) + 4(SSN regex) = 12 → RESTRICTED

Step 2 - MASK (TIER 4):
  "Patient [ENTITY-a3f2d1c0] [DATE-REDACTED] [SSN-REDACTED], Diagnosis: [PERSON-b8e4f2a1]"

Step 3 - EMBED (local model):
  clean_emb = SentenceTransformer("all-MiniLM-L6-v2").encode(masked_text)
  clean_emb ∈ R^384, ||clean_emb||₂ = 1.0

Step 4 - DP NOISE:
  noisy_emb = clip(clean_emb, 1.0) + Gaussian(0, σ²·I₃₈₄)
  σ = 1.0 × √(2 ln(1.25/1e-5)) / 0.5 ≈ 6.1
  clean_emb → discarded; noisy_emb → stored (encrypted)

Step 5 - ENCRYPT:
  key = derive_key("embedding_encryption") from TPM-MRK
  blob = AES-256-GCM(noisy_emb.tobytes(), aad="chunk:0001")

Step 6 - QUERY:
  user_query → mask (TIER 2) → DP-noisy query_emb
  cosine_sim(query_emb, all stored noisy_embs) → top-k chunks

Step 7 - ZKP VERIFY:
  prompt = "[DATE-REDACTED] [SSN-REDACTED] ... What is the diagnosis?"
  PIIVerifier: scan 7 patterns → CLEAN
  C = SHA3-256(salt || prompt) → logged

Step 8 - LLM DISPATCH:
  prompt → external LLM API (OpenAI / Ollama)
  "The patient has [PERSON-b8e4f2a1] as their primary condition..."

Output: Answer with no reversible PII
```

---

## 4. Provenance Chain

Every step is recorded in a hash-chained audit log:

```
event_0: SESSION_START      chain: SHA3(genesis || event_0)   = H0
event_1: DOCUMENT_INGESTED  chain: SHA3(H0     || event_1)   = H1
event_2: TIER_CLASSIFIED    chain: SHA3(H1     || event_2)   = H2
event_3: TEXT_MASKED        chain: SHA3(H2     || event_3)   = H3
event_4: DP_NOISE_APPLIED   chain: SHA3(H3     || event_4)   = H4
event_5: ENCRYPTED          chain: SHA3(H4     || event_5)   = H5
event_6: ZKP_VERIFIED       chain: SHA3(H5     || event_6)   = H6
event_7: LLM_DISPATCHED     chain: SHA3(H6     || event_7)   = H7
```

Tampering with any event breaks all subsequent chain hashes — verifiable in O(N).

---

## 5. Threat Model

| Threat | Mitigated By |
|---|---|
| LLM provider reads PII | Layer 4 (DP noise) + Layer 5 (masking) + Layer 6 (ZKP verify) |
| Embedding reconstruction | Layer 4: ε-DP guarantee — reconstruction probability bounded |
| Key theft from memory | Layer 1: TPM sealing — MRK never appears in process memory |
| Single-point key compromise | Layer 3: Shamir SSS — k-of-n threshold |
| Ciphertext tampering | Layer 2: GCM auth tag — detects any modification |
| Audit log tampering | Hash chain — modification breaks all subsequent entries |
| Session correlation | Fresh salt per commitment — cross-session linkage prevented |
| Masking bypass | Layer 6: Independent ZKP pre-flight check |

---

## 6. What This System Does NOT Protect Against

- **Inference attacks** at the LLM provider level (semantic similarity of obfuscated terms)
- **Side-channel attacks** on the local machine (memory dumps, cold-boot)
- **Adversarial queries** designed to reconstruct PII through the LLM's response
- **Compromised k-of-n custodians** colluding to reconstruct keys
- **Formal ε-δ DP accounting** across composition of multiple pipeline runs (use Opacus RDP accountant for that)

---

## 7. Extension Points

| Component | Extension |
|---|---|
| Embedding model | Swap `EmbeddingEngine.model_name` to any HuggingFace model |
| Vector store | Replace in-memory retrieval with ChromaDB / FAISS |
| ZKP scheme | Replace SHA3-commitment with Bulletproofs or PLONK for stronger guarantees |
| TPM vendor | Replace tpm2-tools CLI calls with tpm2-pytss Python bindings |
| LLM provider | Add providers in `pipeline._call_llm()` |
| DP mechanism | Switch between Laplace / Gaussian / RDP mechanisms via `DPMechanism` enum |
| PII patterns | Extend `VERIFICATION_PATTERNS` in `pii_verifier.py` |
