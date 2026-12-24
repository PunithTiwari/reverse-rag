# Architecture Deep-Dive: Reverse-RAG

> **How to read this document.** It describes the six-layer target design and says, for each layer, what the code does **today** and what is **planned**. The [README](../README.md) has the short status table and the known limits.

## 1. The Core Problem

Many RAG systems send document chunks to external LLM APIs as they are:

```
Document → Embed → VectorDB → Retrieve → [raw text] → LLM API
                                                         ↑
                                             PII exposed here
```

Reverse-RAG treats the external API as **untrusted**. Text is masked locally first, and the finished prompt is scanned before it is sent. The API receives masked text, so what it can learn depends on how well the masking works.

---

## 2. Six-Layer Design

### Layer 1: Root Key

```
Random bytes (32)                      ← from the TPM if tpm2-tools works, otherwise the OS
  └── HKDF-SHA256(random bytes, machine_salt)
        └── Master Root Key (MRK)      ← 256-bit, new for each session, held in process memory
              ├── derive_key("embedding_encryption")  → AES-GCM key (not used on data yet)
              └── derive_key("masking_pseudonym")      → HMAC key for pseudonyms
```

**Today:** a TPM only supplies random bytes. The MRK is held in process memory with or without one. When no TPM is available, a warning is logged and the operating system's random generator is used.

**Key separation:** HKDF gives each purpose its own key, so a leaked derived key doesn't reveal the others.

**Planned:** sealing the MRK inside the TPM so that it never appears in process memory, and a separate key for authenticating the audit log.

### Layer 2: Authenticated Encryption (AES-256-GCM)

```
plaintext + AAD + nonce(12B random)
    └── AES-256-GCM
          ├── ciphertext  (same length as plaintext)
          └── auth_tag    (16 bytes) → detects any tampering
```

**Today:** the module is built and tested. The pipeline creates the engine but doesn't encrypt anything with it. The index lives in memory and is never written to disk.

**AAD binding:** Additional Authenticated Data (e.g. `"doc:contract_001:chunk:3"`) is authenticated but not encrypted. Decryption fails if a ciphertext is moved to a different record.

**Ciphertext format:** `[nonce:12B][ciphertext+tag:N+16B]`, which is 28 bytes of overhead per item.

**Planned:** encrypting each embedding and its metadata once the index is stored on disk.

### Layer 3: Threshold Key Splitting (Shamir SSS)

```
256-bit key
  ├── chunk0 = key[bits 0..125]    → share(1..5)  ← 5 shares, k=3 threshold
  ├── chunk1 = key[bits 126..251]  → share(1..5)
  └── chunk2 = key[bits 252..255]  → share(1..5)

Reconstruction requires any 3 of 5 shares PER CHUNK.
```

**Today:** the module is built and tested. The pipeline doesn't call it, and the CLI's `--threshold` option has no effect.

**Mathematical property:** any `k-1` share values reveal nothing about the secret (information-theoretic, over GF(2^127-1)). Each share object also carries an identifier made from a truncated hash of the secret. That is harmless for a random 256-bit key, but it should be replaced before splitting anything guessable.

**Planned:** splitting the key that protects the stored index, so that each custodian (e.g. Legal, IT Security, Compliance) holds one share and no single party can rebuild the key.

### Layer 4: Noisy Embeddings

```
clean_embedding ∈ R^d
  └── clip to L2 norm ≤ 1.0
        └── + Gaussian(0, σ²·I)                ← σ = √(2ln(1.25/δ))/ε
              └── noisy_embedding               ← kept in memory for search
```

**Today:** noise is added to every embedding before it is indexed, and the clean embedding is discarded. Embeddings are never sent to the LLM, so this layer protects the index and not the prompt.

**Not a formal guarantee yet.** The target property is `P[M(D) ∈ S] ≤ e^ε · P[M(D') ∈ S] + δ`. The gaps are listed in [DP_THEORY.md](DP_THEORY.md).

**Search quality:** in a test on synthetic vectors, search did no better than chance at ε from 0.1 to 5, and worked reliably only at around ε = 50. See the README for the table and the script.

**Planned:** a corrected sensitivity bound and formal accounting across queries.

### Layer 5: Dynamic Text Masking

Text is classified and masked before it is embedded:

```
Raw text
  └── SensitivityClassifier (keyword + regex scoring)
        └── tier ∈ {PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED}
              └── MaskingEngine
                    ├── TIER 1: nothing is masked
                    ├── TIER 2: email pseudonyms, IPv4 redaction
                    ├── TIER 3: also SSN, IBAN, card, phone, amounts, titled names
                    └── TIER 4: also dates, pairs of capitalised words,
                                numbers of five or more digits
```

**Today:** this works in the pipeline, and it is the layer that prompt privacy depends on. It is pattern-based and misses things. Names in text with no trigger keyword are not masked at all.

**Pseudonyms:** `HMAC-SHA256(session_key, original_value)`, cut to 8 hex characters. The same value gets the same token within a session. A token can't be reversed, but someone holding the session key can confirm a guess.

**Planned:** a named-entity recognition pass.

### Layer 6: Pre-Send Check

```
masked prompt (bytes)
  └── PIIVerifier.verify_and_clear()
        ├── Scan: 7 patterns (SSN, IBAN, card, email, and the phrases
        │         "SSN", "passport number", "date of birth")
        │     ├── MATCH    → raise PrivacyViolationError (block) and log
        │     └── NO MATCH → continue
        └── CommitmentScheme.commit(prompt)
              └── C = SHA3-256(random_salt || prompt)
                    └── Store C and a hash of the prompt in the audit log
                          └── Send to the LLM API
```

**Today:** this works in the pipeline. It is a pattern scan and a hash commitment, not a zero-knowledge proof. It doesn't look for names, phone numbers or addresses.

**Planned:** a real proof system. See [ZKP_DESIGN.md](ZKP_DESIGN.md).

---

## 3. Data Flow: Full Pipeline Trace

This trace follows the code as it runs today, with ε = 0.5.

```
Input: "Patient John Smith DOB 1982-07-23, phone 050 123 4567, Diagnosis: Hypertension"

Step 1 - CLASSIFY:
  score = 3(diagnos) + 3(patient) + 2(dob) + 2(phone) + 1(phone pattern) = 11 → RESTRICTED

Step 2 - MASK (TIER 4):
  "[ENTITY-c52bcf37] Smith DOB [DATE-REDACTED], phone[PHONE-9670ae12], Diagnosis: Hypertension"
  The rule masks pairs of capitalised words. It paired "Patient John",
  so the surname "Smith" got through.

Step 3 - EMBED (local model):
  clean_emb = SentenceTransformer("all-MiniLM-L6-v2").encode(masked_text)
  clean_emb ∈ R^384, ||clean_emb||₂ = 1.0

Step 4 - ADD NOISE:
  noisy_emb = clip(clean_emb, 1.0) + Gaussian(0, σ²·I₃₈₄)
  σ = √(2 ln(1.25/1e-5)) / 0.5 ≈ 9.7
  clean_emb → discarded; noisy_emb → kept in memory

Step 5 - QUERY:
  "What is the diagnosis?" → classify and mask → noisy query_emb
  cosine_sim(query_emb, all noisy_embs) → top-k chunks

Step 6 - PRE-SEND CHECK:
  prompt = masked chunks + masked question
  PIIVerifier: scan 7 patterns → no match
  C = SHA3-256(salt || prompt) → logged

Step 7 - SEND:
  masked prompt → OpenAI or Ollama, or a dry run by default
```

If the same text had an SSN in place of the phone number, the value would be masked, but the prompt would still be blocked because the check matches the word "SSN".

In the target design, an encryption step follows step 4, and each step writes a provenance event.

---

## 4. Provenance Chain (Not Yet Wired In)

`src/provenance.py` implements a hash-chained event log. The pipeline doesn't call it yet, and it has no tests. The target is to record each step like this:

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

Changing or removing an event in the middle breaks the chain, and `verify_chain()` finds it in O(N). Two gaps remain. The chain doesn't cover an event's metadata, and it can't show that events were removed from the end unless the last hash is kept somewhere else.

---

## 5. Threat Summary

| Threat | Today | Planned |
|---|---|---|
| LLM provider reads PII | Masking and the pre-send check reduce it, and both can miss PII | Named-entity recognition |
| Embedding reconstruction | Embeddings stay in local memory with noise added | Formal privacy accounting |
| Key theft from memory | Not mitigated, because the key is in process memory | TPM sealing |
| Single-point key compromise | Not mitigated | Shamir key splitting |
| Ciphertext tampering | Not applicable, because nothing is stored encrypted | GCM tag on stored data |
| Audit log tampering | Not mitigated, because the log is a plain JSON file | Hash-chained provenance log |
| Linking pseudonyms across sessions | A new pseudonym key for each session | |
| Masking misses something | The pre-send check catches seven patterns | Wider pattern set and entity recognition |

---

## 6. What This System Does NOT Protect Against

- **PII that the masking rules miss**, including many names
- **Inference attacks** at the LLM provider level (working out identities from the masked context)
- **Side-channel attacks** on the local machine (memory dumps, cold-boot)
- **Adversarial queries** designed to reconstruct PII through the LLM's response
- **Compromised k-of-n custodians** colluding to rebuild keys, once key splitting is in use
- **Privacy loss across many queries**, because there is no formal accounting yet

---

## 7. Extension Points

| Component | Extension |
|---|---|
| Embedding model | Swap `EmbeddingEngine.model_name` to another sentence-transformers model |
| Vector store | Replace in-memory retrieval with ChromaDB / FAISS |
| Pre-send proof | Replace the SHA3 commitment with Bulletproofs or PLONK |
| TPM | Replace tpm2-tools CLI calls with tpm2-pytss Python bindings, and add sealing |
| LLM provider | Add providers in `pipeline._call_llm()` |
| Noise mechanism | Add mechanisms to the `DPMechanism` enum |
| PII patterns | Extend `_VERIFICATION_PATTERNS` in `pii_verifier.py` |
