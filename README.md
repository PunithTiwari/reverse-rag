# 🔐 Reverse-RAG: Extreme-Privacy Retrieval-Augmented Obfuscation

> **"Query the world — reveal nothing."**
> A privacy-first, edge-executed pipeline for interacting with public LLM APIs without exposing enterprise, legal, or medical data.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Privacy: Differential](https://img.shields.io/badge/privacy-differential-purple.svg)]()
[![Security: TPM-Bound](https://img.shields.io/badge/security-TPM--bound-red.svg)]()
[![Status: Active Development](https://img.shields.io/badge/status-active%20development-orange.svg)]()

---

## 🧠 What Makes This Different

Most RAG systems are designed to *retrieve* and *augment*. Reverse-RAG works backwards from a security-first principle:

**Before any data touches an external API, it is transformed to be mathematically irrecoverable.**

| Capability | Traditional RAG | Reverse-RAG |
|---|---|---|
| Data leaves your machine | ✅ (raw or lightly filtered) | ❌ (obfuscated embeddings only) |
| PII in API requests | Possible | Provably prevented via ZKP |
| Key storage | App-level secrets | Hardware TPM-sealed |
| Embedding reconstruction | Possible | Prevented via differential privacy |
| Audit trail | Optional | Mandatory cryptographic provenance |

---

## 🏗️ Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                     LOCAL EDGE ENVIRONMENT                       │
│                                                                   │
│  ┌──────────┐    ┌──────────────┐    ┌────────────────────────┐ │
│  │ Document │───▶│  Sensitivity │───▶│  Dynamic Obfuscation   │ │
│  │ Ingestion│    │  Classifier  │    │  Engine (Tier-Adaptive) │ │
│  └──────────┘    └──────────────┘    └────────────┬───────────┘ │
│                                                    │             │
│  ┌──────────┐    ┌──────────────┐    ┌────────────▼───────────┐ │
│  │   TPM    │───▶│  AES-GCM +   │───▶│  DP Embedding Layer    │ │
│  │  (MRK)   │    │  Shamir SSS  │    │  (Laplace/Gaussian DP) │ │
│  └──────────┘    └──────────────┘    └────────────┬───────────┘ │
│                                                    │             │
│  ┌──────────────────────────────┐    ┌────────────▼───────────┐ │
│  │  Zero-Knowledge Proof Verify │◀───│   ChromaDB / FAISS     │ │
│  │  (SHA3-256 Commitment Scheme)│    │   Local Vector Store   │ │
│  └──────────────┬───────────────┘    └────────────────────────┘ │
│                 │                                                 │
└─────────────────┼───────────────────────────────────────────────┘
                  │  ZKP-verified, obfuscated, noise-injected query
                  ▼
         ┌────────────────┐
         │  Public LLM API│  (OpenAI / Anthropic / Ollama)
         │  Sees NOTHING  │
         │  identifiable  │
         └────────────────┘
```

---

## 📁 Repository Structure

```
reverse-rag/
├── README.md                    # This file — architecture & quickstart
├── JOURNEY.md                   # Developer's professional story
├── requirements.txt             # All Python dependencies
│
├── src/
│   ├── __init__.py
│   ├── pipeline.py              # 🔁 Main orchestration pipeline
│   │
│   ├── crypto/                  # 🔐 Cryptographic primitives
│   │   ├── __init__.py
│   │   ├── tpm_interface.py     # TPM2 integration & MRK generation (+ software fallback)
│   │   ├── aes_gcm.py           # AES-256-GCM authenticated encryption
│   │   └── shamir_sss.py        # Shamir's Secret Sharing (k-of-n threshold)
│   │
│   ├── privacy/                 # 🧮 Differential Privacy
│   │   ├── __init__.py
│   │   ├── dp_embeddings.py     # Laplace & Gaussian DP mechanisms
│   │   └── embedding_engine.py  # Local embedding generation (sentence-transformers)
│   │
│   ├── obfuscation/             # 🎭 Dynamic Masking Engine
│   │   ├── __init__.py
│   │   ├── sensitivity_classifier.py  # PII pattern scoring & tier assignment
│   │   └── masking_engine.py          # Tier-adaptive text transformation
│   │
│   └── zkp/                     # 🔏 Zero-Knowledge Proofs
│       ├── __init__.py
│       ├── commitment_scheme.py  # SHA3-256 commit/reveal protocol
│       └── pii_verifier.py       # Pre-flight PII absence verification
│
├── data/
│   ├── embeddings/              # Local vector store (gitignored)
│   ├── logs/                    # Audit logs (gitignored)
│   └── audit/                   # Cryptographic provenance records
│
├── docs/
│   ├── ARCHITECTURE.md          # Deep-dive architecture notes
│   ├── THREAT_MODEL.md          # Security assumptions and threat model
│   ├── DP_THEORY.md             # Differential privacy math & epsilon choices
│   └── ZKP_DESIGN.md            # ZKP commitment scheme design rationale
│
└── .gitignore
```

---

## ⚡ Quickstart

### 1. Clone & Install
```bash
git clone https://github.com/PunithTiwari/reverse-rag.git
cd reverse-rag
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run the Pipeline
```bash
python -m src.pipeline \
  --document "path/to/your/document.txt" \
  --query "What are the key payment terms?" \
  --epsilon 0.5 \
  --threshold 3
```

### 3. Run Unit Tests
```bash
python -m pytest tests/ -v
```

---

## 🔐 Security Architecture

### Layer 1 — Hardware Root of Trust (TPM)
The Master Root Key (MRK) never exists in software memory. It is generated inside the TPM and used only for key derivation. On machines without a TPM, a software fallback using OS-level secure random generation is used with a clear warning.

### Layer 2 — Authenticated Encryption (AES-256-GCM)
All persistent embeddings and intermediate representations are encrypted at rest. The GCM authentication tag guarantees integrity — any tampering is detected before decryption.

### Layer 3 — Key Distribution (Shamir's Secret Sharing)
The encryption key is split into `n` shares requiring `k` shares to reconstruct (configurable, default 3-of-5). No single share reveals any information about the key.

### Layer 4 — Differential Privacy (ε-DP Embeddings)
Before any vector is stored or queried, Laplace-mechanism noise calibrated to sensitivity `Δf` and privacy budget `ε` is injected. A reconstructor cannot recover the original text from the noisy embedding.

### Layer 5 — Dynamic Obfuscation
The masking engine classifies text into four sensitivity tiers (`PUBLIC → RESTRICTED`) and applies proportional transformations: entity redaction, pseudonymisation, tokenisation, and structural shuffle.

### Layer 6 — Zero-Knowledge Proof Verification
Before any query leaves the machine, a SHA3-256 commitment proof verifies that the outgoing payload contains no PII. The proof is stored in the audit log without revealing the original data.

---

## 📊 Privacy Budget Guide

| Use Case | Recommended ε | Protection Level |
|---|---|---|
| Medical records | 0.1 – 0.3 | Maximum (high noise) |
| Legal documents | 0.3 – 0.8 | High |
| Financial data | 0.5 – 1.0 | Medium-High |
| Internal comms | 1.0 – 2.0 | Moderate |
| Public documents | 2.0 – 5.0 | Light |

> **Lower ε = stronger privacy, lower utility. Tune based on your threat model.**

---

## 🤝 Contributing

This is an active research and implementation project. Contributions in the areas of ZKP scheme upgrades (Bulletproofs, SNARK integration), formal ε-δ DP proofs, and TPM vendor-specific adapters are especially welcome.

## 👤 Developer Journey

This project is also part of a broader transition from telecom solution architecture into privacy-first AI engineering. Read the background in [JOURNEY.md](JOURNEY.md).

---

## ⚠️ Disclaimer

This project is for **research and educational purposes**. Cryptographic implementations should undergo professional security audit before use in production systems handling regulated data (HIPAA, GDPR, PCI-DSS).

---

## 📜 License

MIT License — see [LICENSE](LICENSE)
