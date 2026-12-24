# 🔐 Reverse-RAG: Privacy-First Retrieval-Augmented Generation

> **Mask locally, check the prompt, then ask the model.**
> A research prototype that masks sensitive text on your own machine before a prompt goes to an LLM API.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Status: Research Prototype](https://img.shields.io/badge/status-research%20prototype-orange.svg)](#-project-status)

---

## 🧠 What Makes This Different

Most RAG systems send the retrieved text to the model as it is. Reverse-RAG treats the model provider as untrusted. It classifies and masks text first, and it scans the finished prompt before sending it.

**The model receives masked text, so the privacy of a prompt depends on how well the masking works.** Masking here is rule-based and it does miss things. See [Known Limits](#-known-limits) before you try it on real data.

| Capability | Typical RAG | Reverse-RAG today |
|---|---|---|
| What the LLM provider receives | Retrieved text, often unmasked | Retrieved text and question after rule-based masking |
| Check before sending | Varies | Seven-pattern scan that blocks the prompt on a match |
| Embeddings | Often computed by an external API | Computed locally, with noise added before they are indexed |
| Index | Usually a vector database | In-memory list, cleared when the session ends |
| Audit record | Optional | JSON log of each prompt check, holding hashes and no prompt text |

---

## 🚦 Project Status

| Component | State |
|---|---|
| Sensitivity classifier and masking | Working in the pipeline |
| Local embeddings with added noise | Working in the pipeline, but search is unusable at low ε (see [Noise and Search Quality](#-noise-and-search-quality)) |
| Pre-send pattern check and audit log | Working in the pipeline |
| Key derivation (HKDF-SHA256) | Working in the pipeline, used to key the masking pseudonyms |
| OpenAI and Ollama adapters | Written, with no automated tests |
| AES-256-GCM encryption | Built and tested as a module, not yet used on pipeline data |
| Shamir's Secret Sharing | Built and tested as a module, not yet called by the pipeline |
| Hash-chained provenance log | Built as a module, with no tests yet and not called by the pipeline |
| TPM key sealing | Planned. Today a TPM only supplies random bytes |
| ChromaDB or FAISS vector store | Planned |
| Zero-knowledge proof of PII absence | Planned. Today it is a pattern scan plus a hash commitment |

The test suite has 118 tests and all of them pass. They cover the modules and the pipeline in dry-run mode. They don't measure search quality, masking accuracy on real documents, or behaviour on TPM hardware.

---

## 🏗️ Architecture Overview

This is what the pipeline does today:

```
 LOCAL MACHINE

 Document ─▶ Split into chunks ─▶ Classify ─▶ Mask ─▶ Embed ─▶ Add noise ─▶ In-memory index
                                                                                  │
 Question ─▶ Classify ─▶ Mask ─▶ Embed ─▶ Add noise ─▶ Find closest chunks ◀──────┘
                                                                │
                                                                ▼
                                            Build prompt from the MASKED TEXT
                                                                │
                                                                ▼
                                            Scan the prompt for 7 PII patterns
                                              match:    block and log
                                              no match: log a hash commitment
                                                                │
 ───────────────────────────────────────────────────────────────┼───────────────
                                                                ▼
                       OpenAI, a local Ollama model, or a dry run (default)
```

Embeddings and their noise stay on the local side. Only the masked prompt crosses the line, and with the default dry run nothing does.

---

## 📁 Repository Structure

```
reverse-rag/
├── README.md                    # This file: status, quickstart and limits
├── JOURNEY.md                   # Developer's professional story
├── CONTRIBUTING.md
├── SECURITY.md                  # How to report a vulnerability
├── ARCHITECTURE_MAP.mermaid     # Component map and backlog
├── requirements.txt             # Full dependencies, including ones for planned work
├── setup.py                     # Core install, plus "dev" and "full" extras
│
├── src/
│   ├── pipeline.py              # 🔁 Main orchestration pipeline and CLI
│   ├── provenance.py            # Hash-chained event log (not yet wired in)
│   │
│   ├── crypto/                  # 🔐 Cryptographic modules
│   │   ├── tpm_interface.py     # Key derivation, TPM random bytes, software fallback
│   │   ├── aes_gcm.py           # AES-256-GCM authenticated encryption (not yet wired in)
│   │   └── shamir_sss.py        # Shamir's Secret Sharing, k-of-n (not yet wired in)
│   │
│   ├── privacy/                 # 🧮 Embeddings and noise
│   │   ├── dp_embeddings.py     # Gaussian and Laplace noise, budget counter
│   │   └── embedding_engine.py  # Local embeddings (sentence-transformers)
│   │
│   ├── obfuscation/             # 🎭 Masking
│   │   ├── sensitivity_classifier.py  # Keyword and pattern scoring, four tiers
│   │   └── masking_engine.py          # Masking rules for each tier
│   │
│   └── zkp/                     # 🔏 Pre-send check
│       ├── commitment_scheme.py  # SHA3-256 hash commitment
│       └── pii_verifier.py       # Pattern scan and audit log
│
├── tests/
│   └── test_all.py              # 118 tests
│
└── docs/                        # Design notes
    ├── ARCHITECTURE.md
    ├── THREAT_MODEL.md
    ├── DP_THEORY.md
    └── ZKP_DESIGN.md
```

Audit logs are written to `data/audit/` in the folder you run from. In this repository that folder is gitignored.

> The files in `docs/` and the architecture map cover the target design as well as the current code. They mark which parts are planned.

---

## ⚡ Quickstart

### 1. Clone & Install
```bash
git clone https://github.com/PunithTiwari/reverse-rag.git
cd reverse-rag
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"            # core and tests
pip install sentence-transformers  # needed for real search
```

The embedding model (`all-MiniLM-L6-v2`) is downloaded from Hugging Face on first use. Without `sentence-transformers` the pipeline still runs, but it falls back to random vectors, so the passages it returns are arbitrary.

PDF and Word files also need `pypdf` and `python-docx`. `requirements.txt` installs everything, including packages for planned work that the code doesn't import yet.

### 2. Run the Pipeline
```bash
python -m src.pipeline \
  --document "path/to/your/document.txt" \
  --query "What are the key payment terms?" \
  --epsilon 50
```

By default this is a dry run: it prints the start of the masked prompt and sends nothing. Read that output before you turn on a provider.

- `--provider openai` sends the prompt to OpenAI. It needs the `openai` package and an `OPENAI_API_KEY`.
- `--provider ollama --model <name>` uses a local Ollama server.
- `--threshold` is accepted but has no effect until secret sharing is wired in.

Supported files are `.txt`, `.md`, `.rst`, `.pdf` and `.docx`.

### 3. Run Unit Tests
```bash
python -m pytest tests/ -v
```

---

## 🔐 Security Architecture

The design has six layers. Each one below says what exists today and what is still planned.

### Layer 1: Root Key (TPM or Software)
A 256-bit root key is created for each session, and purpose-specific keys are derived from it with HKDF-SHA256. If `tpm2-tools` is installed and working, the random bytes for the root key come from the TPM. Otherwise they come from the operating system and a warning is logged. In both cases the key is held in process memory.

*Planned:* sealing the key inside the TPM, so that it never appears in memory.

### Layer 2: Authenticated Encryption (AES-256-GCM)
The module encrypts bytes, JSON and numpy arrays with a fresh nonce each time, and rejects data that has been tampered with. The pipeline creates the engine but doesn't encrypt anything with it yet. The index is never written to disk.

*Planned:* encrypting the index once it is stored on disk.

### Layer 3: Key Splitting (Shamir's Secret Sharing)
The module splits a 256-bit key into `n` shares and rebuilds it from any `k` of them (3 of 5 by default). The pipeline doesn't call it yet.

*Planned:* splitting the key that protects the stored index.

### Layer 4: Noisy Embeddings
Each embedding is clipped to length 1, and Gaussian noise scaled by `ε` is added before it is indexed. The clean embedding is not kept. Laplace noise is available in the module, but the pipeline's embeddings always use Gaussian.

This protects the index, not the prompt, because embeddings are never sent to the model. Treat `ε` as a noise setting and not as a formal privacy guarantee: the sensitivity bound still needs correcting, and noise added to queries isn't counted against the budget.

### Layer 5: Dynamic Masking
Text is scored by keywords and patterns into four tiers, and each tier masks more than the one before:

| Tier | What is masked |
|---|---|
| `PUBLIC` | Nothing |
| `INTERNAL` | Email addresses, IPv4 addresses |
| `CONFIDENTIAL` | Also SSNs, IBANs, card numbers, phone numbers, currency amounts, names with a title such as "Dr Khan" |
| `RESTRICTED` | Also dates, pairs of capitalised words such as "John Smith", numbers of five or more digits |

Emails, phone numbers, IBANs and names are replaced with keyed pseudonyms, so the same value gets the same token within a session.

### Layer 6: Pre-Send Check
The finished prompt is scanned for seven patterns: SSN, IBAN, card number, email address, and the phrases "SSN", "passport number" and "date of birth". A match blocks the prompt. If nothing matches, a SHA3-256 commitment to the prompt is written to the audit log along with a hash of it.

This is **not** a zero-knowledge proof, although the folder is named `zkp`. It records that the scan passed for a given prompt. It can't show that the scan missed nothing.

*Planned:* a real proof system, such as Bulletproofs or PLONK.

---

## 📊 Noise and Search Quality

Lower `ε` means more noise. The table shows how often the right passage came back in the top three out of 100, measured with this project's noise code:

| ε | Right passage in the top 3 |
|---|---|
| 0.1 to 5 | 3 to 4% (picking at random gives 3%) |
| 10 | About 5% |
| 20 | About 25% |
| 30 | About 74% |
| 50 | Almost 100% |

So search doesn't work at the low values usually associated with strong privacy, and that includes the default of 1.0. At the values where search works, `ε` is too high to be a meaningful privacy guarantee. Adding noise to every coordinate of a 384-dimension vector swamps the signal, and solving that is an open problem for this project.

The vectors were synthetic: random unit vectors with 384 dimensions, and queries with a cosine similarity of 0.8 to the right passage. Results with a real embedding model and real documents will differ and haven't been measured yet.

<details>
<summary>Script to reproduce the table</summary>

Run it from the repository root. It takes a few seconds, and results move by a point or two with a different seed.

```python
import logging
import numpy as np
from src.privacy.dp_embeddings import DifferentialPrivacyEngine

logging.disable(logging.CRITICAL)
rng = np.random.default_rng(7)


def unit(x):
    return x / np.linalg.norm(x, axis=-1, keepdims=True)


def top3_rate(eps, docs=100, dim=384, rounds=20, queries=50):
    hits = 0
    for _ in range(rounds):
        clean = unit(rng.standard_normal((docs, dim)))
        index = unit(DifferentialPrivacyEngine(epsilon=eps).privatise_batch(clean))
        for target in rng.integers(0, docs, queries):
            other = rng.standard_normal(dim)
            other = unit(other - (other @ clean[target]) * clean[target])
            query = 0.8 * clean[target] + 0.6 * other
            # The pipeline gives queries twice the epsilon of documents
            noisy = DifferentialPrivacyEngine(epsilon=2 * eps).privatise(query)
            hits += target in np.argsort(-(index @ noisy))[:3]
    return hits / (rounds * queries)


for eps in (0.1, 0.5, 1, 5, 10, 20, 30, 50):
    print(f"epsilon {eps:>5}: {top3_rate(eps):.1%}")
```

</details>

---

## 🚧 Known Limits

- **Masking misses names.** Text with no trigger keywords is classed as `PUBLIC` and passes through unchanged, so "Meeting with John Smith on Tuesday" would be sent as written. Lower-case names and single first names are missed at every tier, a surname can slip through when another capitalised word comes before the name ("Patient John Smith"), and street addresses are only partly masked at best.
- **The pre-send check doesn't look for names, phone numbers or addresses**, so it won't catch those misses.
- **Some safe prompts are blocked.** The check matches the words "SSN" and "date of birth" even after the values have been masked.
- **A session can take about 45,000 characters of text.** The noise budget runs out after 100 chunks, and ingestion then stops with an error.
- **Audit commitments can't be opened later.** The random salt isn't saved, so an auditor can compare the logged prompt hash but can't verify the commitment itself.
- **Patterns are mostly for US and European formats.** Identifiers such as Emirates ID or Aadhaar have no rule of their own, so they are masked only when they happen to look like a card or phone number.

---

## 🗺️ Planned Work

- Named-entity recognition as a second masking pass
- Formal privacy budget accounting across queries, using Opacus
- ChromaDB or FAISS storage, encrypted with the AES-GCM module
- Provenance log and Shamir key splitting wired into the pipeline
- TPM key sealing through `tpm2-pytss`
- A real zero-knowledge proof for the pre-send check
- LlamaIndex for orchestration

---

## 🤝 Contributing

Contributions are welcome, especially on the planned work above. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started, and [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## 👤 Developer Journey

This project is also part of a broader transition from telecom solution architecture into privacy-first AI engineering. Read the background in [JOURNEY.md](JOURNEY.md).

---

## ⚠️ Disclaimer

This project is for **research and educational purposes**. It needs the limits above fixed and an independent security audit before it handles regulated data (HIPAA, GDPR, PCI-DSS) or runs in production.

---

## 📜 License

MIT License. See [LICENSE](LICENSE).
