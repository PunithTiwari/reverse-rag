# Pre-Send Check: Design Rationale and ZKP Roadmap

> **What exists today is a pattern scan plus a SHA3-256 hash commitment. It is not a zero-knowledge proof.** The folder is named `zkp` after the target design. A real proof system is planned.

## Why Not Full ZK-SNARKs?

Full zero-knowledge proofs (zk-SNARKs, Bulletproofs) would let the pipeline prove "this payload satisfies predicate P" without revealing the payload. They come with costs:
- Circuit compilation for PII predicates (~hours of setup per predicate set)
- Trusted setup ceremonies (Groth16) or large proof sizes (STARK)
- Proof generation: ~seconds to minutes per query
- Significant operational complexity

For this prototype I chose a **hash commitment** as a first step. It is fast and simple, and it gives a much weaker property: a record of which prompt passed the scan.

## Our Construction

```
Commit(value, random_salt) = SHA3-256(salt || value)

Properties:
  Hiding:  C reveals nothing about value (computationally, with a random 32-byte salt)
  Binding: Finding (value', salt') with same C requires breaking SHA3-256 collision resistance
```

SHA3-256 is a Keccak-based sponge construction with no known practical preimage or collision attacks. It is resistant to length-extension attacks (unlike SHA-2).

## Commit and Audit Flow

This is the intended flow. Step 1a to 1c work today. **Step 1d does not:** the pipeline discards the salt, so an auditor can compare a prompt with the logged hash but can't open the commitment.

```
1. PROVER (local pipeline):
   a. Scan payload for PII patterns
   b. If clean: salt ← random_bytes(32)
                C ← SHA3-256(salt || payload)
   c. Log C and an unsalted hash of the payload (no payload, no salt)
   d. Retain (payload, salt) for potential audit opening   ← planned

2. VERIFIER (auditor, at audit time):
   a. Prover reveals (payload, salt)
   b. Recompute C' = SHA3-256(salt || payload)
   c. Verify C' == C (from log)
   d. Independently scan payload for PII
   e. Confirm the payload matched none of the patterns
```

## What This Shows

Once opening works, a commitment will show that a given payload is the one committed to in the log. An auditor can then scan that payload again.

It does not show:

- that the payload had no PII, only that seven patterns didn't match
- when it was logged, because the timestamp is not authenticated
- that the log is complete, because it is not signed or chained

The unsalted hash in the log also means that someone who can guess a prompt can confirm the guess, so the log should be kept private.

## Future Upgrade Path

To upgrade to full ZKP (proving PII absence without ever revealing the payload):

1. **Bulletproofs:** Range proofs over field elements — could encode regex matching as arithmetic circuits.
2. **PLONK/Groth16:** Compiled circuit from PII detection logic. PLONK has a universal trusted setup, and Groth16 needs one for each circuit.
3. **STARKs:** Transparent setup, no trusted ceremony. Larger proofs.

Even a full proof would only show that the chosen patterns are absent. It could not show that the patterns cover all PII.

The pipeline only talks to `PIIVerifier`, so a new prover should need few changes elsewhere. That hasn't been tried yet.
