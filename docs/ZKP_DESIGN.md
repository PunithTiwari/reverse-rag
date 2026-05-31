# ZKP Design Rationale: SHA3-256 Hash Commitment Scheme

## Why Not Full ZK-SNARKs?

Full zero-knowledge proofs (zk-SNARKs, Bulletproofs) would provide the strongest guarantees — proving "this payload satisfies predicate P" without revealing the payload. However they require:
- Circuit compilation for PII predicates (~hours of setup per predicate set)
- Trusted setup ceremonies (Groth16) or large proof sizes (STARK)
- Proof generation: ~seconds to minutes per query
- Significant operational complexity

For the current use case (enterprise privacy pipeline), the **hash commitment scheme** provides sufficient guarantees with millisecond proof generation.

## Our Construction

```
Commit(value, random_salt) = SHA3-256(salt || value)

Properties:
  Hiding:  C reveals nothing about value (random salt is information-theoretically hiding)
  Binding: Finding (value', salt') with same C requires breaking SHA3-256 preimage resistance
```

SHA3-256 is a Keccak-based sponge construction with no known practical preimage or collision attacks. It is resistant to length-extension attacks (unlike SHA-2).

## Privacy Proof Flow

```
1. PROVER (local pipeline):
   a. Scan payload for PII patterns
   b. If clean: salt ← random_bytes(32)
                C ← SHA3-256(salt || payload)
   c. Log C publicly (no payload, no salt)
   d. Retain (payload, salt) for potential audit opening

2. VERIFIER (auditor, at audit time):
   a. Prover reveals (payload, salt)
   b. Recompute C' = SHA3-256(salt || payload)
   c. Verify C' == C (from log)
   d. Independently scan payload for PII
   e. Confirm payload was clean at dispatch time
```

## What This Proves

The commitment proves: "At time T, the pipeline dispatched a payload committed to by C, and the payload satisfied PII-absence predicate P at that time."

The proof does NOT require revealing the payload during normal operation — only at audit time.

## Future Upgrade Path

To upgrade to full ZKP (proving PII absence without ever revealing the payload):

1. **Bulletproofs:** Range proofs over field elements — could encode regex matching as arithmetic circuits. ~1-5 seconds proof time.
2. **PLONK/Groth16:** Compiled circuit from PII detection logic. ~100ms proof time with universal trusted setup.
3. **STARKs:** Transparent setup, no trusted ceremony. Larger proofs (~100KB) but fully trustless.

The commitment scheme is designed as a drop-in replacement target — the `CommitmentScheme` interface can be replaced with a SNARK prover with no changes to the rest of the pipeline.
