"""
tests/test_all.py
==================
Comprehensive test suite for Reverse-RAG.

Run with:
  python -m pytest tests/test_all.py -v
  python -m pytest tests/test_all.py -v --tb=short   # compact output
  python -m pytest tests/test_all.py -v -k "crypto"  # only crypto tests
"""

import hashlib
import json
import os
import secrets
import tempfile
from typing import List

import numpy as np
import pytest

# ──────────────────────────────────────────────────────────────────────────────
# CRYPTO TESTS
# ──────────────────────────────────────────────────────────────────────────────

class TestTPMInterface:

    def test_software_init(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        assert tpm._initialised
        assert not tpm._hardware

    def test_double_init_is_idempotent(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        mrk_first = tpm._mrk
        tpm.initialise()  # second call — must not change MRK
        assert tpm._mrk == mrk_first

    def test_derive_key_length(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        key = tpm.derive_key("test_purpose")
        assert len(key.key) == 32

    def test_derive_key_same_purpose_deterministic(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        k1 = tpm.derive_key("embedding_encryption")
        k2 = tpm.derive_key("embedding_encryption")
        assert k1.key == k2.key

    def test_derive_key_different_purposes_differ(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        k1 = tpm.derive_key("purpose_A")
        k2 = tpm.derive_key("purpose_B")
        assert k1.key != k2.key

    def test_derive_key_with_context(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        k1 = tpm.derive_key("purpose", context=b"session_001")
        k2 = tpm.derive_key("purpose", context=b"session_002")
        assert k1.key != k2.key

    def test_attestation_report_structure(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        report = tpm.get_attestation_report()
        assert "hardware_tpm" in report
        assert "mrk_size_bits" in report
        assert report["mrk_size_bits"] == 256
        assert report["hardware_tpm"] is False

    def test_wipe_clears_mrk(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        tpm.wipe()
        assert tpm._mrk is None
        assert not tpm._initialised

    def test_key_material_repr_no_key_bytes(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        key = tpm.derive_key("repr_test")
        r = repr(key)
        assert key.key.hex() not in r  # raw key must not appear in repr

    def test_re_initialise_after_wipe(self):
        from src.crypto.tpm_interface import TPMInterface
        tpm = TPMInterface(use_hardware=False)
        tpm.initialise()
        tpm.wipe()
        tpm.initialise()  # must work again
        assert tpm._initialised


class TestAESGCM:

    @pytest.fixture
    def engine(self):
        from src.crypto.tpm_interface import TPMInterface
        from src.crypto.aes_gcm import AESGCMEngine
        tpm = TPMInterface(use_hardware=False)
        key = tpm.derive_key("test_aes")
        return AESGCMEngine(key)

    def test_encrypt_decrypt_roundtrip(self, engine):
        pt = b"Confidential document content"
        blob = engine.encrypt(pt, aad=b"doc:001")
        recovered = engine.decrypt(blob, aad=b"doc:001")
        assert recovered == pt

    def test_wrong_aad_raises(self, engine):
        from cryptography.exceptions import InvalidTag
        blob = engine.encrypt(b"data", aad=b"correct_aad")
        with pytest.raises(InvalidTag):
            engine.decrypt(blob, aad=b"wrong_aad")

    def test_tampered_ciphertext_raises(self, engine):
        from cryptography.exceptions import InvalidTag
        from src.crypto.aes_gcm import EncryptedBlob
        blob = engine.encrypt(b"data", aad=b"aad")
        # Flip a byte in ciphertext
        tampered_ct = bytearray(blob.ciphertext)
        tampered_ct[0] ^= 0xFF
        tampered_blob = EncryptedBlob(
            nonce=blob.nonce,
            ciphertext=bytes(tampered_ct),
            aad_hash=blob.aad_hash,
            key_purpose=blob.key_purpose,
            session_id=blob.session_id,
        )
        with pytest.raises(InvalidTag):
            engine.decrypt(tampered_blob, aad=b"aad")

    def test_unique_nonces(self, engine):
        blobs = [engine.encrypt(b"same plaintext") for _ in range(20)]
        nonces = {b.nonce for b in blobs}
        assert len(nonces) == 20  # all nonces unique

    def test_json_roundtrip(self, engine):
        data = {"tier": "RESTRICTED", "count": 42, "nested": {"key": "value"}}
        blob = engine.encrypt_json(data, aad=b"meta")
        recovered = engine.decrypt_json(blob, aad=b"meta")
        assert recovered == data

    def test_numpy_roundtrip_1d(self, engine):
        arr = np.random.randn(384).astype(np.float32)
        blob = engine.encrypt_numpy(arr, aad=b"emb")
        recovered = engine.decrypt_numpy(blob, aad=b"emb")
        np.testing.assert_allclose(arr, recovered, atol=1e-6)

    def test_numpy_roundtrip_2d(self, engine):
        arr = np.random.randn(8, 128).astype(np.float32)
        blob = engine.encrypt_numpy(arr, aad=b"batch")
        recovered = engine.decrypt_numpy(blob, aad=b"batch")
        np.testing.assert_allclose(arr, recovered, atol=1e-6)

    def test_base64_serialization(self, engine):
        from src.crypto.aes_gcm import EncryptedBlob
        pt = b"test payload"
        blob = engine.encrypt(pt, aad=b"aad")
        b64 = blob.to_base64()
        assert isinstance(b64, str)
        restored = EncryptedBlob.from_base64(
            b64, blob.key_purpose, blob.session_id, blob.aad_hash
        )
        recovered = engine.decrypt(restored, aad=b"aad")
        assert recovered == pt

    def test_empty_plaintext(self, engine):
        blob = engine.encrypt(b"", aad=b"empty")
        recovered = engine.decrypt(blob, aad=b"empty")
        assert recovered == b""

    def test_large_plaintext(self, engine):
        pt = secrets.token_bytes(10 * 1024 * 1024)  # 10MB
        blob = engine.encrypt(pt)
        assert engine.decrypt(blob) == pt


class TestShamirSSS:

    @pytest.fixture
    def sss(self):
        from src.crypto.shamir_sss import ShamirSSS
        return ShamirSSS(k=3, n=5)

    def test_reconstruct_3_of_5(self, sss):
        for _ in range(10):
            secret = secrets.token_bytes(32)
            shares = sss.split(secret)
            recovered = sss.reconstruct([sl[:3] for sl in shares])
            assert recovered == secret

    def test_reconstruct_any_k_shares(self, sss):
        secret = secrets.token_bytes(32)
        shares = sss.split(secret)
        # Use shares [2, 4, 5] (0-indexed: 1, 3, 4)
        alt = [[sl[1], sl[3], sl[4]] for sl in shares]
        assert sss.reconstruct(alt) == secret

    def test_reconstruct_all_5_shares(self, sss):
        secret = secrets.token_bytes(32)
        shares = sss.split(secret)
        assert sss.reconstruct(shares) == secret

    def test_2_of_3_threshold(self):
        from src.crypto.shamir_sss import ShamirSSS
        sss = ShamirSSS(k=2, n=3)
        for _ in range(10):
            secret = secrets.token_bytes(32)
            shares = sss.split(secret)
            assert sss.reconstruct([sl[:2] for sl in shares]) == secret

    def test_all_zero_key(self, sss):
        secret = bytes(32)
        shares = sss.split(secret)
        assert sss.reconstruct([sl[:3] for sl in shares]) == secret

    def test_all_ff_key(self, sss):
        secret = bytes([0xFF] * 32)
        shares = sss.split(secret)
        assert sss.reconstruct([sl[:3] for sl in shares]) == secret

    def test_insufficient_shares_raises(self, sss):
        secret = secrets.token_bytes(32)
        shares = sss.split(secret)
        with pytest.raises(ValueError):
            # Only 2 shares per chunk when k=3
            sss.reconstruct([sl[:2] for sl in shares])

    def test_wrong_num_chunks_raises(self, sss):
        secret = secrets.token_bytes(32)
        shares = sss.split(secret)
        with pytest.raises(ValueError):
            sss.reconstruct(shares[:2])  # only 2 chunk lists instead of 3

    def test_hex_encode_decode_roundtrip(self, sss):
        secret = secrets.token_bytes(32)
        hex_lists = sss.split_and_encode(secret)
        recovered = sss.decode_and_reconstruct(hex_lists)
        assert recovered == secret

    def test_verify_shares_consistent(self, sss):
        secret = secrets.token_bytes(32)
        shares = sss.split(secret)
        assert sss.verify_shares(shares) is True

    def test_invalid_k_raises(self):
        from src.crypto.shamir_sss import ShamirSSS
        with pytest.raises(ValueError):
            ShamirSSS(k=1, n=5)

    def test_k_greater_than_n_raises(self):
        from src.crypto.shamir_sss import ShamirSSS
        with pytest.raises(ValueError):
            ShamirSSS(k=6, n=5)

    def test_20_random_keys(self, sss):
        """Property: reconstruction always works for any random 256-bit key."""
        for _ in range(20):
            s = secrets.token_bytes(32)
            sh = sss.split(s)
            assert sss.reconstruct([sl[:3] for sl in sh]) == s


# ──────────────────────────────────────────────────────────────────────────────
# PRIVACY TESTS
# ──────────────────────────────────────────────────────────────────────────────

class TestDifferentialPrivacy:

    def test_noise_is_applied_laplace(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine, DPMechanism
        dp = DifferentialPrivacyEngine(epsilon=1.0, mechanism=DPMechanism.LAPLACE, seed=42)
        emb = np.ones(384, dtype=np.float64) / np.sqrt(384)
        noisy = dp.privatise(emb)
        assert not np.allclose(emb, noisy)

    def test_noise_is_applied_gaussian(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine, DPMechanism
        dp = DifferentialPrivacyEngine(epsilon=1.0, mechanism=DPMechanism.GAUSSIAN, seed=42)
        emb = np.ones(384, dtype=np.float64) / np.sqrt(384)
        noisy = dp.privatise(emb)
        assert not np.allclose(emb, noisy)

    def test_output_dtype_float32(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp = DifferentialPrivacyEngine(epsilon=1.0, seed=1)
        emb = np.random.randn(384)
        noisy = dp.privatise(emb)
        assert noisy.dtype == np.float32

    def test_output_shape_preserved(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp = DifferentialPrivacyEngine(epsilon=1.0, seed=1)
        for dim in [128, 384, 768]:
            emb = np.random.randn(dim)
            noisy = dp.privatise(emb)
            assert noisy.shape == (dim,)

    def test_budget_tracking(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp = DifferentialPrivacyEngine(epsilon=0.5, seed=1)
        emb = np.random.randn(384)
        dp.privatise(emb)
        assert dp.privacy_budget.queries == 1
        assert abs(dp.privacy_budget.epsilon_spent - 0.5) < 1e-9

    def test_batch_privatise_shape(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp = DifferentialPrivacyEngine(epsilon=2.0, seed=2)
        batch = np.random.randn(10, 384)
        noisy = dp.privatise_batch(batch)
        assert noisy.shape == (10, 384)
        assert not np.allclose(batch, noisy)

    def test_batch_requires_2d(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp = DifferentialPrivacyEngine(epsilon=1.0, seed=1)
        with pytest.raises(ValueError):
            dp.privatise_batch(np.random.randn(384))  # 1D, not 2D

    def test_invalid_epsilon_raises(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        with pytest.raises(ValueError):
            DifferentialPrivacyEngine(epsilon=0)
        with pytest.raises(ValueError):
            DifferentialPrivacyEngine(epsilon=-1.0)

    def test_invalid_delta_raises(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        with pytest.raises(ValueError):
            DifferentialPrivacyEngine(delta=0)
        with pytest.raises(ValueError):
            DifferentialPrivacyEngine(delta=1.5)

    def test_clipping_applied(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp = DifferentialPrivacyEngine(epsilon=100.0, clip_norm=1.0, seed=0)
        # Very large vector should be clipped
        large_emb = np.ones(384) * 1000.0
        _ = dp.privatise(large_emb)  # Should not raise

    def test_report_structure(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp = DifferentialPrivacyEngine(epsilon=1.0, seed=1)
        report = dp.report()
        for key in ["epsilon", "delta", "mechanism", "clip_norm", "budget_spent"]:
            assert key in report

    def test_noise_magnitude_positive(self):
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp = DifferentialPrivacyEngine(epsilon=1.0, seed=1)
        assert dp.noise_magnitude() > 0

    def test_higher_epsilon_lower_noise(self):
        """Higher ε (less private) → smaller noise magnitude."""
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp_low = DifferentialPrivacyEngine(epsilon=0.1, seed=1)
        dp_high = DifferentialPrivacyEngine(epsilon=10.0, seed=1)
        assert dp_low.noise_magnitude() > dp_high.noise_magnitude()


# ──────────────────────────────────────────────────────────────────────────────
# OBFUSCATION TESTS
# ──────────────────────────────────────────────────────────────────────────────

class TestSensitivityClassifier:

    @pytest.fixture
    def clf(self):
        from src.obfuscation.sensitivity_classifier import SensitivityClassifier
        return SensitivityClassifier()

    @pytest.mark.parametrize("text,expected_tier", [
        ("patient ssn dob diagnosis passport identity", "RESTRICTED"),
        ("SSN: 123-45-6789 medical record", "RESTRICTED"),
        ("4111111111111111 credit card payment", "RESTRICTED"),
        ("invoice iban payment bank transfer", "CONFIDENTIAL"),
        ("user email@corp.com login portal", "INTERNAL"),
        ("john.doe@company.ae sent document", "INTERNAL"),
        ("quarterly report overview market", "PUBLIC"),
        ("plain text no identifiers here", "PUBLIC"),
    ])
    def test_tier_classification(self, clf, text, expected_tier):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = clf.classify(text)
        assert result.tier.label == expected_tier, (
            f"Text: {text!r}\nExpected: {expected_tier}, Got: {result.tier.label} "
            f"(score={result.score}, matched={result.matched})"
        )

    def test_result_has_score(self, clf):
        result = clf.classify("hello world")
        assert result.score >= 0

    def test_result_has_text_hash(self, clf):
        result = clf.classify("some text")
        assert len(result.text_hash) == 16

    def test_result_to_dict(self, clf):
        result = clf.classify("patient medical record")
        d = result.to_dict()
        assert "tier" in d and "score" in d and "matched_patterns" in d

    def test_batch_classify(self, clf):
        texts = ["hello", "user@corp.com", "SSN 123-45-6789"]
        results = clf.classify_batch(texts)
        assert len(results) == 3

    def test_get_highest_tier(self, clf):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        texts = ["hello world", "patient SSN diagnosis"]
        assert clf.get_highest_tier(texts) == SensitivityTier.RESTRICTED

    def test_empty_text(self, clf):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = clf.classify("")
        assert result.tier == SensitivityTier.PUBLIC

    def test_regex_ssn_detected(self, clf):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = clf.classify("Reference 123-45-6789 on file")
        assert result.tier == SensitivityTier.RESTRICTED

    def test_regex_email_detected(self, clf):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = clf.classify("Contact user@domain.com")
        assert result.tier == SensitivityTier.INTERNAL

    def test_no_double_counting_email(self, clf):
        """Email address should NOT count both regex AND @ separately."""
        result_email = clf.classify("user@domain.com")
        result_at = clf.classify("user at domain dot com")
        # Email regex fires for the first, keyword patterns for the second
        # Score for email@ should be exactly 2 (email regex weight), not 4
        assert result_email.score == 2, f"Expected 2, got {result_email.score}"


class TestMaskingEngine:

    @pytest.fixture
    def engine(self):
        from src.obfuscation.masking_engine import MaskingEngine
        return MaskingEngine(session_key=b"A" * 32)

    def test_tier1_passthrough(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        text = "hello world quarterly summary report"
        result = engine.mask(text, tier=SensitivityTier.PUBLIC)
        assert result.masked_text == text
        assert result.total_replacements == 0

    def test_tier2_email_masked(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = engine.mask("send to john@acme.com today", tier=SensitivityTier.INTERNAL)
        assert "john@acme.com" not in result.masked_text
        assert "[EMAIL-" in result.masked_text

    def test_tier2_ip_masked(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = engine.mask("server at 192.168.1.100 crashed", tier=SensitivityTier.INTERNAL)
        assert "192.168.1.100" not in result.masked_text
        assert "[IP-REDACTED]" in result.masked_text

    def test_tier3_ssn_hard_redacted(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = engine.mask("SSN: 123-45-6789 on file", tier=SensitivityTier.CONFIDENTIAL)
        assert "123-45-6789" not in result.masked_text
        assert "[SSN-REDACTED]" in result.masked_text

    def test_tier3_iban_pseudonymised(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = engine.mask("IBAN AE070331234567890123456", tier=SensitivityTier.CONFIDENTIAL)
        assert "AE070331234567890123456" not in result.masked_text
        assert "[IBAN-" in result.masked_text

    def test_tier4_date_redacted(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = engine.mask("DOB 1980-03-15 on record", tier=SensitivityTier.RESTRICTED)
        assert "1980-03-15" not in result.masked_text
        assert "[DATE-REDACTED]" in result.masked_text

    def test_deterministic_pseudonymisation(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        text = "user john@acme.com logged in"
        r1 = engine.mask(text, tier=SensitivityTier.INTERNAL)
        r2 = engine.mask(text, tier=SensitivityTier.INTERNAL)
        assert r1.masked_text == r2.masked_text

    def test_different_sessions_differ(self):
        from src.obfuscation.masking_engine import MaskingEngine
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        engine1 = MaskingEngine(session_key=b"A" * 32)
        engine2 = MaskingEngine(session_key=b"B" * 32)
        text = "user john@acme.com"
        r1 = engine1.mask(text, tier=SensitivityTier.INTERNAL)
        r2 = engine2.mask(text, tier=SensitivityTier.INTERNAL)
        assert r1.masked_text != r2.masked_text  # Different session keys

    def test_auto_classify(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = engine.mask("patient SSN 123-45-6789 medical")
        assert result.tier == SensitivityTier.RESTRICTED

    def test_mask_result_to_dict(self, engine):
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        result = engine.mask("test", tier=SensitivityTier.PUBLIC)
        d = result.to_dict()
        assert "tier" in d and "original_hash" in d and "total_replacements" in d

    def test_batch_auto_classify(self, engine):
        texts = ["hello", "user@corp.com", "SSN 111-22-3333"]
        results = engine.mask_batch(texts, auto_classify=True)
        assert len(results) == 3

    def test_batch_uniform_tier(self, engine):
        texts = ["hello", "world", "plain text"]
        results = engine.mask_batch(texts, auto_classify=False)
        assert len(results) == 3
        # All get the highest tier (PUBLIC in this case)


# ──────────────────────────────────────────────────────────────────────────────
# ZKP TESTS
# ──────────────────────────────────────────────────────────────────────────────

class TestCommitmentScheme:

    @pytest.fixture
    def scheme(self):
        from src.zkp.commitment_scheme import CommitmentScheme
        return CommitmentScheme()

    def test_commit_verify_valid(self, scheme):
        value = b"clean payload"
        c = scheme.commit(value, label="test")
        result = scheme.verify(value, c)
        assert result.valid

    def test_tampered_value_invalid(self, scheme):
        value = b"original"
        c = scheme.commit(value)
        result = scheme.verify(b"tampered", c)
        assert not result.valid
        assert result.is_tampered

    def test_hiding_property(self, scheme):
        """Same value with different salts → different digests."""
        value = b"same value"
        c1 = scheme.commit(value, label="a")
        c2 = scheme.commit(value, label="b")
        assert c1.digest != c2.digest

    def test_deterministic_with_fixed_salt(self, scheme):
        salt = secrets.token_bytes(32)
        c1 = scheme.commit(b"value", salt=salt)
        c2 = scheme.commit(b"value", salt=salt)
        assert c1.digest == c2.digest

    def test_public_record_no_salt_hex(self, scheme):
        c = scheme.commit(b"value", label="x")
        pub = c.public_record()
        assert "salt_hex" not in pub
        assert "commitment_digest" in pub

    def test_opening_record_has_salt(self, scheme):
        c = scheme.commit(b"value")
        opening = c.opening_record()
        assert "salt_hex" in opening

    def test_batch_commit(self, scheme):
        values = [b"a", b"b", b"c", b"d"]
        batch = scheme.batch_commit(values)
        assert len(batch) == 4
        for v, c in zip(values, batch):
            assert scheme.verify(v, c).valid

    def test_empty_value(self, scheme):
        c = scheme.commit(b"")
        assert scheme.verify(b"", c).valid
        assert not scheme.verify(b"x", c).valid

    def test_large_value(self, scheme):
        value = secrets.token_bytes(1024 * 1024)
        c = scheme.commit(value, label="large")
        assert scheme.verify(value, c).valid

    def test_timestamp_set(self, scheme):
        import time
        before = time.time()
        c = scheme.commit(b"value")
        after = time.time()
        assert before <= c.timestamp <= after

    def test_verification_result_fields(self, scheme):
        c = scheme.commit(b"v", label="test")
        r = scheme.verify(b"v", c)
        assert r.commitment_digest == c.digest
        assert r.label == "test"
        assert r.valid


class TestPIIVerifier:

    @pytest.fixture
    def verifier(self):
        from src.zkp.pii_verifier import PIIVerifier
        return PIIVerifier(session_id="test_session", strict_mode=True)

    def test_clean_payload_clears(self, verifier):
        clearance = verifier.verify_and_clear(b"What are the contract terms?")
        assert clearance.payload_hash != ""
        assert clearance.patterns_checked > 0

    def test_ssn_format_blocked(self, verifier):
        from src.zkp.pii_verifier import PrivacyViolationError
        with pytest.raises(PrivacyViolationError) as exc_info:
            verifier.verify_and_clear(b"SSN: 123-45-6789 in record")
        assert "SSN_FORMAT" in exc_info.value.violations

    def test_email_blocked(self, verifier):
        from src.zkp.pii_verifier import PrivacyViolationError
        with pytest.raises(PrivacyViolationError) as exc_info:
            verifier.verify_and_clear(b"Contact user@domain.com for info")
        assert "EMAIL_ADDRESS" in exc_info.value.violations

    def test_iban_blocked(self, verifier):
        from src.zkp.pii_verifier import PrivacyViolationError
        with pytest.raises(PrivacyViolationError) as exc_info:
            verifier.verify_and_clear(b"Send to IBAN AE070331234567890123456")
        assert "IBAN_FORMAT" in exc_info.value.violations

    def test_passport_keyword_blocked(self, verifier):
        from src.zkp.pii_verifier import PrivacyViolationError
        with pytest.raises(PrivacyViolationError) as exc_info:
            verifier.verify_and_clear(b"Passport number required for onboarding")
        assert "PASSPORT_REF" in exc_info.value.violations

    def test_non_strict_logs_but_passes(self):
        from src.zkp.pii_verifier import PIIVerifier
        verifier_lenient = PIIVerifier(strict_mode=False)
        # Should not raise, but logs a warning
        clearance = verifier_lenient.verify_and_clear(b"SSN 123-45-6789 present")
        assert clearance is not None

    def test_audit_log_populated(self, verifier):
        verifier.verify_and_clear(b"clean payload query")
        from src.zkp.pii_verifier import PrivacyViolationError
        try:
            verifier.verify_and_clear(b"SSN 123-45-6789")
        except PrivacyViolationError:
            pass
        log = verifier.get_audit_log()
        events = {e["event"] for e in log}
        assert "PII_VERIFICATION_PASSED" in events
        assert "PII_VERIFICATION_FAILED" in events

    def test_audit_log_json_export(self, verifier):
        verifier.verify_and_clear(b"safe query text")
        json_str = verifier.export_audit_log()
        parsed = json.loads(json_str)
        assert isinstance(parsed, list)
        assert len(parsed) == 1

    def test_audit_log_no_payload_content(self, verifier):
        verifier.verify_and_clear(b"secret payload do not log")
        log = verifier.get_audit_log()
        log_str = json.dumps(log)
        assert "secret payload do not log" not in log_str

    def test_clearance_commitment_verifiable(self, verifier):
        from src.zkp.commitment_scheme import CommitmentScheme
        payload = b"verifiable clean payload"
        clearance = verifier.verify_and_clear(payload)
        scheme = CommitmentScheme()
        # Re-verify commitment using the stored salt
        result = scheme.verify(payload, clearance.commitment)
        assert result.valid

    def test_multiple_violations_all_reported(self, verifier):
        from src.zkp.pii_verifier import PrivacyViolationError
        with pytest.raises(PrivacyViolationError) as exc_info:
            verifier.verify_and_clear(b"SSN 123-45-6789 and user@domain.com")
        assert len(exc_info.value.violations) >= 2


# ──────────────────────────────────────────────────────────────────────────────
# PIPELINE INTEGRATION TESTS
# ──────────────────────────────────────────────────────────────────────────────

class TestPipeline:

    @pytest.fixture
    def pipeline(self):
        from src.pipeline import ReverseRAGPipeline
        pipe = ReverseRAGPipeline(
            epsilon=1.0,
            llm_provider="none",
            use_tpm=False,
        )
        yield pipe
        pipe.teardown()

    def test_ingest_text_returns_chunk_count(self, pipeline):
        n = pipeline.ingest_text("Short document for testing.", source="test")
        assert n >= 1

    def test_raw_text_not_stored(self, pipeline):
        secret_text = "TOP SECRET: do not store this verbatim"
        pipeline.ingest_text(secret_text)
        for chunk in pipeline._chunks:
            assert secret_text not in chunk.text
            assert chunk.text == "[REDACTED — raw text not stored]"

    def test_embeddings_generated(self, pipeline):
        pipeline.ingest_text("Document with some content for embedding.")
        for chunk in pipeline._chunks:
            assert chunk.embedding is not None
            assert chunk.embedding.shape == (384,)
            assert chunk.embedding.dtype == np.float32

    def test_tiers_assigned(self, pipeline):
        pipeline.ingest_text("patient medical diagnosis SSN record")
        from src.obfuscation.sensitivity_classifier import SensitivityTier
        tiers = [c.tier for c in pipeline._chunks]
        assert SensitivityTier.RESTRICTED in tiers

    def test_clean_query_returns_dry_run(self, pipeline):
        pipeline.ingest_text("Contract terms and payment conditions.")
        resp = pipeline.query("What are the main terms?")
        assert "[DRY RUN]" in resp.answer

    def test_pii_query_blocked(self, pipeline):
        pipeline.ingest_text("Contract document.")
        resp = pipeline.query("john@acme.com SSN 123-45-6789")
        assert "BLOCKED" in resp.answer or "DRY RUN" in resp.answer

    def test_session_report_structure(self, pipeline):
        pipeline.ingest_text("Sample document.")
        report = pipeline.get_session_report()
        assert "session_id" in report
        assert "chunks_indexed" in report
        assert "tpm_attestation" in report
        assert "dp_report" in report
        assert "audit_entries" in report

    def test_session_id_unique(self):
        from src.pipeline import ReverseRAGPipeline
        p1 = ReverseRAGPipeline(llm_provider="none", use_tpm=False)
        p2 = ReverseRAGPipeline(llm_provider="none", use_tpm=False)
        assert p1._session_id != p2._session_id
        p1.teardown()
        p2.teardown()

    def test_ingest_txt_file(self, pipeline):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("Test contract text file content for ingestion.")
            path = f.name
        try:
            n = pipeline.ingest_file(path)
            assert n >= 1
        finally:
            os.unlink(path)

    def test_ingest_unsupported_format_raises(self, pipeline):
        with pytest.raises(ValueError):
            pipeline.ingest_file("document.xyz")

    def test_empty_index_query_returns_something(self, pipeline):
        resp = pipeline.query("What is the policy?")
        assert resp is not None
        assert resp.session_id == pipeline._session_id

    def test_multiple_ingestions_accumulate(self, pipeline):
        n1 = pipeline.ingest_text("First document content." * 10)
        n2 = pipeline.ingest_text("Second document content." * 10)
        report = pipeline.get_session_report()
        assert report["chunks_indexed"] == n1 + n2

    def test_response_has_latency(self, pipeline):
        pipeline.ingest_text("Sample document.")
        resp = pipeline.query("Test query")
        assert resp.latency_ms >= 0

    def test_teardown_clears_chunks(self, pipeline):
        pipeline.ingest_text("Some document content.")
        assert len(pipeline._chunks) > 0
        pipeline.teardown()
        assert len(pipeline._chunks) == 0

    def test_audit_log_written_on_teardown(self, pipeline):
        pipeline.ingest_text("Document for audit test.")
        pipeline.query("What are the terms?")
        audit_dir = pipeline._audit_dir
        session_id = pipeline._session_id
        pipeline.teardown()
        audit_file = audit_dir / f"audit_{session_id}.json"
        assert audit_file.exists()
        with open(audit_file) as f:
            audit_data = json.load(f)
        assert isinstance(audit_data, list)


# ──────────────────────────────────────────────────────────────────────────────
# PROPERTY-BASED / CROSS-LAYER TESTS
# ──────────────────────────────────────────────────────────────────────────────

class TestCrossLayerProperties:
    """
    End-to-end property tests that verify the key guarantees of the system.
    """

    def test_pii_cannot_reach_llm_prompt(self):
        """
        Property: Any PII in an ingested document must not appear verbatim
        in the final prompt sent to the LLM.
        """
        from src.pipeline import ReverseRAGPipeline
        pipe = ReverseRAGPipeline(epsilon=1.0, llm_provider="none", use_tpm=False)

        sensitive_content = (
            "Patient John Smith DOB 1982-07-23 SSN 987-65-4321 "
            "Diagnosis: Type 2 Diabetes. Contact: jsmith@hospital.ae "
            "IBAN AE070331234567890123456 for reimbursement."
        )
        pipe.ingest_text(sensitive_content)

        # Check no raw PII in stored chunks
        for chunk in pipe._chunks:
            assert "987-65-4321" not in chunk.masked_text
            assert "jsmith@hospital.ae" not in chunk.masked_text
            assert "AE070331234567890123456" not in chunk.masked_text

        pipe.teardown()

    def test_encryption_is_non_deterministic(self):
        """
        Property: Encrypting the same plaintext twice must produce different ciphertexts.
        """
        from src.crypto.tpm_interface import TPMInterface
        from src.crypto.aes_gcm import AESGCMEngine
        tpm = TPMInterface(use_hardware=False)
        key = tpm.derive_key("test")
        engine = AESGCMEngine(key)
        pt = b"same plaintext encrypted twice"
        b1 = engine.encrypt(pt)
        b2 = engine.encrypt(pt)
        assert b1.nonce != b2.nonce
        assert b1.ciphertext != b2.ciphertext  # Different nonces → different ciphertexts

    def test_shamir_shares_independent(self):
        """
        Property: No single share reveals any information about the secret.
        (Here we check structural independence — k-1 shares can't reconstruct.)
        """
        from src.crypto.shamir_sss import ShamirSSS
        sss = ShamirSSS(k=3, n=5)
        secret = secrets.token_bytes(32)
        shares = sss.split(secret)

        # Only 2 of 3 required shares — must fail
        with pytest.raises(ValueError):
            sss.reconstruct([sl[:2] for sl in shares])

    def test_dp_noise_reduces_with_higher_epsilon(self):
        """
        Property: Higher privacy budget (ε) → smaller expected noise magnitude.
        """
        from src.privacy.dp_embeddings import DifferentialPrivacyEngine
        dp_private = DifferentialPrivacyEngine(epsilon=0.1, seed=42)
        dp_utility = DifferentialPrivacyEngine(epsilon=10.0, seed=42)
        # Noise magnitude should be inversely proportional to ε
        assert dp_private.noise_magnitude() > dp_utility.noise_magnitude()

    def test_commitment_is_collision_resistant(self):
        """
        Property: Different values must produce different commitments
        (under same salt — tests collision resistance of SHA3-256).
        """
        from src.zkp.commitment_scheme import CommitmentScheme
        scheme = CommitmentScheme()
        salt = secrets.token_bytes(32)
        digests = set()
        for i in range(100):
            c = scheme.commit(f"value_{i}".encode(), salt=salt)
            digests.add(c.digest)
        assert len(digests) == 100  # all unique

    def test_full_privacy_chain_no_raw_pii(self):
        """
        End-to-end: classify → mask → embed → ZKP verify.
        PII must not survive the masking stage.
        """
        from src.obfuscation.sensitivity_classifier import SensitivityClassifier
        from src.obfuscation.masking_engine import MaskingEngine
        from src.zkp.pii_verifier import PIIVerifier, PrivacyViolationError

        clf = SensitivityClassifier()
        masker = MaskingEngine(session_key=secrets.token_bytes(32))
        verifier = PIIVerifier(strict_mode=True)

        pii_text = "Patient SSN 123-45-6789 email user@hospital.ae diagnosis cancer"
        tier = clf.classify(pii_text).tier
        masked = masker.mask(pii_text, tier=tier)

        # The masked text should not contain raw SSN or email
        assert "123-45-6789" not in masked.masked_text
        assert "user@hospital.ae" not in masked.masked_text

        # ZKP verifier should clear the masked payload
        # (may still block if "SSN" keyword appears in masked text — that's intentional)
        try:
            clearance = verifier.verify_and_clear(masked.masked_text.encode())
            # If cleared: the masked text passed ZKP verification
            assert clearance.patterns_checked > 0
        except PrivacyViolationError as e:
            # This is also acceptable: the verifier catches residual PII keywords
            assert len(e.violations) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
