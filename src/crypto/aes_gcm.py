"""
src/crypto/aes_gcm.py
======================
AES-256-GCM authenticated encryption for embeddings and documents.

Status: built and tested as a module. The pipeline does not encrypt anything
with it yet.

Design Principles
-----------------
1. Every encryption call uses a fresh random 96-bit nonce
2. Additional Authenticated Data (AAD) binds ciphertext to its context
   (prevents ciphertext from being transplanted to a different record)
3. The 128-bit GCM authentication tag is verified *before* any decryption
4. Keys are accepted as KeyMaterial from the TPM interface — never raw strings

Ciphertext Format (serialised)
-------------------------------
  [nonce: 12 bytes][ciphertext: N bytes][tag: 16 bytes]
  Total overhead: 28 bytes per encryption
"""

from __future__ import annotations

import base64
import json
import logging
import os
import struct
from dataclasses import dataclass
from typing import Optional, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .tpm_interface import KeyMaterial

logger = logging.getLogger(__name__)

# ── Constants ────────────────────────────────────────────────────────────────

NONCE_SIZE = 12   # 96-bit nonce (GCM recommended)
TAG_SIZE = 16     # 128-bit authentication tag


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class EncryptedBlob:
    """
    Self-describing encrypted container.

    Attributes
    ----------
    nonce       : 12-byte GCM nonce (unique per encryption)
    ciphertext  : Encrypted payload bytes
    aad_hash    : SHA-256 hash of AAD for audit (not secret)
    key_purpose : Purpose label of the key used (for key rotation tracking)
    session_id  : Key derivation session (from KeyMaterial)
    """
    nonce: bytes
    ciphertext: bytes
    aad_hash: bytes
    key_purpose: str
    session_id: str

    def to_bytes(self) -> bytes:
        """
        Serialise to compact binary format.
        Layout: [nonce:12][ciphertext:N]
        Metadata stored separately for efficiency in vector store contexts.
        """
        return self.nonce + self.ciphertext

    @classmethod
    def from_bytes(
        cls,
        raw: bytes,
        key_purpose: str,
        session_id: str,
        aad_hash: Optional[bytes] = None,
    ) -> "EncryptedBlob":
        """Deserialise from binary format produced by to_bytes()."""
        if len(raw) < NONCE_SIZE + TAG_SIZE:
            raise ValueError(
                f"Ciphertext too short: {len(raw)} bytes "
                f"(minimum {NONCE_SIZE + TAG_SIZE})"
            )
        return cls(
            nonce=raw[:NONCE_SIZE],
            ciphertext=raw[NONCE_SIZE:],
            aad_hash=aad_hash or b"",
            key_purpose=key_purpose,
            session_id=session_id,
        )

    def to_base64(self) -> str:
        """Encode for storage in JSON / database fields."""
        return base64.b64encode(self.to_bytes()).decode("ascii")

    @classmethod
    def from_base64(
        cls,
        b64: str,
        key_purpose: str,
        session_id: str,
        aad_hash: Optional[bytes] = None,
    ) -> "EncryptedBlob":
        raw = base64.b64decode(b64)
        return cls.from_bytes(raw, key_purpose, session_id, aad_hash)


# ── Engine ────────────────────────────────────────────────────────────────────

class AESGCMEngine:
    """
    AES-256-GCM encryption engine bound to a KeyMaterial instance.

    Usage
    -----
    >>> tpm = TPMInterface()
    >>> key_mat = tpm.derive_key("embedding_encryption")
    >>> engine = AESGCMEngine(key_mat)
    >>> blob = engine.encrypt(b"sensitive embedding bytes", aad=b"doc:invoice_001")
    >>> plaintext = engine.decrypt(blob, aad=b"doc:invoice_001")
    """

    def __init__(self, key_material: KeyMaterial) -> None:
        """
        Bind engine to a specific derived key.

        Parameters
        ----------
        key_material : KeyMaterial from TPMInterface.derive_key()
        """
        if len(key_material.key) != 32:
            raise ValueError(
                f"AES-256 requires exactly 32-byte key, got {len(key_material.key)}"
            )
        self._aesgcm = AESGCM(key_material.key)
        self._key_purpose = key_material.purpose
        self._session_id = key_material.session_id
        self._hardware = key_material.hardware

        logger.debug(
            f"AESGCMEngine: Initialised for purpose={self._key_purpose!r} "
            f"({'HW' if self._hardware else 'SW'} key)"
        )

    # ── Core Operations ──────────────────────────────────────────────────────

    def encrypt(
        self,
        plaintext: bytes,
        aad: Optional[bytes] = None,
    ) -> EncryptedBlob:
        """
        Encrypt plaintext with AES-256-GCM.

        The GCM authentication tag is appended to the ciphertext by cryptography lib.
        Decryption will fail if AAD does not match exactly.

        Parameters
        ----------
        plaintext : Raw bytes to encrypt
        aad       : Additional authenticated data (e.g. record ID, tier label)
                    Not encrypted but authenticated — binds ciphertext to context

        Returns
        -------
        EncryptedBlob with nonce, ciphertext (includes 16-byte tag), metadata
        """
        nonce = os.urandom(NONCE_SIZE)
        effective_aad = aad or b""

        ciphertext = self._aesgcm.encrypt(nonce, plaintext, effective_aad)

        # Compute AAD hash for audit (reveals nothing about the AAD content)
        import hashlib
        aad_hash = hashlib.sha256(effective_aad).digest()

        blob = EncryptedBlob(
            nonce=nonce,
            ciphertext=ciphertext,
            aad_hash=aad_hash,
            key_purpose=self._key_purpose,
            session_id=self._session_id,
        )

        logger.debug(
            f"AESGCMEngine: Encrypted {len(plaintext)} bytes → "
            f"{len(ciphertext)} bytes ciphertext"
        )
        return blob

    def decrypt(
        self,
        blob: EncryptedBlob,
        aad: Optional[bytes] = None,
    ) -> bytes:
        """
        Decrypt and authenticate an EncryptedBlob.

        Raises cryptography.exceptions.InvalidTag if authentication fails.
        This will occur if the ciphertext, nonce, or AAD have been tampered with.

        Parameters
        ----------
        blob : EncryptedBlob produced by encrypt()
        aad  : Must match exactly what was passed to encrypt()

        Returns
        -------
        Decrypted plaintext bytes
        """
        effective_aad = aad or b""
        try:
            plaintext = self._aesgcm.decrypt(blob.nonce, blob.ciphertext, effective_aad)
            logger.debug(
                f"AESGCMEngine: Decrypted {len(blob.ciphertext)} bytes → "
                f"{len(plaintext)} bytes plaintext"
            )
            return plaintext
        except InvalidTag as exc:
            logger.error(
                "AESGCMEngine: Authentication FAILED — ciphertext, nonce, or AAD "
                "has been tampered with or key mismatch"
            )
            raise

    # ── Convenience Methods ──────────────────────────────────────────────────

    def encrypt_json(self, data: dict, aad: Optional[bytes] = None) -> EncryptedBlob:
        """Serialize dict to JSON then encrypt."""
        plaintext = json.dumps(data, separators=(",", ":")).encode("utf-8")
        return self.encrypt(plaintext, aad=aad)

    def decrypt_json(self, blob: EncryptedBlob, aad: Optional[bytes] = None) -> dict:
        """Decrypt and deserialize JSON."""
        plaintext = self.decrypt(blob, aad=aad)
        return json.loads(plaintext.decode("utf-8"))

    def encrypt_numpy(
        self,
        array,  # np.ndarray
        aad: Optional[bytes] = None,
    ) -> EncryptedBlob:
        """
        Encrypt a numpy array (e.g. an embedding vector).
        Uses float32 wire format for consistent size across platforms.
        """
        import numpy as np
        arr_f32 = array.astype(np.float32)
        # Prepend shape header for reconstruction
        shape_header = struct.pack(f">{len(arr_f32.shape)}I", *arr_f32.shape)
        ndim_header = struct.pack(">H", len(arr_f32.shape))
        plaintext = ndim_header + shape_header + arr_f32.tobytes()
        return self.encrypt(plaintext, aad=aad)

    def decrypt_numpy(self, blob: EncryptedBlob, aad: Optional[bytes] = None):
        """Decrypt and reconstruct a numpy array."""
        import numpy as np
        plaintext = self.decrypt(blob, aad=aad)
        ndim = struct.unpack(">H", plaintext[:2])[0]
        shape = struct.unpack(f">{ndim}I", plaintext[2:2 + ndim * 4])
        data = plaintext[2 + ndim * 4:]
        return np.frombuffer(data, dtype=np.float32).reshape(shape)
