"""
src/crypto/tpm_interface.py
============================
Master Root Key (MRK) generation and key derivation, with optional TPM entropy.

Architecture Decision
---------------------
The TPM is used only as a source of random bytes (tpm2_getrandom).
The MRK is then derived in software, and purpose-specific keys are
derived from it via HKDF-SHA256.

This means:
  - The MRK is held in process memory, with or without a TPM
  - Derived keys are ephemeral per-session
  - There is no key sealing and no hardware attestation

Planned: seal the MRK inside the TPM so that it never appears in memory.

TPM Support Matrix
------------------
  Linux + tpm2-tools installed : Random bytes from the TPM via the CLI
  Any platform (fallback)      : OS CSPRNG key in memory (with warning)
"""

from __future__ import annotations

import hashlib
import logging
import os
import secrets
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

logger = logging.getLogger(__name__)

# ── Constants ────────────────────────────────────────────────────────────────

MRK_SIZE_BYTES = 32          # 256-bit root key
DERIVED_KEY_SIZE = 32        # 256-bit derived keys
TPM_NV_INDEX = "0x1500001"   # Reserved for planned MRK persistence, not used yet


# ── Data Models ──────────────────────────────────────────────────────────────

@dataclass
class KeyMaterial:
    """
    Container for derived key material.

    Attributes
    ----------
    key         : Raw 256-bit key bytes
    purpose     : Human-readable purpose label (e.g. 'embedding_encryption')
    hardware    : True if the root key used TPM random bytes, False for software
    session_id  : Unique session identifier for audit logging
    """
    key: bytes
    purpose: str
    hardware: bool
    session_id: str = field(default_factory=lambda: secrets.token_hex(16))

    def __repr__(self) -> str:
        # Never expose raw key material in repr
        return (
            f"KeyMaterial(purpose={self.purpose!r}, "
            f"hardware={self.hardware}, session_id={self.session_id!r}, "
            f"key=<{len(self.key)*8}-bit {'TPM' if self.hardware else 'SW'}>)"
        )


# ── TPM Availability Check ────────────────────────────────────────────────────

def _tpm2_tools_available() -> bool:
    """Return True if tpm2-tools CLI is available on PATH."""
    try:
        result = subprocess.run(
            ["tpm2_getrandom", "--help"],
            capture_output=True, timeout=3
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def _tpm2_pytss_available() -> bool:
    """Return True if tpm2-pytss Python bindings are installed."""
    try:
        import tpm2_pytss  # noqa: F401
        return True
    except ImportError:
        return False


# ── TPM Interface ─────────────────────────────────────────────────────────────

class TPMInterface:
    """
    Session key management, using TPM 2.0 random bytes when available.

    Usage
    -----
    >>> tpm = TPMInterface()
    >>> key_mat = tpm.derive_key(purpose="embedding_encryption")
    >>> print(key_mat)
    KeyMaterial(purpose='embedding_encryption', hardware=True, ...)
    """

    def __init__(self, use_hardware: Optional[bool] = None) -> None:
        """
        Initialise TPM interface.

        Parameters
        ----------
        use_hardware : Force hardware mode (True), software mode (False),
                       or auto-detect (None, default).
        """
        if use_hardware is None:
            self._hardware = _tpm2_tools_available() or _tpm2_pytss_available()
        else:
            self._hardware = use_hardware

        if self._hardware:
            logger.info("TPMInterface: TPM tools detected — using TPM random bytes for the MRK")
        else:
            logger.warning(
                "TPMInterface: No TPM hardware found — using software CSPRNG fallback. "
                "Keys are NOT hardware-attested. Do not use in production without TPM."
            )

        self._mrk: Optional[bytes] = None
        self._initialised = False

    # ── Initialisation ──────────────────────────────────────────────────────

    def initialise(self) -> None:
        """
        Generate or load the Master Root Key.

        With TPM tools: takes 256 random bits from the TPM, derives the MRK in memory.
        On software fallback: generates 256-bit random key in memory.
        """
        if self._initialised:
            logger.debug("TPMInterface: Already initialised, skipping")
            return

        if self._hardware:
            self._mrk = self._hardware_generate_mrk()
        else:
            self._mrk = self._software_generate_mrk()

        self._initialised = True
        logger.info(
            "TPMInterface: MRK initialised "
            f"({'hardware' if self._hardware else 'software'} mode)"
        )

    def _hardware_generate_mrk(self) -> bytes:
        """
        Generate MRK entropy from TPM hardware random number generator.

        Uses tpm2_getrandom to get hardware entropy, then derives the
        session's key using HKDF with a machine-bound salt.
        """
        try:
            # Get 32 bytes of hardware entropy
            with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
                tmp_path = f.name

            subprocess.run(
                ["tpm2_getrandom", "--output", tmp_path, "32"],
                check=True, capture_output=True, timeout=10
            )

            with open(tmp_path, "rb") as f:
                hw_entropy = f.read()

            os.unlink(tmp_path)

            if len(hw_entropy) != 32:
                raise ValueError(f"Expected 32 bytes from TPM, got {len(hw_entropy)}")

            # Derive session key: hardware entropy + machine-bound salt
            machine_salt = self._get_machine_bound_salt()
            mrk = HKDF(
                algorithm=hashes.SHA256(),
                length=MRK_SIZE_BYTES,
                salt=machine_salt,
                info=b"reverse-rag-mrk-v1",
            ).derive(hw_entropy)

            logger.info("TPMInterface: Hardware MRK generated successfully")
            return mrk

        except Exception as exc:
            logger.error(f"TPMInterface: Hardware MRK generation failed: {exc}")
            logger.warning("TPMInterface: Falling back to software MRK")
            self._hardware = False
            return self._software_generate_mrk()

    def _software_generate_mrk(self) -> bytes:
        """
        Generate a software MRK using OS CSPRNG.

        This is cryptographically secure but NOT hardware-attested.
        The key exists in process memory — suitable for development/testing only.
        """
        raw = secrets.token_bytes(MRK_SIZE_BYTES)
        salt = self._get_machine_bound_salt()
        mrk = HKDF(
            algorithm=hashes.SHA256(),
            length=MRK_SIZE_BYTES,
            salt=salt,
            info=b"reverse-rag-mrk-software-v1",
        ).derive(raw)
        logger.warning(
            "TPMInterface: Software MRK in memory — hardware TPM strongly recommended "
            "for production workloads"
        )
        return mrk

    def _get_machine_bound_salt(self) -> bytes:
        """
        Derive a machine-bound salt from stable system identifiers.
        This binds derived keys to the specific machine without storing secrets.
        """
        identifiers: list[str] = []

        # Try machine-id (Linux)
        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
            if Path(path).exists():
                identifiers.append(Path(path).read_text().strip())
                break

        # Fallback: hostname
        import socket
        identifiers.append(socket.gethostname())

        # Fallback: fixed namespace
        identifiers.append("reverse-rag-machine-salt-v1")

        combined = "|".join(identifiers).encode()
        return hashlib.sha256(combined).digest()

    # ── Key Derivation ──────────────────────────────────────────────────────

    def derive_key(self, purpose: str, context: Optional[bytes] = None) -> KeyMaterial:
        """
        Derive a purpose-specific 256-bit key from the MRK using HKDF.

        Each purpose produces a cryptographically independent key.
        The same purpose + context always produces the same key for the same MRK.

        Parameters
        ----------
        purpose : String label (e.g. 'embedding_encryption', 'audit_mac')
        context : Optional additional context bytes for domain separation

        Returns
        -------
        KeyMaterial with the derived key and metadata
        """
        if not self._initialised:
            self.initialise()

        assert self._mrk is not None, "MRK not initialised"

        info = purpose.encode("utf-8")
        if context:
            info = info + b"|" + context

        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=DERIVED_KEY_SIZE,
            salt=None,  # HKDF uses MRK as IKM, no additional salt
            info=info,
        ).derive(self._mrk)

        logger.debug(f"TPMInterface: Derived key for purpose={purpose!r}")

        return KeyMaterial(
            key=derived,
            purpose=purpose,
            hardware=self._hardware,
        )

    # ── Attestation ─────────────────────────────────────────────────────────

    def get_attestation_report(self) -> dict:
        """
        Return a dictionary describing the key management configuration.
        This is a status report, not a TPM attestation quote.
        Safe to log; contains no secret material.
        """
        return {
            "hardware_tpm": self._hardware,
            "mrk_size_bits": MRK_SIZE_BYTES * 8,
            "initialised": self._initialised,
            "tpm2_tools_available": _tpm2_tools_available(),
            "tpm2_pytss_available": _tpm2_pytss_available(),
            "warning": (
                None if self._hardware
                else "Software fallback active — not suitable for production"
            ),
        }

    def wipe(self) -> None:
        """
        Drop the reference to the in-memory MRK.
        Python may keep the old bytes in memory until they are reused.
        Call at end of session.
        """
        if self._mrk is not None:
            # Rebinds the name. The original bytes object is not overwritten.
            self._mrk = bytes(len(self._mrk))
            self._mrk = None
        self._initialised = False
        logger.info("TPMInterface: MRK wiped from memory")
