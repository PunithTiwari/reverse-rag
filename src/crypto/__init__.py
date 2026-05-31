"""Cryptographic primitives: TPM, AES-GCM, Shamir SSS."""
from .tpm_interface import TPMInterface, KeyMaterial
from .aes_gcm import AESGCMEngine, EncryptedBlob
from .shamir_sss import ShamirSSS, SecretShare

__all__ = [
    "TPMInterface", "KeyMaterial",
    "AESGCMEngine", "EncryptedBlob",
    "ShamirSSS", "SecretShare",
]
