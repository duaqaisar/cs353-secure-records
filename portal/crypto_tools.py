"""Backups (symmetric, Lab 04) and manifest signatures (asymmetric, Lab 05).

- Backups use Fernet (AES-128-CBC + HMAC-SHA256). A wrong key or a changed byte
  raises InvalidToken, so a damaged backup is never silently restored.
- Manifest signing uses Ed25519. A changed manifest or signature makes verification
  return False. Private keys must never be committed; keep them outside the repo.
"""

from __future__ import annotations

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

# ---------- symmetric backups ----------


def generate_fernet_key(key_file: Path) -> None:
    if key_file.exists():
        raise FileExistsError(f"{key_file} exists; refusing to overwrite a key")
    key_file.write_bytes(Fernet.generate_key())


def encrypt_backup(src: Path, dst: Path, key_file: Path) -> None:
    token = Fernet(key_file.read_bytes().strip()).encrypt(src.read_bytes())
    dst.write_bytes(token)


def restore_backup(src_enc: Path, dst: Path, key_file: Path) -> None:
    """Raises cryptography.fernet.InvalidToken if the key is wrong or the file was changed."""
    data = Fernet(key_file.read_bytes().strip()).decrypt(src_enc.read_bytes())
    dst.write_bytes(data)


# ---------- asymmetric signatures ----------


def generate_signing_keypair(private_path: Path, public_path: Path) -> None:
    if private_path.exists():
        raise FileExistsError(f"{private_path} exists; refusing to overwrite a key")
    key = Ed25519PrivateKey.generate()
    private_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )


def sign_file(private_path: Path, target: Path, sig_path: Path) -> None:
    key = serialization.load_pem_private_key(private_path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("expected an Ed25519 private key")
    sig_path.write_bytes(key.sign(target.read_bytes()))


def verify_signature(public_path: Path, target: Path, sig_path: Path) -> bool:
    """True only if the signature matches the current bytes of target."""
    key = serialization.load_pem_public_key(public_path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("expected an Ed25519 public key")
    try:
        key.verify(sig_path.read_bytes(), target.read_bytes())
    except InvalidSignature:
        return False
    return True
