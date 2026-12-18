"""
복구 도구 검증용 테스트

실제 악성 샘플을 실행하지 않고, 분석으로 확인한 것과 같은 방식
(SHA-256 키 재료, 0 IV, AES/CBC/PKCS7)으로 직접 만든 테스트 파일을
암호화한 뒤 decrypt.py가 원본과 똑같이 복구하는지 확인한다.

실행: python -m pytest tests/
"""

import sys
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "decryptor"))
import decrypt  # noqa: E402


def encrypt_like_sample(data: bytes) -> bytes:
    """샘플의 a.a() 메서드와 같은 방식으로 암호화 (테스트 데이터 생성용)."""
    padder = padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(algorithms.AES(decrypt.KEY), modes.CBC(decrypt.IV)).encryptor()
    return enc.update(padded) + enc.finalize()


def test_key_is_sha256_of_key_material():
    import hashlib
    assert decrypt.KEY == hashlib.sha256(b"jndlasf074hr").digest()
    assert len(decrypt.KEY) == 32
    assert decrypt.IV == b"\x00" * 16


def test_roundtrip_folder(tmp_path: Path):
    originals = {
        "doc/report.txt": "테스트 문서입니다.\n".encode("utf-8") * 50,
        "img/photo.jpg": bytes(range(256)) * 10,
        "empty.pdf": b"",
    }
    for rel, data in originals.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        Path(str(p) + ".enc").write_bytes(encrypt_like_sample(data))

    for enc in decrypt.iter_targets(tmp_path):
        decrypt.decrypt_file(enc, remove_enc=True)

    for rel, data in originals.items():
        assert (tmp_path / rel).read_bytes() == data
        assert not Path(str(tmp_path / rel) + ".enc").exists()


def test_does_not_overwrite_existing(tmp_path: Path):
    (tmp_path / "a.txt").write_bytes(b"keep me")
    (tmp_path / "a.txt.enc").write_bytes(encrypt_like_sample(b"other"))
    try:
        decrypt.decrypt_file(tmp_path / "a.txt.enc")
        assert False, "덮어쓰면 안 됨"
    except FileExistsError:
        pass
    assert (tmp_path / "a.txt").read_bytes() == b"keep me"
