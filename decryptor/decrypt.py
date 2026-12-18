"""
Simplocker(org.simplelocker) 계열 샘플이 암호화한 .enc 파일 복구 도구

정적 분석으로 확인한 암호화 방식
  - 키   : SHA-256("jndlasf074hr")  -> 32바이트 AES-256 키
  - IV   : 16바이트 0 (고정)
  - 모드 : AES/CBC/PKCS7Padding
  - 파일 : 원본 경로 + ".enc"  (원본은 삭제됨)

키 재료와 IV가 코드에 하드코딩되어 있어 피해자별 키가 없으므로
같은 값으로 모든 .enc 파일을 복호화할 수 있다.

사용법
  python decrypt.py <파일 또는 폴더> [--remove-enc] [--dry-run]

기본 동작은 복호화 결과만 새로 만들고 .enc 파일은 남겨 둔다.
"""

import argparse
import hashlib
import sys
from pathlib import Path

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY_MATERIAL = "jndlasf074hr"
KEY = hashlib.sha256(KEY_MATERIAL.encode("utf-8")).digest()  # 32 bytes
IV = bytes(16)
ENC_SUFFIX = ".enc"


def decrypt_bytes(data: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(KEY), modes.CBC(IV)).decryptor()
    padded = decryptor.update(data) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def decrypt_file(enc_path: Path, remove_enc: bool = False, dry_run: bool = False) -> Path:
    out_path = enc_path.with_suffix("")  # "photo.jpg.enc" -> "photo.jpg"
    if out_path.exists():
        raise FileExistsError(f"이미 존재해서 건너뜀: {out_path}")
    plain = decrypt_bytes(enc_path.read_bytes())
    if dry_run:
        return out_path
    out_path.write_bytes(plain)
    if remove_enc:
        enc_path.unlink()
    return out_path


def iter_targets(root: Path):
    if root.is_file():
        if root.name.endswith(ENC_SUFFIX):
            yield root
        return
    yield from (p for p in root.rglob(f"*{ENC_SUFFIX}") if p.is_file())


def main() -> int:
    parser = argparse.ArgumentParser(description="Simplocker .enc 파일 복구")
    parser.add_argument("target", type=Path, help=".enc 파일 또는 폴더")
    parser.add_argument("--remove-enc", action="store_true", help="복구에 성공한 .enc 파일 삭제")
    parser.add_argument("--dry-run", action="store_true", help="파일을 쓰지 않고 복호화만 시험")
    args = parser.parse_args()

    if not args.target.exists():
        print(f"경로가 없습니다: {args.target}", file=sys.stderr)
        return 2

    ok = fail = 0
    for enc in iter_targets(args.target):
        try:
            out = decrypt_file(enc, args.remove_enc, args.dry_run)
            ok += 1
            print(f"[OK]   {enc} -> {out}")
        except Exception as exc:  # 잘못된 패딩 = 다른 키로 암호화된 파일
            fail += 1
            print(f"[FAIL] {enc}: {exc}", file=sys.stderr)

    print(f"\n복구 {ok}개 / 실패 {fail}개")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
