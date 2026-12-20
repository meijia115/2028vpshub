#!/usr/bin/env python3
"""VPS Hub Ed25519 密钥生成、签名与验签工具（纯标准库 + OpenSSL 3）。

格式约定（与 Go 标准库 `crypto/ed25519` 100% 字节级兼容）：
- 公钥文件（如 `keys/ed25519_public.key`）：单行标准 Base64，解码后固定 32 字节原始公钥。
- 签名文件（如 `deps-manifest.sig`）：单行标准 Base64，解码后固定 64 字节原始签名。
- 私钥环境变量 `ED25519_PRIVATE_KEY`（或 `--private-key-file`）：
  单行标准 Base64，解码后支持以下两种格式：
  1. 32 字节原始 seed（推荐，对应 Go `ed25519.NewKeyFromSeed(seed)`）
  2. 64 字节 Go 私钥（`seed[0:32] || pub[32:64]`，会校验前后一致性）

安全原则：
- 私钥仅通过环境变量或本地受限文件传入，绝不出现在命令行参数或日志中。
- 临时 DER 文件置于独立临时目录并设为 0600 权限，使用完毕立即销毁。
- 写文件采用同目录临时文件 + 原子替换。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import os
import subprocess
import sys
import tempfile
from pathlib import Path

# RFC 8410 Ed25519 DER 固定前缀
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")

RAW_PUB_LEN = 32
RAW_SEED_LEN = 32
RAW_PRIV64_LEN = 64
RAW_SIG_LEN = 64


def _run_openssl(args: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[bytes]:
    cmd = ["openssl", *args]
    try:
        return subprocess.run(
            cmd,
            check=False,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("未找到 openssl 命令，请确认系统已安装 OpenSSL 3。") from exc


def _write_atomic_text(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _decode_b64_strict(raw_text: str, label: str) -> bytes:
    cleaned = "".join(raw_text.strip().split())
    if not cleaned:
        raise ValueError(f"{label} 内容为空。")
    if any(ch in cleaned for ch in ("-----BEGIN", "-----END")):
        raise ValueError(f"{label} 必须是单行标准 Base64 原始字节，不支持 PEM 包装。")
    try:
        return base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label} 不是合法的标准 Base64 字符串：{exc}") from exc


def _encode_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii") + "\n"


def _seed_to_pkcs8_der(seed: bytes) -> bytes:
    if len(seed) != RAW_SEED_LEN:
        raise ValueError(f"Ed25519 私钥 seed 长度必须为 {RAW_SEED_LEN} 字节，实际 {len(seed)} 字节。")
    return ED25519_PKCS8_PREFIX + seed


def _pub_to_spki_der(pub: bytes) -> bytes:
    if len(pub) != RAW_PUB_LEN:
        raise ValueError(f"Ed25519 公钥长度必须为 {RAW_PUB_LEN} 字节，实际 {len(pub)} 字节。")
    return ED25519_SPKI_PREFIX + pub


def _extract_pub_from_spki_der(spki_der: bytes) -> bytes:
    if len(spki_der) != len(ED25519_SPKI_PREFIX) + RAW_PUB_LEN or not spki_der.startswith(ED25519_SPKI_PREFIX):
        raise ValueError("解析 Ed25519 公钥 DER 失败，前缀或长度不匹配。")
    return spki_der[len(ED25519_SPKI_PREFIX) :]


def _extract_seed_from_pkcs8_der(pkcs8_der: bytes) -> bytes:
    if len(pkcs8_der) != len(ED25519_PKCS8_PREFIX) + RAW_SEED_LEN or not pkcs8_der.startswith(ED25519_PKCS8_PREFIX):
        raise ValueError("解析 Ed25519 私钥 DER 失败，前缀或长度不匹配。")
    return pkcs8_der[len(ED25519_PKCS8_PREFIX) :]


def _derive_pub_from_seed(seed: bytes, tmpdir: Path) -> bytes:
    priv_der = tmpdir / "derive_priv.der"
    priv_der.write_bytes(_seed_to_pkcs8_der(seed))
    os.chmod(priv_der, 0o600)
    res = _run_openssl(["pkey", "-in", str(priv_der), "-inform", "DER", "-pubout", "-outform", "DER"], capture=True)
    if res.returncode != 0:
        raise RuntimeError(f"从私钥推导公钥失败：{res.stderr.decode('utf-8', errors='replace').strip()}")
    return _extract_pub_from_spki_der(res.stdout)


def _load_private_seed(raw_text: str, tmpdir: Path) -> bytes:
    raw = _decode_b64_strict(raw_text, "ED25519_PRIVATE_KEY")
    if len(raw) == RAW_SEED_LEN:
        return raw
    if len(raw) == RAW_PRIV64_LEN:
        seed = raw[:RAW_SEED_LEN]
        embedded_pub = raw[RAW_SEED_LEN:]
        derived_pub = _derive_pub_from_seed(seed, tmpdir)
        if derived_pub != embedded_pub:
            raise ValueError("64 字节私钥中的公钥部分与前 32 字节 seed 推导结果不一致。")
        return seed
    raise ValueError(
        f"ED25519_PRIVATE_KEY 解码后长度必须为 {RAW_SEED_LEN}（seed）或 {RAW_PRIV64_LEN}（seed||pub）字节，"
        f"实际 {len(raw)} 字节。"
    )


def _load_public_key(path: Path) -> bytes:
    if not path.is_file():
        raise FileNotFoundError(
            f"未找到 Ed25519 公钥文件：{path}。请先本地运行 `python3 scripts/ci/ed25519_tool.py keygen` "
            "生成密钥对，将公钥写入该文件，将私钥填入 GitHub Secret `ED25519_PRIVATE_KEY`。"
        )
    raw = _decode_b64_strict(path.read_text(encoding="utf-8"), f"公钥文件 {path}")
    if len(raw) != RAW_PUB_LEN:
        raise ValueError(f"公钥解码后长度必须为 {RAW_PUB_LEN} 字节，实际 {len(raw)} 字节。")
    return raw


def cmd_keygen(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory(prefix="vpshub_ed25519_") as tmp:
        tmpdir = Path(tmp)
        priv_der = tmpdir / "priv.der"
        res = _run_openssl(["genpkey", "-algorithm", "ED25519", "-outform", "DER", "-out", str(priv_der)])
        if res.returncode != 0:
            raise RuntimeError(f"生成 Ed25519 私钥失败：{res.stderr.decode('utf-8', errors='replace').strip()}")
        os.chmod(priv_der, 0o600)
        seed = _extract_seed_from_pkcs8_der(priv_der.read_bytes())
        pub = _derive_pub_from_seed(seed, tmpdir)

    priv_bytes = seed if args.priv_format == "seed32" else seed + pub
    pub_b64 = _encode_b64(pub)
    priv_b64 = _encode_b64(priv_bytes)

    if args.pub_out:
        pub_path = Path(args.pub_out)
        _write_atomic_text(pub_path, pub_b64, mode=0o644)
        print(f"公钥已写入（可提交至仓库）：{pub_path}")
    else:
        print("=== ED25519_PUBLIC_KEY（32 字节 raw Base64，写入 keys/ed25519_public.key）===")
        print(pub_b64, end="")

    if args.priv_out:
        priv_path = Path(args.priv_out)
        _write_atomic_text(priv_path, priv_b64, mode=0o600)
        print(f"私钥已写入（严禁提交至仓库！权限 0600）：{priv_path}")
    else:
        print(f"=== ED25519_PRIVATE_KEY（{args.priv_format} Base64，仅保存到 GitHub Secret，严禁提交仓库）===")
        print(priv_b64, end="")

    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    if not input_path.is_file():
        raise FileNotFoundError(f"待签名文件不存在：{input_path}")

    if args.private_key_file:
        priv_text = Path(args.private_key_file).read_text(encoding="utf-8")
    else:
        priv_text = os.environ.get(args.private_key_env, "")
        if not priv_text:
            raise RuntimeError(
                f"缺少私钥环境变量 `{args.private_key_env}`。"
                "请在 GitHub 仓库 Settings -> Secrets and variables -> Actions 中配置。"
            )

    with tempfile.TemporaryDirectory(prefix="vpshub_ed25519_") as tmp:
        tmpdir = Path(tmp)
        seed = _load_private_seed(priv_text, tmpdir)
        priv_der = tmpdir / "sign_priv.der"
        priv_der.write_bytes(_seed_to_pkcs8_der(seed))
        os.chmod(priv_der, 0o600)
        sig_bin = tmpdir / "sig.bin"

        res = _run_openssl(
            [
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv_der),
                "-keyform",
                "DER",
                "-rawin",
                "-in",
                str(input_path),
                "-out",
                str(sig_bin),
            ]
        )
        if res.returncode != 0:
            raise RuntimeError(f"Ed25519 签名失败：{res.stderr.decode('utf-8', errors='replace').strip()}")
        sig = sig_bin.read_bytes()

    if len(sig) != RAW_SIG_LEN:
        raise RuntimeError(f"生成的签名长度异常：预期 {RAW_SIG_LEN} 字节，实际 {len(sig)} 字节。")

    out_path = Path(args.output)
    _write_atomic_text(out_path, _encode_b64(sig), mode=0o644)
    print(f"签名完成：{input_path} -> {out_path}（{RAW_SIG_LEN} 字节 raw Base64）")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    sig_path = Path(args.sig)
    pub_path = Path(args.public_key_file)

    if not input_path.is_file():
        raise FileNotFoundError(f"待验签文件不存在：{input_path}")
    if not sig_path.is_file():
        raise FileNotFoundError(f"签名文件不存在：{sig_path}")

    pub = _load_public_key(pub_path)
    sig = _decode_b64_strict(sig_path.read_text(encoding="utf-8"), f"签名文件 {sig_path}")
    if len(sig) != RAW_SIG_LEN:
        raise ValueError(f"签名解码后长度必须为 {RAW_SIG_LEN} 字节，实际 {len(sig)} 字节。")

    with tempfile.TemporaryDirectory(prefix="vpshub_ed25519_") as tmp:
        tmpdir = Path(tmp)
        pub_der = tmpdir / "verify_pub.der"
        pub_der.write_bytes(_pub_to_spki_der(pub))
        sig_bin = tmpdir / "sig.bin"
        sig_bin.write_bytes(sig)

        res = _run_openssl(
            [
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_der),
                "-keyform",
                "DER",
                "-rawin",
                "-in",
                str(input_path),
                "-sigfile",
                str(sig_bin),
            ],
            capture=True,
        )
        if res.returncode != 0:
            detail = (res.stdout + res.stderr).decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Ed25519 验签失败！文件可能被篡改或密钥不匹配。详情：{detail}")

    print(f"验签通过：{input_path} 与 {sig_path} 匹配公钥 {pub_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VPS Hub Ed25519 密钥生成、签名与验签工具")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("keygen", help="生成 Ed25519 密钥对（raw Base64，兼容 Go crypto/ed25519）")
    p_gen.add_argument("--pub-out", help="公钥输出路径（例如 keys/ed25519_public.key）")
    p_gen.add_argument("--priv-out", help="私钥输出路径（严禁放在仓库目录内！）")
    p_gen.add_argument(
        "--priv-format",
        choices=("seed32", "key64"),
        default="seed32",
        help="私钥输出格式：seed32（默认，32 字节原始 seed）或 key64（64 字节 Go seed||pub）",
    )
    p_gen.set_defaults(func=cmd_keygen)

    p_sign = sub.add_parser("sign", help="对文件生成单行 Base64 Ed25519 签名")
    p_sign.add_argument("--input", required=True, help="待签名文件路径（如 dist/deps/deps-manifest.json）")
    p_sign.add_argument("--output", required=True, help="签名输出路径（如 dist/deps/deps-manifest.sig）")
    p_sign.add_argument(
        "--private-key-env",
        default="ED25519_PRIVATE_KEY",
        help="读取私钥 Base64 的环境变量名（默认 ED25519_PRIVATE_KEY）",
    )
    p_sign.add_argument("--private-key-file", help="仅本地测试用：从受限文件读取私钥 Base64")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="使用仓库公钥校验文件与签名")
    p_verify.add_argument("--input", required=True, help="待验签文件路径")
    p_verify.add_argument("--sig", required=True, help="签名文件路径")
    p_verify.add_argument("--public-key-file", default="keys/ed25519_public.key", help="公钥文件路径")
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
