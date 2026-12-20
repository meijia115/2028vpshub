#!/usr/bin/env python3
"""VPS Hub 面板发版清单（panel-manifest.json）生成与静态验身工具。

输出结构同时覆盖 Alwaysdata（主镜像）与 GitHub Releases（备镜像）：
- install.sh         -> Alwaysdata: install.sh              | GitHub: releases/download/<tag>/install.sh
- vpshub-linux-amd64 -> Alwaysdata: panel/vpshub-linux-amd64 | GitHub: releases/download/<tag>/vpshub-linux-amd64
- vpshub-linux-arm64 -> Alwaysdata: panel/vpshub-linux-arm64 | GitHub: releases/download/<tag>/vpshub-linux-arm64
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from build_deps import sha256_file, verify_binary_static  # noqa: E402

SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
EXPECTED_ARCHES = ("amd64", "arm64")


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_panel_manifest(
    panel_dir: Path,
    *,
    install_script: Path,
    version: str,
    release_tag: str,
    source_commit: str,
    verify_static: bool = True,
) -> Path:
    version = version.strip()
    release_tag = release_tag.strip()
    if not SAFE_VERSION_RE.match(version):
        raise ValueError(f"非法的版本号格式：{version!r}")
    if not SAFE_VERSION_RE.match(release_tag):
        raise ValueError(f"非法的 Release Tag 格式：{release_tag!r}")
    if not install_script.is_file():
        raise FileNotFoundError(f"缺少一键安装脚本：{install_script}")
    if not panel_dir.is_dir():
        raise FileNotFoundError(f"面板产物目录不存在：{panel_dir}")

    install_size = install_script.stat().st_size
    if install_size <= 0:
        raise ValueError(f"安装脚本为空文件：{install_script}")
    install_sha = sha256_file(install_script)

    binaries: list[dict[str, Any]] = []
    for arch in EXPECTED_ARCHES:
        filename = f"vpshub-linux-{arch}"
        bin_path = panel_dir / filename
        if not bin_path.is_file():
            raise FileNotFoundError(f"缺少面板二进制：{bin_path}")
        size_bytes = bin_path.stat().st_size
        if size_bytes <= 0:
            raise ValueError(f"面板二进制为空文件：{bin_path}")

        if verify_static:
            v_res = verify_binary_static(bin_path, arch, allow_ldd=True)
            verified = bool(v_res["passed"])
            verify_method = str(v_res["method"])
            print(f"静态验身通过 [{verify_method}]：{filename} ({v_res['file_info'][:80]})")
        else:
            verified = False
            verify_method = "skipped"

        binaries.append(
            {
                "arch": arch,
                "filename": filename,
                "sha256": sha256_file(bin_path),
                "size_bytes": size_bytes,
                "static_verified": verified,
                "verify_method": verify_method,
                "alwaysdata_path": f"panel/{filename}",
                "github_path": f"releases/download/{release_tag}/{filename}",
            }
        )

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version": version,
        "release_tag": release_tag,
        "source_commit": source_commit or os.environ.get("GITHUB_SHA", "local"),
        "signature_algorithm": "ed25519",
        "install_script": {
            "filename": "install.sh",
            "sha256": install_sha,
            "size_bytes": install_size,
            "alwaysdata_path": "install.sh",
            "github_path": f"releases/download/{release_tag}/install.sh",
        },
        "binaries": binaries,
    }

    out_path = panel_dir / "panel-manifest.json"
    _write_json_atomic(out_path, manifest)

    total_bytes = install_size + sum(b["size_bytes"] for b in binaries)
    print(f"清单已生成：{out_path}")
    print(f"版本：{version} | 二进制数：{len(binaries)} | 总大小：{total_bytes / 1024 / 1024:.2f} MiB")
    return out_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VPS Hub 面板清单生成与静态验身工具")
    parser.add_argument("--panel-dir", default="dist/panel", help="面板产物目录（含 vpshub-linux-amd64/arm64）")
    parser.add_argument("--install-script", default="scripts/install.sh", help="一键安装脚本路径")
    parser.add_argument("--version", required=True, help="面板版本号（如 v0.1.0）")
    parser.add_argument("--release-tag", default="", help="GitHub Release 标签（默认与 --version 相同）")
    parser.add_argument("--source-commit", default="", help="git commit（默认读取 GITHUB_SHA）")
    parser.add_argument(
        "--skip-static-verify",
        action="store_true",
        help="仅单元测试用：跳过 ELF/readelf 静态验身",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    release_tag = args.release_tag or args.version
    try:
        build_panel_manifest(
            Path(args.panel_dir),
            install_script=Path(args.install_script),
            version=args.version,
            release_tag=release_tag,
            source_commit=args.source_commit,
            verify_static=not args.skip_static_verify,
        )
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
