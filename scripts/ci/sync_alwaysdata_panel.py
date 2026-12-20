#!/usr/bin/env python3
"""将 dist/panel/ 与 install.sh 原子同步至 Alwaysdata FTPS。

直接复用 sync_alwaysdata_deps.py 的 SessionReuseFTP_TLS（解决 Alwaysdata FTPS 522 错误）。
严格无中断原子上传顺序：
1. 先上传双架构面板二进制到 ${ALWAYSDATA_FTP_ROOT}/panel/（.uploading -> SIZE 校验 -> rename）；
2. 再上传 install.sh 到 ${ALWAYSDATA_FTP_ROOT}/install.sh（.uploading -> SIZE 校验 -> rename）；
3. 上传 panel-manifest.json 到 ${ALWAYSDATA_FTP_ROOT}/panel/；
4. 最后上传 panel-manifest.sig 到 ${ALWAYSDATA_FTP_ROOT}/panel/（避免新旧清单与签名错配）；
5. 仅按白名单清理 ${ALWAYSDATA_FTP_ROOT}/panel/ 下的废弃旧包与残留临时文件，绝不碰根目录或其它子目录。
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Any, Callable

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from sync_alwaysdata_deps import (  # noqa: E402
    SessionReuseFTP_TLS,
    _ensure_remote_dir,
    _list_remote_files,
    _normalize_host,
    _sha256_file,
    _upload_atomic,
)


def _normalize_remote_root(raw_root: str) -> str:
    root = (raw_root or "/www").strip()
    if not root.startswith("/"):
        root = "/" + root
    root = root.rstrip("/")
    return root or "/"


def _join_remote_dir(root: str, sub: str) -> str:
    return f"/{sub}" if root == "/" else f"{root}/{sub}"


def _is_safe_filename(name: str) -> bool:
    return bool(name) and "/" not in name and "\\" not in name and name not in (".", "..")


def validate_local_panel_bundle(
    panel_dir: Path,
    install_script: Path,
    max_mb: int,
) -> tuple[list[Path], set[str], int]:
    """校验本地面板产物、install.sh、SHA-256 及总容量上限。"""
    manifest_path = panel_dir / "panel-manifest.json"
    sig_path = panel_dir / "panel-manifest.sig"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"缺少面板清单文件：{manifest_path}")
    if not sig_path.is_file():
        raise FileNotFoundError(f"缺少面板签名文件：{sig_path}")
    if not install_script.is_file():
        raise FileNotFoundError(f"缺少一键安装脚本：{install_script}")

    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    binaries = manifest.get("binaries") or []
    if not binaries:
        raise ValueError("panel-manifest.json 的 binaries 为空，中止上传！")

    # 校验 install.sh 元数据
    script_meta = manifest.get("install_script") or {}
    expected_script_size = int(script_meta.get("size_bytes") or 0)
    actual_script_size = install_script.stat().st_size
    if expected_script_size and actual_script_size != expected_script_size:
        raise ValueError(f"install.sh 大小不匹配：预期 {expected_script_size}，实际 {actual_script_size}")
    expected_script_sha = str(script_meta.get("sha256") or "").lower()
    if expected_script_sha:
        actual_script_sha = _sha256_file(install_script).lower()
        if actual_script_sha != expected_script_sha:
            raise ValueError(f"install.sh SHA-256 校验失败：预期 {expected_script_sha}，实际 {actual_script_sha}")

    binary_files: list[Path] = []
    allowed_panel_names: set[str] = {"panel-manifest.json", "panel-manifest.sig"}
    seen_names: set[str] = set()
    total_bytes = manifest_path.stat().st_size + sig_path.stat().st_size + actual_script_size

    for item in binaries:
        filename = str(item.get("filename") or "")
        if not _is_safe_filename(filename):
            raise ValueError(f"非法面板资产文件名：{filename!r}")
        if filename in seen_names:
            raise ValueError(f"清单中存在重复面板资产文件名：{filename}")
        seen_names.add(filename)

        local_path = panel_dir / filename
        if not local_path.is_file():
            raise FileNotFoundError(f"清单登记的面板二进制不存在：{local_path}")

        actual_size = local_path.stat().st_size
        expected_size = int(item.get("size_bytes") or 0)
        if expected_size and actual_size != expected_size:
            raise ValueError(f"{filename} 大小不匹配：预期 {expected_size}，实际 {actual_size}")

        expected_sha = str(item.get("sha256") or "").lower()
        if expected_sha:
            actual_sha = _sha256_file(local_path).lower()
            if actual_sha != expected_sha:
                raise ValueError(f"{filename} SHA-256 校验失败：预期 {expected_sha}，实际 {actual_sha}")

        binary_files.append(local_path)
        allowed_panel_names.add(filename)
        total_bytes += actual_size

    max_bytes = max_mb * 1024 * 1024
    if total_bytes > max_bytes:
        raise RuntimeError(
            f"本次面板总大小 {total_bytes / 1024 / 1024:.2f} MiB 超过安全上限 {max_mb} MiB，中止上传！"
        )

    return binary_files, allowed_panel_names, total_bytes


def sync_panel_to_alwaysdata(
    panel_dir: Path,
    install_script: Path,
    *,
    host: str,
    user: str,
    password: str,
    remote_root: str,
    max_mb: int,
    dry_run: bool,
    ftp_factory: Callable[[ssl.SSLContext], Any] | None = None,
) -> int:
    binary_files, allowed_panel_names, total_bytes = validate_local_panel_bundle(
        panel_dir,
        install_script,
        max_mb=max_mb,
    )
    root_dir = _normalize_remote_root(remote_root)
    panel_remote_dir = _join_remote_dir(root_dir, "panel")
    clean_host = _normalize_host(host)

    print(
        f"本地校验通过：{len(binary_files)} 个面板二进制 + install.sh + 清单 + 签名，"
        f"总计 {total_bytes / 1024 / 1024:.2f} MiB / 上限 {max_mb} MiB"
    )
    if dry_run:
        print(
            f"DRY-RUN：将原子上传 install.sh -> ftps://{clean_host}{root_dir}/install.sh，"
            f"并同步面板文件 -> ftps://{clean_host}{panel_remote_dir}/（按白名单清理过期文件）。"
        )
        return 0

    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ftp = ftp_factory(ctx) if ftp_factory is not None else SessionReuseFTP_TLS(context=ctx, timeout=60)

    try:
        print(f"连接 Alwaysdata FTPS：{clean_host} -> {root_dir}/ & {panel_remote_dir}/")
        ftp.connect(clean_host, 21)
        ftp.login(user=user, passwd=password)
        ftp.prot_p()
        ftp.set_pasv(True)
        ftp.voidcmd("TYPE I")

        # 第 1 步：先上传全部面板二进制至 /panel/
        _ensure_remote_dir(ftp, panel_remote_dir)
        for local_path in binary_files:
            _upload_atomic(ftp, local_path, local_path.name)

        # 第 2 步：上传 install.sh 至网站根目录（仅原子覆盖 install.sh，严禁清理根目录）
        _ensure_remote_dir(ftp, root_dir)
        _upload_atomic(ftp, install_script, "install.sh")

        # 第 3 步：切回 /panel/ 上传新清单
        _ensure_remote_dir(ftp, panel_remote_dir)
        _upload_atomic(ftp, panel_dir / "panel-manifest.json", "panel-manifest.json")

        # 第 4 步：最后上传新签名（防止读取端拿到新旧不匹配的清单与签名）
        _upload_atomic(ftp, panel_dir / "panel-manifest.sig", "panel-manifest.sig")

        # 第 5 步：仅按白名单清理 /panel/ 下废弃旧包或残留临时文件
        remote_files = _list_remote_files(ftp)
        obsolete = sorted(name for name in remote_files if name not in allowed_panel_names)
        if obsolete:
            print(f"清理 /panel/ 下 {len(obsolete)} 个过期/残留文件：")
            for name in obsolete:
                print(f"  删除旧文件：{name}")
                ftp.delete(name)
        else:
            print("远程 /panel/ 无过期文件需要清理。")

        ftp.quit()
    finally:
        try:
            ftp.close()
        except Exception:
            pass

    print(f"Alwaysdata 面板与 install.sh 原子同步完成 -> {root_dir}/install.sh & {panel_remote_dir}/")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VPS Hub Alwaysdata FTPS 面板与 install.sh 原子同步工具")
    parser.add_argument("--panel-dir", default="dist/panel", help="面板产物目录（默认 dist/panel）")
    parser.add_argument("--install-script", default="scripts/install.sh", help="一键安装脚本路径")
    parser.add_argument("--max-mb", type=int, default=100, help="面板上传总容量安全上限 MiB（默认 100）")
    parser.add_argument("--dry-run", action="store_true", help="仅做本地校验与容量检查，不连接 FTPS")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    host = os.environ.get("ALWAYSDATA_FTP_HOST", "")
    user = os.environ.get("ALWAYSDATA_FTP_USER", "")
    password = os.environ.get("ALWAYSDATA_FTP_PASS", "")
    remote_root = os.environ.get("ALWAYSDATA_FTP_ROOT", "/www")

    if not args.dry_run:
        missing = [
            k
            for k, v in (
                ("ALWAYSDATA_FTP_HOST", host),
                ("ALWAYSDATA_FTP_USER", user),
                ("ALWAYSDATA_FTP_PASS", password),
            )
            if not v
        ]
        if missing:
            print(f"[ERROR] 缺少必需的 GitHub Secret：{', '.join(missing)}", file=sys.stderr)
            return 1

    try:
        return sync_panel_to_alwaysdata(
            Path(args.panel_dir),
            Path(args.install_script),
            host=host or "example.invalid",
            user=user,
            password=password,
            remote_root=remote_root,
            max_mb=args.max_mb,
            dry_run=args.dry_run,
        )
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
