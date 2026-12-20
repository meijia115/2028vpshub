#!/usr/bin/env python3
"""将 dist/deps/ 同步至 Alwaysdata FTPS 的 ${ALWAYSDATA_FTP_ROOT}/deps/ 并自动清理旧包。

安全特性：
1. 继承 ftplib.FTP_TLS 并在数据连接中复用控制连接的 TLS session（解决 Alwaysdata 522 错误）。
2. 上传前强制核对所有资产 SHA-256、字节数及总容量硬上限（默认 800 MiB，防止撑爆 1GB 空间）。
3. 严格防空窗上传顺序：
   先上传所有软件包（.uploading 临时名 -> SIZE 校验 -> 覆盖 rename）
   -> 再上传 deps-manifest.json
   -> 最后上传 deps-manifest.sig
   -> 最后按白名单清理远程 /deps/ 下过期的废弃包（绝不碰子目录或其他目录）。
"""

from __future__ import annotations

import argparse
import ftplib
import hashlib
import json
import os
import ssl
import sys
from pathlib import Path
from typing import Any


class SessionReuseFTP_TLS(ftplib.FTP_TLS):
    """支持 TLS session reuse 的 FTP_TLS 客户端，避免 Alwaysdata FTPS 报 522 错误。"""

    def ntransfercmd(self, cmd: str, rest: int | None = None):
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:
            session = getattr(self.sock, "session", None)
            conn = self.context.wrap_socket(
                conn,
                server_hostname=self.host,
                session=session,
            )
        return conn, size


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _normalize_host(raw: str) -> str:
    host = raw.strip()
    for prefix in ("ftps://", "ftp://"):
        if host.lower().startswith(prefix):
            host = host[len(prefix) :]
    return host.rstrip("/")


def _normalize_remote_deps_dir(raw_root: str) -> str:
    root = (raw_root or "/www").strip()
    if not root.startswith("/"):
        root = "/" + root
    root = root.rstrip("/")
    return "/deps" if not root else f"{root}/deps"


def validate_local_bundle(deps_dir: Path, max_mb: int) -> tuple[list[Path], set[str], int]:
    """校验本地目录完整性、SHA-256 与总容量上限。"""
    manifest_path = deps_dir / "deps-manifest.json"
    sig_path = deps_dir / "deps-manifest.sig"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"缺少清单文件：{manifest_path}")
    if not sig_path.is_file():
        raise FileNotFoundError(f"缺少签名文件：{sig_path}")

    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    packages = manifest.get("packages") or []
    if not packages:
        raise ValueError("deps-manifest.json 的 packages 为空，中止上传！")

    asset_files: list[Path] = []
    allowed_names: set[str] = {"deps-manifest.json", "deps-manifest.sig"}
    seen_names: set[str] = set()
    total_bytes = manifest_path.stat().st_size + sig_path.stat().st_size

    for pkg in packages:
        for asset in pkg.get("assets") or []:
            filename = str(asset.get("filename") or "")
            if not filename or "/" in filename or "\\" in filename or filename in (".", ".."):
                raise ValueError(f"非法资产文件名：{filename!r}")
            if filename in seen_names:
                raise ValueError(f"清单中存在重复资产文件名：{filename}")
            seen_names.add(filename)

            local_path = deps_dir / filename
            if not local_path.is_file():
                raise FileNotFoundError(f"清单登记的资产文件不存在：{local_path}")

            actual_size = local_path.stat().st_size
            expected_size = int(asset.get("size_bytes") or 0)
            if expected_size and actual_size != expected_size:
                raise ValueError(f"{filename} 大小不匹配：预期 {expected_size}，实际 {actual_size}")

            expected_sha = str(asset.get("sha256") or "").lower()
            if expected_sha:
                actual_sha = _sha256_file(local_path).lower()
                if actual_sha != expected_sha:
                    raise ValueError(f"{filename} SHA-256 校验失败：预期 {expected_sha}，实际 {actual_sha}")

            asset_files.append(local_path)
            allowed_names.add(filename)
            total_bytes += actual_size

    max_bytes = max_mb * 1024 * 1024
    if total_bytes > max_bytes:
        raise RuntimeError(
            f"本次待上传总大小 {total_bytes / 1024 / 1024:.2f} MiB 超过安全上限 {max_mb} MiB，中止上传以防撑爆 Alwaysdata 空间！"
        )

    return asset_files, allowed_names, total_bytes


def _ensure_remote_dir(ftp: SessionReuseFTP_TLS, remote_dir: str) -> None:
    parts = [p for p in remote_dir.split("/") if p]
    current = ""
    ftp.cwd("/")
    for part in parts:
        current += "/" + part
        try:
            ftp.cwd(current)
        except ftplib.error_perm:
            ftp.mkd(current)
            ftp.cwd(current)


def _upload_atomic(ftp: SessionReuseFTP_TLS, local_path: Path, remote_name: str) -> None:
    tmp_name = f".{remote_name}.uploading"
    local_size = local_path.stat().st_size
    print(f"  上传 {remote_name}（{local_size / 1024 / 1024:.2f} MiB）...")
    with local_path.open("rb") as f:
        ftp.storbinary(f"STOR {tmp_name}", f, blocksize=256 * 1024)

    # 校验远程临时文件大小
    try:
        remote_size = ftp.size(tmp_name)
    except ftplib.all_errors:
        remote_size = None
    if remote_size is not None and remote_size != local_size:
        try:
            ftp.delete(tmp_name)
        except ftplib.all_errors:
            pass
        raise RuntimeError(f"{remote_name} 上传大小不一致：本地 {local_size}，远程 {remote_size}")

    try:
        ftp.rename(tmp_name, remote_name)
    except ftplib.error_perm:
        # 部分 FTP 服务端不允许 rename 直接覆盖已存在目标
        try:
            ftp.delete(remote_name)
        except ftplib.error_perm:
            pass
        ftp.rename(tmp_name, remote_name)


def _list_remote_files(ftp: SessionReuseFTP_TLS) -> list[str]:
    """仅返回当前目录下的普通文件名，严禁包含目录或 . / ..。"""
    try:
        entries: list[str] = []
        for name, facts in ftp.mlsd():
            if name in (".", ".."):
                continue
            if facts.get("type") == "file":
                entries.append(name)
        return entries
    except ftplib.all_errors:
        # 回退到 NLST 并过滤目录
        origin = ftp.pwd()
        files: list[str] = []
        for raw in ftp.nlst():
            name = raw.rsplit("/", 1)[-1]
            if name in (".", "..", ""):
                continue
            try:
                ftp.cwd(name)
                ftp.cwd(origin)
                # 能进入说明是目录，跳过
                continue
            except ftplib.error_perm:
                files.append(name)
        return files


def sync_to_alwaysdata(
    deps_dir: Path,
    *,
    host: str,
    user: str,
    password: str,
    remote_root: str,
    max_mb: int,
    dry_run: bool,
) -> int:
    asset_files, allowed_names, total_bytes = validate_local_bundle(deps_dir, max_mb=max_mb)
    remote_dir = _normalize_remote_deps_dir(remote_root)

    print(f"本地校验通过：{len(asset_files)} 个软件包 + 清单 + 签名，总计 {total_bytes / 1024 / 1024:.2f} MiB / 上限 {max_mb} MiB")
    if dry_run:
        print(f"DRY-RUN：将上传至 ftps://{_normalize_host(host)}{remote_dir}/ 并按白名单清理过期文件。")
        return 0

    clean_host = _normalize_host(host)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    ftp = SessionReuseFTP_TLS(context=ctx, timeout=60)
    try:
        print(f"连接 Alwaysdata FTPS：{clean_host} -> {remote_dir}/")
        ftp.connect(clean_host, 21)
        ftp.login(user=user, passwd=password)
        ftp.prot_p()
        ftp.set_pasv(True)
        ftp.voidcmd("TYPE I")

        _ensure_remote_dir(ftp, remote_dir)

        # 第 1 步：上传全部新软件包
        for local_path in asset_files:
            _upload_atomic(ftp, local_path, local_path.name)

        # 第 2 步：上传新清单
        _upload_atomic(ftp, deps_dir / "deps-manifest.json", "deps-manifest.json")

        # 第 3 步：最后上传新签名（防止读取端拿到新旧不匹配的清单与签名）
        _upload_atomic(ftp, deps_dir / "deps-manifest.sig", "deps-manifest.sig")

        # 第 4 步：白名单清理废弃旧包
        remote_files = _list_remote_files(ftp)
        obsolete = sorted(name for name in remote_files if name not in allowed_names)
        if obsolete:
            print(f"清理 {len(obsolete)} 个过期/残留文件：")
            for name in obsolete:
                print(f"  删除旧文件：{name}")
                ftp.delete(name)
        else:
            print("远程 /deps/ 无过期文件需要清理。")

        ftp.quit()
    finally:
        try:
            ftp.close()
        except Exception:
            pass

    print(f"Alwaysdata FTPS 同步与清理完成 -> {remote_dir}/")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VPS Hub Alwaysdata FTPS /deps/ 同步与旧包清理工具")
    parser.add_argument("--deps-dir", default="dist/deps", help="本地产物目录（默认 dist/deps）")
    parser.add_argument("--max-mb", type=int, default=800, help="上传总容量安全上限 MiB（默认 800）")
    parser.add_argument("--dry-run", action="store_true", help="仅做本地校验与容量检查，不连接 FTPS")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    host = os.environ.get("ALWAYSDATA_FTP_HOST", "")
    user = os.environ.get("ALWAYSDATA_FTP_USER", "")
    password = os.environ.get("ALWAYSDATA_FTP_PASS", "")
    remote_root = os.environ.get("ALWAYSDATA_FTP_ROOT", "/www")

    if not args.dry_run:
        missing = [k for k, v in (("ALWAYSDATA_FTP_HOST", host), ("ALWAYSDATA_FTP_USER", user), ("ALWAYSDATA_FTP_PASS", password)) if not v]
        if missing:
            print(f"[ERROR] 缺少必需的 GitHub Secret：{', '.join(missing)}", file=sys.stderr)
            return 1

    try:
        return sync_to_alwaysdata(
            Path(args.deps_dir),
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
