#!/usr/bin/env python3
"""VPS Hub M0.2 软件包采集、跨架构静态验身与 deps-manifest.json 生成工具。

严格依据 docs/vps_hub_software_config_guide.md 第 1 节锁死的 8 款官方稳定包：
- Xray-core:    XTLS/Xray-core         v26.11.9    (amd64 + arm64)
- Caddy:        caddyserver/caddy      v2.11.9     (amd64 + arm64，原生内置 proxy_protocol)
- acme.sh:      acmesh-official/acme.sh 3.1.8      (all，纯 Shell 归档)
- Hysteria 2:   HyNetworks/hysteria    app/v2.14.1 (amd64 + arm64)
- dae:          daeuniverse/dae        v1.1.0      (amd64 + arm64，固定锁死，严禁 v2.x)
- Teldrive 2.0: tgdrive/teldrive       2.0.17      (amd64 + arm64，固定锁死，无 v 前缀)
- 专版 Rclone:  tgdrive/rclone         v1.76.1     (amd64 + arm64，固定锁死)
- OpenList:     OpenListTeam/OpenList  v4.2.10     (amd64 + arm64，强制 musl 静态版)

M0.3 扩展点：通过 --extra-manifest <json> 合并 PHP 8.3.38 / Aria2 1.37.0 自编译产物。
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

USER_AGENT = "vpshub-build-deps/1.0 (+https://github.com/meijia115/2028vpshub)"
IGNORE_ASSET_SUFFIXES = (
    ".dgst",
    ".sha256",
    ".sha256sum",
    ".sha512",
    ".md5",
    ".sig",
    ".asc",
    ".minisig",
    ".sbom",
    ".json",
    ".txt",
    ".deb",
    ".rpm",
    ".apk",
    ".msi",
    ".exe",
    ".dmg",
    ".pkg",
)


class StaticVerifyError(RuntimeError):
    """二进制未通过静态零依赖验身。"""


@dataclasses.dataclass(frozen=True)
class ArchSpec:
    arch: str
    patterns: tuple[str, ...]
    unified_suffix: str


@dataclasses.dataclass(frozen=True)
class PackageSpec:
    pkg_id: str
    name: str
    repo: str
    tag: str
    pinned: bool
    flavor: str
    kind: str  # "binary" | "shell-archive"
    binary_names: tuple[str, ...]
    arches: tuple[ArchSpec, ...]
    use_source_tarball: bool = False
    forbid_substrings: tuple[str, ...] = ()
    require_substrings: tuple[str, ...] = ()


PACKAGES: tuple[PackageSpec, ...] = (
    PackageSpec(
        pkg_id="xray",
        name="Xray-core",
        repo="XTLS/Xray-core",
        tag="v26.11.9",
        pinned=False,
        flavor="native",
        kind="binary",
        binary_names=("xray",),
        arches=(
            ArchSpec("amd64", (r"^Xray-linux-64\.zip$",), "linux-amd64.zip"),
            ArchSpec("arm64", (r"^Xray-linux-arm64-v8a\.zip$",), "linux-arm64.zip"),
        ),
    ),
    PackageSpec(
        pkg_id="caddy",
        name="Caddy",
        repo="caddyserver/caddy",
        tag="v2.11.9",
        pinned=False,
        flavor="native-proxy-protocol",
        kind="binary",
        binary_names=("caddy",),
        arches=(
            ArchSpec("amd64", (r"^caddy_2\.11\.9_linux_amd64\.tar\.gz$",), "linux-amd64.tar.gz"),
            ArchSpec("arm64", (r"^caddy_2\.11\.9_linux_arm64\.tar\.gz$",), "linux-arm64.tar.gz"),
        ),
    ),
    PackageSpec(
        pkg_id="acme",
        name="acme.sh",
        repo="acmesh-official/acme.sh",
        tag="3.1.8",
        pinned=False,
        flavor="shell",
        kind="shell-archive",
        binary_names=("acme.sh",),
        arches=(
            ArchSpec(
                "all",
                (r"^acme\.sh[-_]3\.1\.8\.tar\.gz$", r"^3\.1\.8\.tar\.gz$"),
                "all.tar.gz",
            ),
        ),
        use_source_tarball=True,
    ),
    PackageSpec(
        pkg_id="hysteria",
        name="Hysteria 2",
        repo="HyNetworks/hysteria",
        tag="app/v2.14.1",
        pinned=False,
        flavor="native",
        kind="binary",
        binary_names=("hysteria", "hysteria-linux-amd64", "hysteria-linux-arm64"),
        arches=(
            ArchSpec("amd64", (r"^hysteria-linux-amd64$",), "linux-amd64"),
            ArchSpec("arm64", (r"^hysteria-linux-arm64$",), "linux-arm64"),
        ),
    ),
    PackageSpec(
        pkg_id="dae",
        name="dae",
        repo="daeuniverse/dae",
        tag="v1.1.0",
        pinned=True,
        flavor="native-ebpf",
        kind="binary",
        binary_names=("dae", "dae-linux-x86_64", "dae-linux-arm64"),
        arches=(
            ArchSpec(
                "amd64",
                (
                    r"^dae-linux-x86_64\.zip$",
                    r"^dae-linux-amd64\.zip$",
                    r"^dae-linux-x86_64\.tar\.gz$",
                    r"^dae-linux-amd64\.tar\.gz$",
                ),
                "linux-amd64.zip",
            ),
            ArchSpec(
                "arm64",
                (
                    r"^dae-linux-arm64\.zip$",
                    r"^dae-linux-aarch64\.zip$",
                    r"^dae-linux-arm64\.tar\.gz$",
                    r"^dae-linux-aarch64\.tar\.gz$",
                ),
                "linux-arm64.zip",
            ),
        ),
        forbid_substrings=("v2", "v3", "avx", "sse", "softfloat"),
    ),
    PackageSpec(
        pkg_id="teldrive",
        name="Teldrive 2.0",
        repo="tgdrive/teldrive",
        tag="2.0.17",
        pinned=True,
        flavor="native",
        kind="binary",
        binary_names=("teldrive",),
        arches=(
            ArchSpec("amd64", (r"^teldrive-2\.0\.17-linux-amd64\.tar\.gz$",), "linux-amd64.tar.gz"),
            ArchSpec("arm64", (r"^teldrive-2\.0\.17-linux-arm64\.tar\.gz$",), "linux-arm64.tar.gz"),
        ),
    ),
    PackageSpec(
        pkg_id="rclone",
        name="专版 Rclone",
        repo="tgdrive/rclone",
        tag="v1.76.1",
        pinned=True,
        flavor="native",
        kind="binary",
        binary_names=("rclone",),
        arches=(
            ArchSpec("amd64", (r"^rclone-v1\.76\.1-linux-amd64\.zip$",), "linux-amd64.zip"),
            ArchSpec("arm64", (r"^rclone-v1\.76\.1-linux-arm64\.zip$",), "linux-arm64.zip"),
        ),
    ),
    PackageSpec(
        pkg_id="openlist",
        name="OpenList",
        repo="OpenListTeam/OpenList",
        tag="v4.2.10",
        pinned=False,
        flavor="musl",
        kind="binary",
        binary_names=("openlist",),
        arches=(
            ArchSpec("amd64", (r"^openlist-linux-musl-amd64\.tar\.gz$",), "linux-musl-amd64.tar.gz"),
            ArchSpec("arm64", (r"^openlist-linux-musl-arm64\.tar\.gz$",), "linux-musl-arm64.tar.gz"),
        ),
        require_substrings=("musl",),
        forbid_substrings=("glibc", "lite"),
    ),
)


def _safe_tag_slug(tag: str) -> str:
    """将 app/v2.14.1 转为文件名安全的 v2.14.1，保留纯数字或 v 前缀。"""
    return tag.rsplit("/", 1)[-1]


def _unified_filename(pkg: PackageSpec, arch_spec: ArchSpec, upstream_name: str) -> str:
    """生成带包名、版本号、架构且保留真实扩展名的统一文件名。"""
    ver = _safe_tag_slug(pkg.tag)
    suffix = arch_spec.unified_suffix
    # 若上游实际扩展名与预设后缀不同（例如 zip vs tar.gz），以上游真实扩展名为准
    for ext in (".tar.gz", ".tgz", ".tar.xz", ".zip"):
        if upstream_name.lower().endswith(ext):
            base_suffix = suffix
            for known in (".tar.gz", ".tgz", ".tar.xz", ".zip"):
                if base_suffix.endswith(known):
                    base_suffix = base_suffix[: -len(known)]
                    break
            suffix = base_suffix + ext
            break
    return f"{pkg.pkg_id}-{ver}-{suffix}"


def _github_headers() -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def fetch_release_by_tag(repo: str, tag: str, timeout: int = 30) -> dict[str, Any]:
    encoded_tag = urllib.parse.quote(tag, safe="")
    url = f"https://api.github.com/repos/{repo}/releases/tags/{encoded_tag}"
    req = urllib.request.Request(url, headers=_github_headers())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:400]
        raise RuntimeError(f"GitHub API 查询 {repo} tag={tag} 失败（HTTP {exc.code}）：{body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"GitHub API 连接失败（{repo} tag={tag}）：{exc}") from exc

    if data.get("draft"):
        raise RuntimeError(f"{repo} tag={tag} 为草稿（draft），拒绝采集！")
    if data.get("prerelease"):
        raise RuntimeError(f"{repo} tag={tag} 为预发布版（prerelease），违反稳定版红线！")
    if data.get("tag_name") != tag:
        raise RuntimeError(f"{repo} 返回的 tag_name={data.get('tag_name')!r} 与期望 {tag!r} 不一致！")
    return data


def _is_ignored_asset(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(sfx) for sfx in IGNORE_ASSET_SUFFIXES)


def match_release_asset(pkg: PackageSpec, arch_spec: ArchSpec, release: dict[str, Any]) -> dict[str, Any]:
    assets = release.get("assets") or []
    candidates: list[dict[str, Any]] = []
    for asset in assets:
        name = str(asset.get("name") or "")
        if _is_ignored_asset(name):
            continue
        low = name.lower()
        if pkg.require_substrings and not all(sub in low for sub in pkg.require_substrings):
            continue
        if pkg.forbid_substrings and any(sub in low for sub in pkg.forbid_substrings):
            continue
        if any(re.match(pat, name) for pat in arch_spec.patterns):
            candidates.append(asset)

    if len(candidates) == 1:
        a = candidates[0]
        return {
            "source": "release_asset",
            "name": str(a["name"]),
            "download_url": str(a["browser_download_url"]),
            "size_bytes": int(a.get("size") or 0),
        }

    if len(candidates) > 1:
        names = [c.get("name") for c in candidates]
        raise RuntimeError(f"{pkg.repo}@{pkg.tag} ({arch_spec.arch}) 匹配到多个歧义资产：{names}")

    if pkg.use_source_tarball:
        tarball_url = release.get("tarball_url")
        if not tarball_url:
            raise RuntimeError(f"{pkg.repo}@{pkg.tag} 没有可用资产也没有 tarball_url。")
        fallback_name = f"{pkg.pkg_id}-{_safe_tag_slug(pkg.tag)}.tar.gz"
        return {
            "source": "source_tarball",
            "name": fallback_name,
            "download_url": str(tarball_url),
            "size_bytes": 0,
        }

    avail = [str(a.get("name")) for a in assets if not _is_ignored_asset(str(a.get("name") or ""))]
    raise RuntimeError(
        f"{pkg.repo}@{pkg.tag} ({arch_spec.arch}) 未找到匹配资产！\n"
        f"  期望正则：{arch_spec.patterns}\n"
        f"  实际可选资产：{avail}"
    )


def download_file(url: str, dest: Path, timeout: int = 180) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True)
    headers = {"User-Agent": USER_AGENT}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    tmp = dest.with_name(f".{dest.name}.part")
    total = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, tmp.open("wb") as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                total += len(chunk)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, dest)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise
    return total


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _safe_extract_tar(archive: Path, dest_dir: Path) -> None:
    root = dest_dir.resolve()
    with tarfile.open(archive, mode="r:*") as tf:
        for member in tf.getmembers():
            target = (root / member.name).resolve()
            if not str(target).startswith(str(root) + os.sep) and target != root:
                raise RuntimeError(f"压缩包包含越界路径：{member.name}")
            if member.issym() or member.islnk():
                link_target = (target.parent / member.linkname).resolve() if not os.path.isabs(member.linkname) else Path(member.linkname).resolve()
                if not str(link_target).startswith(str(root) + os.sep) and link_target != root:
                    raise RuntimeError(f"压缩包包含越界软链：{member.name} -> {member.linkname}")
        tf.extractall(path=root)


def _safe_extract_zip(archive: Path, dest_dir: Path) -> None:
    root = dest_dir.resolve()
    with zipfile.ZipFile(archive, mode="r") as zf:
        for info in zf.infolist():
            target = (root / info.filename).resolve()
            if not str(target).startswith(str(root) + os.sep) and target != root:
                raise RuntimeError(f"ZIP 包含越界路径：{info.filename}")
        zf.extractall(path=root)


def extract_or_copy(archive: Path, dest_dir: Path, pkg: PackageSpec) -> list[Path]:
    low = archive.name.lower()
    if low.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2")):
        _safe_extract_tar(archive, dest_dir)
    elif low.endswith(".zip"):
        _safe_extract_zip(archive, dest_dir)
    else:
        target = dest_dir / archive.name
        shutil.copy2(archive, target)
        os.chmod(target, 0o755)
        return [target]

    files: list[Path] = []
    for p in sorted(dest_dir.rglob("*")):
        if p.is_file() and not p.is_symlink():
            files.append(p)
    return files


def _is_elf_file(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def _locate_binary(files: list[Path], pkg: PackageSpec) -> Path:
    wanted = {n.lower() for n in pkg.binary_names}
    exact = [p for p in files if p.name.lower() in wanted and _is_elf_file(p)]
    if exact:
        exact.sort(key=lambda p: (len(p.parts), p.name))
        return exact[0]
    elves = [p for p in files if _is_elf_file(p)]
    if len(elves) == 1:
        return elves[0]
    raise StaticVerifyError(
        f"未能在 {pkg.pkg_id} 解压内容中定位预期 ELF 二进制（候选名字 {pkg.binary_names}，"
        f"找到的 ELF：{[str(e.name) for e in elves]}）。"
    )


def verify_binary_static(bin_path: Path, arch: str, *, allow_ldd: bool = True) -> dict[str, Any]:
    """跨架构静态零依赖验身（file + readelf -lW + readelf -dW，本机 amd64 额外加跑 ldd）。"""
    if not bin_path.is_file():
        raise StaticVerifyError(f"待验身文件不存在：{bin_path}")
    if not _is_elf_file(bin_path):
        raise StaticVerifyError(f"{bin_path.name} 不是有效的 ELF 二进制文件。")

    # 1. file 校验架构
    f_res = subprocess.run(["file", "-b", str(bin_path)], capture_output=True, text=True, check=False)
    if f_res.returncode != 0:
        raise StaticVerifyError(f"执行 file 检查失败：{f_res.stderr.strip()}")
    file_info = f_res.stdout.strip()
    if "ELF" not in file_info:
        raise StaticVerifyError(f"{bin_path.name} file 输出异常：{file_info}")
    if arch == "amd64" and "x86-64" not in file_info:
        raise StaticVerifyError(f"{bin_path.name} 架构不匹配（预期 x86-64）：{file_info}")
    if arch == "arm64" and not ("aarch64" in file_info.lower() or "arm64" in file_info.lower()):
        raise StaticVerifyError(f"{bin_path.name} 架构不匹配（预期 aarch64）：{file_info}")

    # 2. readelf -lW 检查是否有动态解释器 INTERP
    rl_res = subprocess.run(["readelf", "-lW", str(bin_path)], capture_output=True, text=True, check=False)
    if rl_res.returncode != 0:
        raise StaticVerifyError(f"执行 readelf -lW 失败：{rl_res.stderr.strip()}")
    interp_lines = [line.strip() for line in rl_res.stdout.splitlines() if "INTERP" in line or "Requesting program interpreter" in line]

    # 3. readelf -dW 检查是否有任何 NEEDED 动态库依赖
    rd_res = subprocess.run(["readelf", "-dW", str(bin_path)], capture_output=True, text=True, check=False)
    if rd_res.returncode != 0:
        raise StaticVerifyError(f"执行 readelf -dW 失败：{rd_res.stderr.strip()}")
    needed_libs = [
        line.strip()
        for line in rd_res.stdout.splitlines()
        if "(NEEDED)" in line
    ]

    if interp_lines or needed_libs:
        raise StaticVerifyError(
            f"静态验身失败！{bin_path.name} ({arch}) 存在动态库依赖：\n"
            f"  file:   {file_info}\n"
            f"  INTERP: {interp_lines or '无'}\n"
            f"  NEEDED: {needed_libs or '无'}"
        )

    # 4. 本机同架构额外跑一次 ldd 双保险
    machine = platform.machine().lower()
    is_native_amd64 = arch == "amd64" and machine in ("x86_64", "amd64")
    is_native_arm64 = arch == "arm64" and machine in ("aarch64", "arm64")
    method = "readelf"
    ldd_output = ""
    if allow_ldd and (is_native_amd64 or is_native_arm64) and shutil.which("ldd"):
        ldd_res = subprocess.run(["ldd", str(bin_path)], capture_output=True, text=True, check=False)
        ldd_output = (ldd_res.stdout + ldd_res.stderr).strip()
        low_ldd = ldd_output.lower()
        method = "ldd+readelf"
        if "not a dynamic executable" not in low_ldd and "statically linked" not in low_ldd:
            raise StaticVerifyError(
                f"ldd 双保险验身未通过！{bin_path.name} ({arch}) 输出：\n{ldd_output}"
            )

    return {
        "passed": True,
        "method": method,
        "file_info": file_info,
        "interp": interp_lines,
        "needed": needed_libs,
        "ldd_output": ldd_output,
    }


def verify_shell_archive(files: list[Path], pkg: PackageSpec) -> dict[str, Any]:
    """验证 acme.sh 纯 Shell 归档：包含主脚本 acme.sh 且不含异常 ELF 二进制。"""
    scripts = [p for p in files if p.name == "acme.sh"]
    if not scripts:
        raise StaticVerifyError(f"{pkg.pkg_id} 归档中未找到主脚本 acme.sh。")
    main_script = scripts[0]
    head = main_script.read_bytes()[:128].decode("utf-8", errors="ignore")
    if not head.startswith("#!") or "sh" not in head.splitlines()[0]:
        raise StaticVerifyError(f"{main_script} 缺少合法的 POSIX shell shebang：{head!r}")
    elves = [str(p.name) for p in files if _is_elf_file(p)]
    if elves:
        raise StaticVerifyError(f"{pkg.pkg_id} 纯 Shell 归档中异常混入 ELF 二进制：{elves}")
    return {
        "passed": True,
        "method": "shell-archive",
        "file_info": head.splitlines()[0].strip(),
        "interp": [],
        "needed": [],
        "ldd_output": "",
    }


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


def _load_extra_manifests(paths: list[str]) -> list[dict[str, Any]]:
    extra_pkgs: list[dict[str, Any]] = []
    for raw in paths:
        p = Path(raw)
        if not p.is_file():
            raise FileNotFoundError(f"扩展清单文件不存在：{p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "packages" in data and isinstance(data["packages"], list):
            extra_pkgs.extend(data["packages"])
        elif isinstance(data, dict) and "id" in data:
            extra_pkgs.append(data)
        else:
            raise ValueError(f"扩展清单格式无效（需包含 packages 数组或单包对象）：{p}")
    return extra_pkgs


def run_build(args: argparse.Namespace) -> int:
    out_dir = Path(args.output_dir)
    release_tag = args.release_tag
    source_commit = args.source_commit or os.environ.get("GITHUB_SHA", "local")
    manifest_packages: list[dict[str, Any]] = []

    if not args.dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== VPS Hub 依赖采集{'（DRY-RUN 仅核对 API）' if args.dry_run else ''} ===")
    print(f"目标软件包数量：{len(PACKAGES)} | Release Tag：{release_tag}")

    for pkg in PACKAGES:
        print(f"\n[{pkg.pkg_id}] {pkg.name} ({pkg.repo} @ {pkg.tag}{' · 固定锁死' if pkg.pinned else ''})")
        release = fetch_release_by_tag(pkg.repo, pkg.tag)
        pkg_assets_manifest: list[dict[str, Any]] = []

        for arch_spec in pkg.arches:
            matched = match_release_asset(pkg, arch_spec, release)
            upstream_name = matched["name"]
            unified_name = _unified_filename(pkg, arch_spec, upstream_name)
            dl_url = matched["download_url"]
            reported_size = matched["size_bytes"]

            if args.dry_run:
                size_str = f"{reported_size / 1024 / 1024:.2f} MiB" if reported_size else "source-tarball"
                print(
                    f"  - {arch_spec.arch:5s} -> 命中：{upstream_name} ({size_str}) "
                    f"[{matched['source']}] => 计划归档名：{unified_name}"
                )
                pkg_assets_manifest.append(
                    {
                        "arch": arch_spec.arch,
                        "filename": unified_name,
                        "upstream_asset": upstream_name,
                        "size_bytes": reported_size,
                        "source_type": matched["source"],
                        "alwaysdata_path": f"deps/{unified_name}",
                        "github_path": f"releases/download/{release_tag}/{unified_name}",
                    }
                )
                continue

            dest_path = out_dir / unified_name
            print(f"  - {arch_spec.arch:5s} 下载：{upstream_name} -> {unified_name}")
            actual_size = download_file(dl_url, dest_path)
            if reported_size and actual_size != reported_size:
                raise RuntimeError(
                    f"{unified_name} 下载字节数不一致：预期 {reported_size}，实际 {actual_size}"
                )

            with tempfile.TemporaryDirectory(prefix=f"vpshub_verify_{pkg.pkg_id}_") as tmp:
                tmp_dir = Path(tmp)
                files = extract_or_copy(dest_path, tmp_dir, pkg)
                if pkg.kind == "binary":
                    bin_path = _locate_binary(files, pkg)
                    verify_res = verify_binary_static(bin_path, arch_spec.arch)
                    print(
                        f"    静态验身通过 [{verify_res['method']}]：{bin_path.name} "
                        f"({verify_res['file_info'][:80]})"
                    )
                else:
                    verify_res = verify_shell_archive(files, pkg)
                    print(f"    归档校验通过 [{verify_res['method']}]：{verify_res['file_info']}")

            digest = sha256_file(dest_path)
            pkg_assets_manifest.append(
                {
                    "arch": arch_spec.arch,
                    "filename": unified_name,
                    "upstream_asset": upstream_name,
                    "sha256": digest,
                    "size_bytes": actual_size,
                    "static_verified": bool(verify_res["passed"]),
                    "verify_method": verify_res["method"],
                    "alwaysdata_path": f"deps/{unified_name}",
                    "github_path": f"releases/download/{release_tag}/{unified_name}",
                }
            )

        manifest_packages.append(
            {
                "id": pkg.pkg_id,
                "name": pkg.name,
                "version": pkg.tag,
                "repo": pkg.repo,
                "pinned": pkg.pinned,
                "flavor": pkg.flavor,
                "assets": pkg_assets_manifest,
            }
        )

    if args.dry_run:
        print("\nDRY-RUN 核对完成：全部 8 款官方稳定包与精确 Tag/资产均匹配成功！")
        return 0

    # 合并 M0.3 预留的自编译扩展清单（如 PHP 8.3.38、Aria2 1.37.0）
    if args.extra_manifest:
        extra = _load_extra_manifests(args.extra_manifest)
        existing_ids = {p["id"] for p in manifest_packages}
        for ep in extra:
            if ep["id"] in existing_ids:
                raise ValueError(f"扩展清单中的软件包 id 重复：{ep['id']}")
            manifest_packages.append(ep)
            existing_ids.add(ep["id"])
        print(f"\n已合并 {len(extra)} 个扩展软件包清单。")

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "release_tag": release_tag,
        "source_commit": source_commit,
        "signature_algorithm": "ed25519",
        "packages": manifest_packages,
    }
    manifest_path = out_dir / "deps-manifest.json"
    _write_json_atomic(manifest_path, manifest)

    total_bytes = sum(a["size_bytes"] for p in manifest_packages for a in p["assets"])
    print(f"\n清单已生成：{manifest_path}")
    print(f"软件包数：{len(manifest_packages)} | 资产总数：{sum(len(p['assets']) for p in manifest_packages)} | 总大小：{total_bytes / 1024 / 1024:.2f} MiB")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VPS Hub M0.2 官方稳定包采集与静态验身工具")
    parser.add_argument("--output-dir", default="dist/deps", help="资产与 deps-manifest.json 输出目录")
    parser.add_argument("--release-tag", default="deps-latest", help="目标 GitHub Release 标签（默认 deps-latest）")
    parser.add_argument("--source-commit", default="", help="写入清单的 git commit（默认读取 GITHUB_SHA）")
    parser.add_argument(
        "--extra-manifest",
        action="append",
        default=[],
        help="M0.3 扩展点：可重复传入自编译包清单 JSON（如 PHP 8.3.38、Aria2 1.37.0）",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="仅调用 GitHub API 校验 8 个精确 Tag 与资产匹配结果，不下载文件",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_build(args)
    except Exception as exc:
        print(f"\n[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
