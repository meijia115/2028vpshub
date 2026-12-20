#!/usr/bin/env python3
"""VPS Hub M0.3 扩展清单按软件包 ID 合并与产物一致性校验工具。

用途：
在 build-deps.yml 中，PHP 8.3.38 与 Aria2 1.37.0 由原生双架构矩阵（amd64 / arm64）
并行编译，各自产出 1 个 .tar.gz 与 1 份单架构清单 JSON。
由于 build_deps.py --extra-manifest 不允许重复的软件包 id，本脚本负责：
1. 将同 id 的多架构 JSON 合并为一个包含 amd64 + arm64 的完整包对象；
2. 校验包元数据一致、无重复架构或文件名、静态验身通过；
3. 若传入 --deps-dir，则强制核对每个被索引文件在磁盘存在且大小/SHA-256 完全一致；
4. 若传入 --expected-pkg（如 php:amd64,arm64），则强制核对所有预期包与架构齐全。
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

# 允许直接复用 build_deps.py 的校验工具
_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from build_deps import sha256_file  # noqa: E402

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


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


def _parse_expected_specs(raw_specs: list[str]) -> dict[str, set[str]]:
    expected: dict[str, set[str]] = {}
    for raw in raw_specs:
        if ":" not in raw:
            raise ValueError(f"--expected-pkg 格式无效（期望 id:arch1,arch2）：{raw!r}")
        pkg_id, arch_csv = raw.split(":", 1)
        pkg_id = pkg_id.strip()
        arches = {a.strip() for a in arch_csv.split(",") if a.strip()}
        if not pkg_id or not arches:
            raise ValueError(f"--expected-pkg 不能为空：{raw!r}")
        expected[pkg_id] = expected.get(pkg_id, set()) | arches
    return expected


def _load_package_entries(input_paths: list[Path]) -> list[tuple[Path, dict[str, Any]]]:
    entries: list[tuple[Path, dict[str, Any]]] = []
    for path in input_paths:
        if not path.is_file():
            raise FileNotFoundError(f"扩展清单文件不存在：{path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("packages"), list):
            for pkg in data["packages"]:
                if not isinstance(pkg, dict):
                    raise ValueError(f"{path} 中的 packages 元素不是 JSON 对象。")
                entries.append((path, pkg))
        elif isinstance(data, dict) and "id" in data:
            entries.append((path, data))
        else:
            raise ValueError(f"扩展清单格式无效（需包含 id 或 packages 数组）：{path}")
    return entries


def _validate_asset(asset: dict[str, Any], pkg_id: str, src_path: Path, deps_dir: Path | None) -> dict[str, Any]:
    for key in ("arch", "filename", "sha256", "size_bytes", "alwaysdata_path", "github_path"):
        if key not in asset:
            raise ValueError(f"{src_path} 中 {pkg_id} 缺少资产必需字段：{key}")

    arch = str(asset["arch"]).strip()
    filename = str(asset["filename"]).strip()
    digest = str(asset["sha256"]).strip().lower()
    size_bytes = int(asset["size_bytes"])

    if not arch:
        raise ValueError(f"{src_path} 中 {pkg_id} 的 arch 不能为空。")
    if not filename or filename in (".", "..") or not SAFE_FILENAME_RE.match(filename):
        raise ValueError(f"{src_path} 中 {pkg_id} 含非法文件名：{filename!r}")
    if not SHA256_RE.match(digest):
        raise ValueError(f"{src_path} 中 {pkg_id}/{filename} 的 SHA-256 格式无效：{digest!r}")
    if size_bytes <= 0:
        raise ValueError(f"{src_path} 中 {pkg_id}/{filename} 的 size_bytes 必须大于 0。")
    if not asset.get("static_verified"):
        raise ValueError(f"{src_path} 中 {pkg_id}/{filename} 未标记 static_verified=true。")

    if deps_dir is not None:
        asset_path = deps_dir / filename
        if not asset_path.is_file():
            raise FileNotFoundError(f"产物目录 {deps_dir} 中缺少清单引用的文件：{filename}")
        actual_size = asset_path.stat().st_size
        if actual_size != size_bytes:
            raise ValueError(f"{filename} 字节数不一致：清单 {size_bytes}，磁盘 {actual_size}")
        actual_sha = sha256_file(asset_path).lower()
        if actual_sha != digest:
            raise ValueError(f"{filename} SHA-256 不一致：清单 {digest}，磁盘 {actual_sha}")

    normalized = dict(asset)
    normalized["arch"] = arch
    normalized["filename"] = filename
    normalized["sha256"] = digest
    normalized["size_bytes"] = size_bytes
    return normalized


def merge_extra_manifests(
    input_paths: list[Path],
    output_dir: Path,
    *,
    deps_dir: Path | None = None,
    expected_specs: dict[str, set[str]] | None = None,
) -> list[Path]:
    if not input_paths:
        raise ValueError("未提供任何待合并的扩展清单 JSON。")

    merged: dict[str, dict[str, Any]] = {}
    seen_arches: dict[str, set[str]] = {}
    seen_filenames: set[str] = set()
    meta_keys = ("name", "version", "repo", "pinned", "flavor")

    for src_path, pkg in _load_package_entries(input_paths):
        pkg_id = str(pkg.get("id") or "").strip()
        if not pkg_id or not SAFE_FILENAME_RE.match(pkg_id):
            raise ValueError(f"{src_path} 中的软件包 id 非法：{pkg_id!r}")
        for key in ("name", "version", "assets"):
            if key not in pkg:
                raise ValueError(f"{src_path} 中 {pkg_id} 缺少必需字段：{key}")
        raw_assets = pkg["assets"]
        if not isinstance(raw_assets, list) or not raw_assets:
            raise ValueError(f"{src_path} 中 {pkg_id} 的 assets 必须为非空数组。")

        if pkg_id not in merged:
            base: dict[str, Any] = {
                "id": pkg_id,
                "name": str(pkg["name"]),
                "version": str(pkg["version"]),
                "repo": str(pkg.get("repo") or ""),
                "pinned": bool(pkg.get("pinned", False)),
                "flavor": str(pkg.get("flavor") or ""),
                "assets": [],
            }
            merged[pkg_id] = base
            seen_arches[pkg_id] = set()
        else:
            existing = merged[pkg_id]
            for mk in meta_keys:
                cand_val = pkg.get(mk, "" if mk in ("repo", "flavor") else False if mk == "pinned" else None)
                if existing.get(mk) != cand_val:
                    raise ValueError(
                        f"软件包 {pkg_id} 的字段 {mk} 在多架构清单中不一致："
                        f"{existing.get(mk)!r} vs {cand_val!r}（来源 {src_path}）"
                    )

        for raw_asset in raw_assets:
            if not isinstance(raw_asset, dict):
                raise ValueError(f"{src_path} 中 {pkg_id} 的 asset 不是 JSON 对象。")
            asset = _validate_asset(raw_asset, pkg_id, src_path, deps_dir)
            arch = asset["arch"]
            filename = asset["filename"]
            if arch in seen_arches[pkg_id]:
                raise ValueError(f"软件包 {pkg_id} 存在重复架构：{arch}（来源 {src_path}）")
            if filename in seen_filenames:
                raise ValueError(f"扩展清单中存在重复文件名：{filename}（来源 {src_path}）")
            seen_arches[pkg_id].add(arch)
            seen_filenames.add(filename)
            merged[pkg_id]["assets"].append(asset)

    # 排序确保输出可复现
    for pkg_id, obj in merged.items():
        obj["assets"].sort(key=lambda a: (a["arch"], a["filename"]))

    if expected_specs:
        for exp_id, exp_arches in sorted(expected_specs.items()):
            if exp_id not in merged:
                raise ValueError(f"缺少预期的自编译软件包清单：{exp_id}")
            actual_arches = seen_arches[exp_id]
            missing = sorted(exp_arches - actual_arches)
            if missing:
                raise ValueError(f"软件包 {exp_id} 缺少预期架构产物：{missing}（实际：{sorted(actual_arches)}）")

    output_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for pkg_id in sorted(merged.keys()):
        out_path = output_dir / f"{pkg_id}.json"
        _write_json_atomic(out_path, merged[pkg_id])
        written.append(out_path)
        arches_str = ", ".join(a["arch"] for a in merged[pkg_id]["assets"])
        print(f"合并完成：{pkg_id} ({merged[pkg_id]['version']}) [{arches_str}] -> {out_path}")

    return written


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VPS Hub M0.3 扩展清单合并与产物一致性校验工具")
    parser.add_argument("--input-dir", help="扫描该目录下所有 *.json 作为待合并单架构清单")
    parser.add_argument("--input", action="append", default=[], help="显式指定待合并 JSON 文件（可重复）")
    parser.add_argument("--output-dir", required=True, help="合并后输出目录（每个软件包一份 <id>.json）")
    parser.add_argument("--deps-dir", help="可选：校验清单引用的全部文件是否存在于该目录且大小/SHA-256 匹配")
    parser.add_argument(
        "--expected-pkg",
        action="append",
        default=[],
        help="可选：强制断言预期软件包与架构齐全，格式 id:arch1,arch2（可重复）",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    paths: list[Path] = [Path(p) for p in args.input]
    if args.input_dir:
        in_dir = Path(args.input_dir)
        if not in_dir.is_dir():
            print(f"[ERROR] 输入目录不存在：{in_dir}", file=sys.stderr)
            return 1
        paths.extend(sorted(p for p in in_dir.glob("*.json") if p.is_file()))

    # 去重并保持顺序
    unique_paths: list[Path] = []
    seen: set[Path] = set()
    for p in paths:
        rp = p.resolve()
        if rp not in seen:
            seen.add(rp)
            unique_paths.append(p)

    try:
        expected = _parse_expected_specs(args.expected_pkg) if args.expected_pkg else None
        deps_dir = Path(args.deps_dir) if args.deps_dir else None
        merge_extra_manifests(
            unique_paths,
            Path(args.output_dir),
            deps_dir=deps_dir,
            expected_specs=expected,
        )
        return 0
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
