#!/usr/bin/env python3
"""自动更新 VPS Hub 动态清单（dae-cdn-ips.md 与 aria2-trackers.md）及 SHA-256 校验文件。

安全原则：
1. 仅使用 Python 标准库，无第三方依赖。
2. Cloudflare / Fastly 每行均通过 ipaddress.ip_network(..., strict=False) 严格校验 CIDR 合法性且非空。
3. Aria2 Tracker 校验协议前缀（http/https/udp/ws/wss），去重后至少 10 条才允许写入。
4. dae-cdn-ips.md 中的 AKAMAI 手动维护区逐字节原样保留，写入前双重校验起止标记与内容一致性。
5. 任一拉取或校验失败立即退出，绝不覆盖现有文件；所有写盘均采用同目录临时文件 + 原子替换。
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

DEFAULT_CF_V4_URL = "https://www.cloudflare.com/ips-v4"
DEFAULT_CF_V6_URL = "https://www.cloudflare.com/ips-v6"
DEFAULT_FASTLY_URL = "https://api.fastly.com/public-ip-list"
DEFAULT_TRACKERS_URL = (
    "https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_best.txt"
)

ALLOWED_TRACKER_SCHEMES = ("http://", "https://", "udp://", "ws://", "wss://")
DEFAULT_MIN_TRACKERS = 10
USER_AGENT = "vpshub-update-lists/1.0 (+https://github.com/meijia115/2028vpshub)"

DAE_LIST_FILENAME = "dae-cdn-ips.md"
TRACKERS_LIST_FILENAME = "aria2-trackers.md"
SHA256_FILENAME = "lists-sha256.txt"


class ListUpdateError(RuntimeError):
    """清单拉取、解析或安全校验失败。"""


def marker_pair(section: str) -> tuple[str, str]:
    key = section.upper()
    return f"<!-- {key}:START -->", f"<!-- {key}:END -->"


def extract_section(content: str, section: str) -> str:
    """严格提取指定分区的起止标记之间的原文，要求起止标记各且仅出现一次。"""
    start_tag, end_tag = marker_pair(section)
    start_count = content.count(start_tag)
    end_count = content.count(end_tag)
    if start_count != 1 or end_count != 1:
        raise ListUpdateError(
            f"分区标记异常：{section}（{start_tag} 出现 {start_count} 次，{end_tag} 出现 {end_count} 次）"
        )
    start_idx = content.index(start_tag) + len(start_tag)
    end_idx = content.index(end_tag)
    if start_idx >= end_idx:
        raise ListUpdateError(f"分区标记顺序错误：{section} 的结束标记位于开始标记之前")
    return content[start_idx:end_idx]


def replace_section(content: str, section: str, new_inner: str) -> str:
    """仅替换指定分区起止标记之间的内容，不触碰任何其他分区。"""
    start_tag, end_tag = marker_pair(section)
    # 先复用 extract_section 做严格唯一性与顺序校验
    _ = extract_section(content, section)
    start_idx = content.index(start_tag) + len(start_tag)
    end_idx = content.index(end_tag)
    return content[:start_idx] + new_inner + content[end_idx:]


def format_code_block(lines: list[str]) -> str:
    return "\n```text\n" + "\n".join(lines) + "\n```\n"


def fetch_text(url: str, timeout: int) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ListUpdateError(f"不支持的抓取协议（仅允许 http/https）：{url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise ListUpdateError(f"拉取失败（HTTP {status}）：{url}")
            raw = resp.read()
    except urllib.error.URLError as exc:
        raise ListUpdateError(f"网络请求失败（{url}）：{exc}") from exc
    if not raw or not raw.strip():
        raise ListUpdateError(f"拉取结果为空：{url}")
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ListUpdateError(f"响应内容不是合法 UTF-8（{url}）：{exc}") from exc


def validate_cidrs(lines: list[str], source_name: str, expected_version: int | None = None) -> list[str]:
    """逐行用 ipaddress.ip_network(..., strict=False) 校验 CIDR 合法性并规范化去重排序。"""
    cleaned: list[str] = [line.strip() for line in lines if line.strip()]
    if not cleaned:
        raise ListUpdateError(f"{source_name} 未包含任何 CIDR 条目")

    networks = []
    seen = set()
    for line in cleaned:
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError as exc:
            raise ListUpdateError(f"{source_name} 包含非法 CIDR 数据：{line!r}") from exc
        if expected_version is not None and net.version != expected_version:
            raise ListUpdateError(
                f"{source_name} IP 版本不符：期望 IPv{expected_version}，实际为 {line!r}"
            )
        canonical = str(net)
        if canonical not in seen:
            seen.add(canonical)
            networks.append(net)

    networks.sort(key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    return [str(n) for n in networks]


def parse_fastly_json(body: str) -> tuple[list[str], list[str]]:
    try:
        data = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ListUpdateError(f"Fastly 响应不是合法 JSON：{exc}") from exc
    if not isinstance(data, dict):
        raise ListUpdateError("Fastly 响应根节点必须是 JSON 对象")

    v4_raw = data.get("addresses")
    v6_raw = data.get("ipv6_addresses")
    if not isinstance(v4_raw, list) or not all(isinstance(x, str) for x in v4_raw):
        raise ListUpdateError("Fastly 响应缺少合法的 addresses 字符串数组")
    if not isinstance(v6_raw, list) or not all(isinstance(x, str) for x in v6_raw):
        raise ListUpdateError("Fastly 响应缺少合法的 ipv6_addresses 字符串数组")

    v4 = validate_cidrs(v4_raw, "Fastly IPv4", expected_version=4)
    v6 = validate_cidrs(v6_raw, "Fastly IPv6", expected_version=6)
    return v4, v6


def validate_trackers(body: str, min_count: int) -> list[str]:
    """校验 Tracker URL 前缀并去重，数量不足 min_count 直接中止。"""
    deduped: list[str] = []
    seen = set()
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if not line.startswith(ALLOWED_TRACKER_SCHEMES):
            raise ListUpdateError(
                f"Aria2 Tracker 包含非法协议或脏数据：{line!r}"
            )
        if any(ch.isspace() for ch in line):
            raise ListUpdateError(f"Aria2 Tracker 行内包含非法空白字符：{line!r}")
        parsed = urllib.parse.urlsplit(line)
        if not parsed.netloc:
            raise ListUpdateError(f"Aria2 Tracker 缺少主机地址：{line!r}")
        if line not in seen:
            seen.add(line)
            deduped.append(line)

    if len(deduped) < min_count:
        raise ListUpdateError(
            f"Aria2 Tracker 有效去重数量不足：期望至少 {min_count} 条，实际 {len(deduped)} 条"
        )
    return deduped


def atomic_write_text(path: Path, content: str) -> None:
    """同目录临时文件 + fsync + os.replace 原子写入，避免中途出错损坏原文件。"""
    data = content.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            tmp_file.write(data)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def build_sha256_manifest(file_contents: dict[str, str]) -> str:
    lines = []
    for filename in sorted(file_contents.keys()):
        digest = hashlib.sha256(file_contents[filename].encode("utf-8")).hexdigest()
        lines.append(f"{digest}  {filename}")
    return "\n".join(lines) + "\n"


def normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def run_update(args: argparse.Namespace) -> int:
    lists_dir = Path(args.lists_dir).resolve()
    dae_path = lists_dir / DAE_LIST_FILENAME
    trackers_path = lists_dir / TRACKERS_LIST_FILENAME
    sha_path = lists_dir / SHA256_FILENAME

    if not dae_path.is_file():
        raise ListUpdateError(f"缺少现有清单文件：{dae_path}")
    if not trackers_path.is_file():
        raise ListUpdateError(f"缺少现有清单文件：{trackers_path}")

    original_dae = normalize_newlines(dae_path.read_text(encoding="utf-8"))
    original_trackers = normalize_newlines(trackers_path.read_text(encoding="utf-8"))
    original_sha = (
        normalize_newlines(sha_path.read_text(encoding="utf-8"))
        if sha_path.is_file()
        else ""
    )

    # 先锁存并校验 Akamai 手动区，若标记被破坏则根本不发网络请求直接报错中止
    original_akamai = extract_section(original_dae, "AKAMAI")
    _ = extract_section(original_dae, "CLOUDFLARE")
    _ = extract_section(original_dae, "FASTLY")
    _ = extract_section(original_trackers, "TRACKERS")

    # 1. 拉取并严格校验 Cloudflare
    cf_v4 = validate_cidrs(
        fetch_text(args.cloudflare_v4_url, args.timeout).splitlines(),
        "Cloudflare IPv4",
        expected_version=4,
    )
    cf_v6 = validate_cidrs(
        fetch_text(args.cloudflare_v6_url, args.timeout).splitlines(),
        "Cloudflare IPv6",
        expected_version=6,
    )
    cf_all = cf_v4 + cf_v6

    # 2. 拉取并严格校验 Fastly
    fastly_v4, fastly_v6 = parse_fastly_json(fetch_text(args.fastly_url, args.timeout))
    fastly_all = fastly_v4 + fastly_v6

    # 3. 拉取并严格校验 Aria2 Trackers
    trackers = validate_trackers(
        fetch_text(args.trackers_url, args.timeout),
        min_count=args.min_trackers,
    )

    # 4. 拼装新内容（只替换 CLOUDFLARE / FASTLY / TRACKERS，AKAMAI 绝不触碰）
    updated_dae = replace_section(original_dae, "CLOUDFLARE", format_code_block(cf_all))
    updated_dae = replace_section(updated_dae, "FASTLY", format_code_block(fastly_all))

    # 写盘前双重校验：AKAMAI 手动区必须逐字节完全一致
    after_akamai = extract_section(updated_dae, "AKAMAI")
    if after_akamai != original_akamai:
        raise ListUpdateError("安全拦截：检测到 AKAMAI 手动维护区发生变化，已中止写入")

    updated_trackers = replace_section(
        original_trackers, "TRACKERS", format_code_block(trackers)
    )

    updated_sha = build_sha256_manifest(
        {
            DAE_LIST_FILENAME: updated_dae,
            TRACKERS_LIST_FILENAME: updated_trackers,
        }
    )

    changed_files: list[str] = []
    if updated_dae != original_dae:
        changed_files.append(DAE_LIST_FILENAME)
    if updated_trackers != original_trackers:
        changed_files.append(TRACKERS_LIST_FILENAME)
    if updated_sha != original_sha:
        changed_files.append(SHA256_FILENAME)

    if not args.dry_run:
        if updated_dae != original_dae:
            atomic_write_text(dae_path, updated_dae)
        if updated_trackers != original_trackers:
            atomic_write_text(trackers_path, updated_trackers)
        if updated_sha != original_sha:
            atomic_write_text(sha_path, updated_sha)

    mode = "DRY-RUN" if args.dry_run else "UPDATED"
    print(f"[{mode}] Cloudflare: {len(cf_v4)} IPv4 + {len(cf_v6)} IPv6 = {len(cf_all)}")
    print(f"[{mode}] Fastly:     {len(fastly_v4)} IPv4 + {len(fastly_v6)} IPv6 = {len(fastly_all)}")
    print(f"[{mode}] Akamai:     OK (手动维护区逐字节一致，未改动)")
    print(f"[{mode}] Trackers:   {len(trackers)} (去重后，下限 {args.min_trackers})")
    print(
        f"[{mode}] Changed:    {', '.join(changed_files) if changed_files else '无变更'}"
    )
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="更新 VPS Hub 动态清单并生成 SHA-256 校验")
    parser.add_argument("--lists-dir", default="lists", help="清单目录路径（默认 lists）")
    parser.add_argument("--cloudflare-v4-url", default=DEFAULT_CF_V4_URL)
    parser.add_argument("--cloudflare-v6-url", default=DEFAULT_CF_V6_URL)
    parser.add_argument("--fastly-url", default=DEFAULT_FASTLY_URL)
    parser.add_argument("--trackers-url", default=DEFAULT_TRACKERS_URL)
    parser.add_argument("--min-trackers", type=int, default=DEFAULT_MIN_TRACKERS)
    parser.add_argument("--timeout", type=int, default=20)
    parser.add_argument("--dry-run", action="store_true", help="仅校验并预览，不写入文件")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        return run_update(parse_args(argv))
    except ListUpdateError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[ERROR] 未预期异常：{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
