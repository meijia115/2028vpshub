#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# VPS Hub 一键交互式安装脚本（支持脱离 GitHub 从 Alwaysdata 独立运行）
# 官方镜像：https://guitu.alwaysdata.net/install.sh
# GitHub  ：https://github.com/meijia115/2028vpshub
# ==============================================================================

# 与仓库 keys/ed25519_public.key 完全一致的 Ed25519 公钥（单行 Base64，解码后 32 字节）
VPSHUB_ED25519_PUB_B64="NEA/mAdSr5Q+cR8N/XIgthwAqpLkbcJU/3uEdT5Qdoc="
# RFC 8410 Ed25519 SubjectPublicKeyInfo 固定 12 字节 DER 前缀
VPSHUB_ED25519_SPKI_PREFIX_HEX="302a300506032b6570032100"

ALWAYSDATA_BASE="https://guitu.alwaysdata.net"
GITHUB_REPO="meijia115/2028vpshub"
DEPS_RELEASE_TAG="deps-latest"

PANEL_BIN="/usr/local/bin/vpshub"
PANEL_DATA_DIR="/var/lib/vpshub"
PANEL_UNIT="/etc/systemd/system/vpshub.service"

XRAY_BIN="/usr/local/bin/xray"
XRAY_CONF_DIR="/usr/local/etc/xray"
XRAY_CONF="${XRAY_CONF_DIR}/config.json"
XRAY_SHARE_DIR="/usr/local/share/xray"
XRAY_UNIT="/etc/systemd/system/xray.service"

CADDY_BIN="/usr/local/bin/caddy"
CADDY_CONF_DIR="/etc/caddy"
CADDY_CONF="${CADDY_CONF_DIR}/Caddyfile"
CADDY_UNIT="/etc/systemd/system/caddy.service"
ACME_WEBROOT="/var/www/_acme"

NFT_CONF="/etc/nftables.d/vpshub.nft"
NFT_MAIN_CONF="/etc/nftables.conf"

# 颜色输出（非 TTY 时自动关闭）
if [ -t 1 ]; then
  C_RESET="\033[0m"
  C_BOLD="\033[1m"
  C_GREEN="\033[32m"
  C_YELLOW="\033[33m"
  C_RED="\033[31m"
  C_CYAN="\033[36m"
else
  C_RESET=""
  C_BOLD=""
  C_GREEN=""
  C_YELLOW=""
  C_RED=""
  C_CYAN=""
fi

info()  { printf "%b[信息]%b %s\n" "${C_CYAN}" "${C_RESET}" "$*"; }
ok()    { printf "%b[成功]%b %s\n" "${C_GREEN}" "${C_RESET}" "$*"; }
warn()  { printf "%b[提醒]%b %s\n" "${C_YELLOW}" "${C_RESET}" "$*" >&2; }
err()   { printf "%b[错误]%b %s\n" "${C_RED}" "${C_RESET}" "$*" >&2; }

die() {
  err "$*"
  exit 1
}

# 终端通道与状态保护（确保 `curl -fsSL ... | bash` 管道及精简 PTY 下绝不因 stty 报错或中断失联）
TTY_FD_OPEN=0
SAVED_STTY=""
WORKDIR=""

cleanup_all() {
  if [ -n "${WORKDIR:-}" ] && [ -d "${WORKDIR}" ]; then
    rm -rf "${WORKDIR}" 2>/dev/null || true
  fi
  restore_tty
}

init_tty() {
  if [ "${TTY_FD_OPEN}" -eq 1 ]; then
    return 0
  fi
  if [ ! -r /dev/tty ] || [ ! -w /dev/tty ]; then
    die "当前环境无可用交互终端（/dev/tty 不可读或不可写），请在真实 SSH 终端中运行本脚本。"
  fi
  if ! exec 3<>/dev/tty 2>/dev/null; then
    die "无法打开交互终端 /dev/tty，请在真实 SSH 终端中运行本脚本。"
  fi
  TTY_FD_OPEN=1
  SAVED_STTY="$(stty -g <&3 2>/dev/null || true)"
  trap cleanup_all EXIT
  trap 'cleanup_all; exit 130' INT
  trap 'cleanup_all; exit 143' TERM
}

restore_tty() {
  if [ "${TTY_FD_OPEN}" -eq 1 ]; then
    if [ -n "${SAVED_STTY:-}" ]; then
      stty "${SAVED_STTY}" <&3 2>/dev/null || stty sane <&3 2>/dev/null || true
    else
      stty echo icanon <&3 2>/dev/null || true
    fi
    exec 3>&- 3<&- 2>/dev/null || true
    TTY_FD_OPEN=0
  fi
}

run_with_timeout() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "${secs}" "$@"
  else
    "$@"
  fi
}

# 统一从复用的 /dev/tty fd 3 读取交互输入，确保管道模式安全、EOF 不静默挂死、隐藏输入后自动恢复终端状态
read_tty() {
  local prompt="$1"
  local var_name="$2"
  local silent="${3:-0}"
  local input=""
  local rc=0

  init_tty
  printf "%s" "${prompt}" >&3 2>/dev/null || die "向终端输出提示失败（/dev/tty 已断开）。"

  if [ "${silent}" -eq 1 ]; then
    local pre_stty=""
    pre_stty="$(stty -g <&3 2>/dev/null || true)"
    IFS= read -r -s input <&3 || rc=$?
    if [ -n "${pre_stty}" ]; then
      stty "${pre_stty}" <&3 2>/dev/null || true
    else
      stty echo icanon <&3 2>/dev/null || true
    fi
    printf "\n" >&3 2>/dev/null || true
  else
    IFS= read -r input <&3 || rc=$?
  fi

  if [ "${rc}" -ne 0 ]; then
    die "从交互终端读取输入失败或已断开（EOF/退出码 ${rc}），安装已安全中止。"
  fi
  printf -v "${var_name}" "%s" "${input}"
}

check_root() {
  if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
      die "请使用 root 身份或通过 sudo 运行本安装脚本。"
    else
      die "当前不是 root 用户，请先切换为 root 后重试。"
    fi
  fi
}

check_os_and_arch() {
  if [ ! -r /etc/os-release ]; then
    die "无法识别操作系统（缺少 /etc/os-release）。仅支持 Debian 12+ 或 Ubuntu 24.04+。"
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  local os_id="${ID:-}"
  local ver_id="${VERSION_ID:-0}"
  local ver_major="${ver_id%%.*}"

  case "${os_id}" in
    debian)
      if [ "${ver_major}" -lt 12 ] 2>/dev/null; then
        die "检测到 Debian ${ver_id}，版本过低。VPS Hub 仅支持 Debian 12 及以上。"
      fi
      ;;
    ubuntu)
      if [ "${ver_major}" -lt 24 ] 2>/dev/null; then
        die "检测到 Ubuntu ${ver_id}，版本过低。VPS Hub 仅支持 Ubuntu 24.04 及以上。"
      fi
      ;;
    *)
      die "检测到不支持的系统：${PRETTY_NAME:-${os_id}}。仅支持 Debian 12+ 或 Ubuntu 24.04+。"
      ;;
  esac

  case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
      die "检测到不支持的 CPU 架构：$(uname -m)。仅支持 amd64 与 arm64。"
      ;;
  esac

  ok "系统环境检测通过：${PRETTY_NAME:-${os_id} ${ver_id}} | 架构：${ARCH}"
}

restore_apt_backup() {
  local backup_dir="$1"
  local apt_dir="$2"
  local manifest="${backup_dir}/manifest.txt"
  [ -f "${manifest}" ] || return 1

  while IFS='|' read -r status relpath; do
    [ -n "${relpath}" ] || continue
    local dst="${apt_dir}/${relpath}"
    if [ "${status}" = "EXISTED" ] && [ -f "${backup_dir}/${relpath}" ]; then
      mkdir -p "$(dirname "${dst}")"
      cp -a "${backup_dir}/${relpath}" "${dst}"
    elif [ "${status}" = "CREATED" ]; then
      rm -f "${dst}"
    fi
  done < "${manifest}"
}

comment_out_official_list_lines() {
  local file="$1"
  local os_id="$2"
  [ -f "${file}" ] || return 0
  python3 - "${file}" "${os_id}" <<'PY'
import re, sys
from pathlib import Path

path = Path(sys.argv[1])
os_id = sys.argv[2]
if os_id == "debian":
    pat = re.compile(r"(deb\.debian\.org|security\.debian\.org|ftp\.[a-z.]*debian\.org)", re.I)
else:
    pat = re.compile(r"(archive\.ubuntu\.com|security\.ubuntu\.com|ports\.ubuntu\.com|mirrors\.ocf\.berkeley\.edu/ubuntu)", re.I)

lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
out = []
changed = False
for line in lines:
    stripped = line.lstrip()
    if stripped and not stripped.startswith("#") and re.match(r"^deb(-src)?\s+", stripped) and pat.search(stripped):
        out.append("# [vpshub-backup-disabled] " + line)
        changed = True
    else:
        out.append(line)
if changed:
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
}

switch_to_non_cdn_apt_source() {
  local apt_dir="${VPSHUB_APT_DIR:-/etc/apt}"
  local ca_bundle="${VPSHUB_CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
  local os_release="${VPSHUB_OS_RELEASE:-/etc/os-release}"
  local apt_cmd="${VPSHUB_APT_GET_BIN:-apt-get}"
  local arch="${ARCH:-}"

  if [ ! -r "${os_release}" ]; then
    warn "未找到 ${os_release}，跳过非 CDN APT 源切换。"
    return 1
  fi
  local os_id="" ver_id="" codename=""
  # shellcheck disable=SC1090
  os_id="$(. "${os_release}" && printf '%s' "${ID:-}")"
  # shellcheck disable=SC1090
  ver_id="$(. "${os_release}" && printf '%s' "${VERSION_ID:-}")"
  # shellcheck disable=SC1090
  codename="$(. "${os_release}" && printf '%s' "${VERSION_CODENAME:-}")"

  if [ -z "${codename}" ]; then
    case "${os_id}:${ver_id}" in
      debian:12*) codename="bookworm" ;;
      debian:13*) codename="trixie" ;;
      ubuntu:24.04*) codename="noble" ;;
    esac
  fi
  if [ -z "${codename}" ]; then
    warn "无法识别当前系统发行版代号（ID=${os_id}, VERSION_ID=${ver_id}），跳过 APT 源切换。"
    return 1
  fi

  if [ -z "${arch}" ]; then
    case "$(uname -m)" in
      x86_64|amd64) arch="amd64" ;;
      aarch64|arm64) arch="arm64" ;;
      *) arch="amd64" ;;
    esac
  fi

  local proto="https"
  if [ ! -s "${ca_bundle}" ]; then
    proto="http"
    warn "未检测到 ${ca_bundle}，临时回退使用 http:// + Signed-By GPG 强校验以防止首次 TLS 证书缺失死锁。"
  fi

  local mirror_host="mirrors.ocf.berkeley.edu"
  local main_uri="" sec_uri="" suites="" sec_suites="" components="" keyring=""
  case "${os_id}" in
    debian)
      main_uri="${proto}://${mirror_host}/debian"
      sec_uri="${proto}://${mirror_host}/debian-security"
      suites="${codename} ${codename}-updates"
      sec_suites="${codename}-security"
      components="main contrib non-free non-free-firmware"
      keyring="/usr/share/keyrings/debian-archive-keyring.gpg"
      ;;
    ubuntu)
      if [ "${arch}" = "arm64" ]; then
        main_uri="${proto}://${mirror_host}/ubuntu-ports"
      else
        main_uri="${proto}://${mirror_host}/ubuntu"
      fi
      sec_uri="${main_uri}"
      suites="${codename} ${codename}-updates ${codename}-backports ${codename}-security"
      sec_suites=""
      components="main restricted universe multiverse"
      keyring="/usr/share/keyrings/ubuntu-archive-keyring.gpg"
      ;;
    *)
      warn "暂不支持为 ${os_id} 自动切换非 CDN 镜像源。"
      return 1
      ;;
  esac

  mkdir -p "${apt_dir}/sources.list.d" "${apt_dir}/apt.conf.d"
  local backup_dir="${apt_dir}/vpshub-backup-$(date +%Y%m%d%H%M%S)"
  if [ -e "${backup_dir}" ]; then
    backup_dir="$(mktemp -d "${apt_dir}/vpshub-backup-$(date +%Y%m%d%H%M%S)-XXXXXX")"
  else
    mkdir -p "${backup_dir}"
  fi
  local manifest="${backup_dir}/manifest.txt"
  : > "${manifest}"

  local candidates=(
    "sources.list"
    "sources.list.d/debian.sources"
    "sources.list.d/debian.list"
    "sources.list.d/ubuntu.sources"
    "sources.list.d/ubuntu.list"
    "apt.conf.d/99vpshub-force-ipv4"
  )
  local rel src
  for rel in "${candidates[@]}"; do
    src="${apt_dir}/${rel}"
    if [ -f "${src}" ]; then
      mkdir -p "$(dirname "${backup_dir}/${rel}")"
      cp -a "${src}" "${backup_dir}/${rel}"
      printf 'EXISTED|%s\n' "${rel}" >> "${manifest}"
    fi
  done

  local ipv4_conf="${apt_dir}/apt.conf.d/99vpshub-force-ipv4"
  if [ ! -f "${ipv4_conf}" ]; then
    printf 'CREATED|apt.conf.d/99vpshub-force-ipv4\n' >> "${manifest}"
  fi

  local deb822_file="${apt_dir}/sources.list.d/${os_id}.sources"
  local list_dropin="${apt_dir}/sources.list.d/${os_id}.list"
  local main_list="${apt_dir}/sources.list"

  if [ -f "${deb822_file}" ]; then
    info "检测到 DEB822 格式（${deb822_file}），正在切换至 ${main_uri}..."
    if [ "${os_id}" = "debian" ]; then
      cat > "${deb822_file}" <<EOF
Types: deb
URIs: ${main_uri}
Suites: ${suites}
Components: ${components}
Signed-By: ${keyring}

Types: deb
URIs: ${sec_uri}
Suites: ${sec_suites}
Components: ${components}
Signed-By: ${keyring}
EOF
    else
      cat > "${deb822_file}" <<EOF
Types: deb
URIs: ${main_uri}
Suites: ${suites}
Components: ${components}
Signed-By: ${keyring}
EOF
    fi
    comment_out_official_list_lines "${main_list}" "${os_id}"
    comment_out_official_list_lines "${list_dropin}" "${os_id}"
  else
    local target_list="${main_list}"
    if [ -f "${list_dropin}" ] && [ ! -s "${main_list}" ]; then
      target_list="${list_dropin}"
    fi
    if [ ! -f "${target_list}" ]; then
      local rel_target="sources.list"
      [ "${target_list}" = "${list_dropin}" ] && rel_target="sources.list.d/${os_id}.list"
      printf 'CREATED|%s\n' "${rel_target}" >> "${manifest}"
    fi
    info "检测到传统 sources.list 格式（${target_list}），正在切换至 ${main_uri}..."
    if [ "${os_id}" = "debian" ]; then
      cat > "${target_list}" <<EOF
# Managed by VPS Hub (non-CDN direct mirror; backup: ${backup_dir})
deb [signed-by=${keyring}] ${main_uri} ${codename} ${components}
deb [signed-by=${keyring}] ${main_uri} ${codename}-updates ${components}
deb [signed-by=${keyring}] ${sec_uri} ${codename}-security ${components}
EOF
    else
      cat > "${target_list}" <<EOF
# Managed by VPS Hub (non-CDN direct mirror; backup: ${backup_dir})
deb [signed-by=${keyring}] ${main_uri} ${codename} ${components}
deb [signed-by=${keyring}] ${main_uri} ${codename}-updates ${components}
deb [signed-by=${keyring}] ${main_uri} ${codename}-backports ${components}
deb [signed-by=${keyring}] ${main_uri} ${codename}-security ${components}
EOF
    fi
    if [ "${target_list}" = "${main_list}" ]; then
      comment_out_official_list_lines "${list_dropin}" "${os_id}"
    fi
  fi

  cat > "${ipv4_conf}" <<'EOF'
Acquire::ForceIPv4 "true";
EOF

  info "正在执行 apt-get update 校验直连镜像源（强制 IPv4）..."
  export DEBIAN_FRONTEND=noninteractive
  if run_with_timeout 120 "${apt_cmd}" update -y -o Acquire::ForceIPv4=true -o Acquire::Retries=2 </dev/null; then
    ok "已切换至非 CDN 直连镜像源（${main_uri}，协议 ${proto}，已开启 Acquire::ForceIPv4=true）。原配置备份于：${backup_dir}"
    return 0
  fi

  warn "切换到 ${main_uri} 后 apt-get update 校验失败，正在自动回滚原 APT 源配置..."
  restore_apt_backup "${backup_dir}" "${apt_dir}" || true
  warn "已从备份恢复原 APT 源配置（备份目录保留在：${backup_dir}）。将继续保留原源运行。"
  return 1
}

maybe_switch_non_cdn_apt_source() {
  local want="${VPSHUB_USE_DIRECT_MIRROR:-}"
  if [ -n "${want}" ]; then
    case "${want}" in
      [Yy]|[Yy][Ee][Ss]|1)
        switch_to_non_cdn_apt_source || true
        return 0
        ;;
      *)
        info "已按 VPSHUB_USE_DIRECT_MIRROR=${want} 跳过非 CDN APT 源切换。"
        return 0
        ;;
    esac
  fi

  if [ "${VPSHUB_NONINTERACTIVE:-0}" = "1" ]; then
    return 0
  fi
  if [ ! -r /dev/tty ] || [ ! -w /dev/tty ]; then
    return 0
  fi

  echo ""
  echo "------------------------------------------------------------"
  echo "  可选：切换不含 CDN 的直连 APT 系统镜像源（强制 IPv4）"
  echo "  Debian 12/13 与 Ubuntu 24.04 将使用 mirrors.ocf.berkeley.edu"
  echo "  （自动备份原配置，兼容 DEB822 .sources 与 sources.list）"
  echo "------------------------------------------------------------"
  local ans=""
  read_tty "是否切换不含 CDN 的 APT 源？[y/N，默认 N]: " ans
  case "${ans:-N}" in
    [Yy]|[Yy][Ee][Ss])
      switch_to_non_cdn_apt_source || true
      ;;
    *)
      info "保持系统原有 APT 源不变。"
      ;;
  esac
}

ensure_base_packages() {
  local missing=()

  command -v curl >/dev/null 2>&1     || missing+=("curl")
  command -v openssl >/dev/null 2>&1  || missing+=("openssl")
  command -v python3 >/dev/null 2>&1  || missing+=("python3")
  command -v unzip >/dev/null 2>&1    || missing+=("unzip")
  command -v tar >/dev/null 2>&1      || missing+=("tar")
  command -v nft >/dev/null 2>&1      || missing+=("nftables")
  command -v ss >/dev/null 2>&1       || missing+=("iproute2")

  if [ ! -f /etc/ssl/certs/ca-certificates.crt ] && ! dpkg -s ca-certificates >/dev/null 2>&1; then
    missing+=("ca-certificates")
  fi

  if [ "${#missing[@]}" -eq 0 ]; then
    ok "基础依赖命令检查齐全（curl / openssl / python3 / unzip / tar / nft / ca-certificates）。"
    return 0
  fi

  info "检测到缺少以下基础依赖包：${missing[*]}，正在自动补齐..."
  export DEBIAN_FRONTEND=noninteractive
  run_with_timeout 180 apt-get update -y -o Acquire::Retries=2 </dev/null
  run_with_timeout 180 apt-get install -y --no-install-recommends -o Acquire::Retries=2 "${missing[@]}" </dev/null
  ok "基础依赖补齐完成。"
}

other_source() {
  if [ "$1" = "alwaysdata" ]; then
    echo "github"
  else
    echo "alwaysdata"
  fi
}

source_label() {
  if [ "$1" = "alwaysdata" ]; then
    echo "Alwaysdata（${ALWAYSDATA_BASE}/）"
  else
    echo "GitHub Releases（${GITHUB_REPO}）"
  fi
}

ask_switch_source() {
  local failed_src="$1"
  local reason="$2"
  local fallback_src
  fallback_src="$(other_source "${failed_src}")"

  echo ""
  warn "从 $(source_label "${failed_src}") 拉取失败：${reason}"
  warn "遵循安全与防扣费红线，脚本绝不静默切换下载源。"
  local ans=""
  read_tty "是否临时切换到另一源 $(source_label "${fallback_src}") 重试？[y/N] " ans
  case "${ans:-N}" in
    [Yy]|[Yy][Ee][Ss]) return 0 ;;
    *) return 1 ;;
  esac
}

verify_ed25519_sig() {
  local data_file="$1"
  local sig_file="$2"
  local workdir="$3"
  local pub_der="${workdir}/vpshub_pub.der"
  local sig_bin="${workdir}/manifest_sig.bin"

  rm -f "${pub_der}" "${sig_bin}"
  if ! python3 - "${VPSHUB_ED25519_PUB_B64}" "${VPSHUB_ED25519_SPKI_PREFIX_HEX}" "${sig_file}" "${pub_der}" "${sig_bin}" <<'PY'
import base64
import binascii
import sys
from pathlib import Path

pub_b64, prefix_hex, sig_path, out_pub, out_sig = sys.argv[1:6]
pub_raw = base64.b64decode("".join(pub_b64.split()), validate=True)
if len(pub_raw) != 32:
    raise SystemExit("内置 Ed25519 公钥长度异常（必须为 32 字节）")
prefix = bytes.fromhex(prefix_hex)
if len(prefix) != 12:
    raise SystemExit("Ed25519 SPKI DER 前缀长度异常（必须为 12 字节）")
sig_text = Path(sig_path).read_text(encoding="utf-8")
sig_clean = "".join(sig_text.strip().split())
try:
    sig_raw = base64.b64decode(sig_clean, validate=True)
except (binascii.Error, ValueError) as exc:
    raise SystemExit(f"签名文件不是合法 Base64：{exc}")
if len(sig_raw) != 64:
    raise SystemExit(f"Ed25519 签名长度异常：预期 64 字节，实际 {len(sig_raw)} 字节")
Path(out_pub).write_bytes(prefix + pub_raw)
Path(out_sig).write_bytes(sig_raw)
PY
  then
    rm -f "${pub_der}" "${sig_bin}"
    return 1
  fi

  if ! openssl pkeyutl -verify -pubin -inkey "${pub_der}" -keyform DER -rawin -in "${data_file}" -sigfile "${sig_bin}" >/dev/null 2>&1; then
    rm -f "${pub_der}" "${sig_bin}"
    err "Ed25519 签名校验失败！文件可能被篡改或公钥不匹配。"
    return 1
  fi
  rm -f "${pub_der}" "${sig_bin}"
  return 0
}

verify_sha256() {
  local target_file="$1"
  local expected="$2"
  local actual
  actual="$(sha256sum "${target_file}" | awk '{print $1}')"
  if [ "${actual}" != "${expected}" ]; then
    err "SHA-256 校验失败：${target_file}（预期 ${expected}，实际 ${actual}）"
    return 1
  fi
  return 0
}

manifest_url() {
  local src="$1"
  local kind="$2"   # panel | deps
  local file="$3"
  if [ "${src}" = "alwaysdata" ]; then
    echo "${ALWAYSDATA_BASE}/${kind}/${file}"
  else
    if [ "${kind}" = "panel" ]; then
      echo "https://github.com/${GITHUB_REPO}/releases/latest/download/${file}"
    else
      echo "https://github.com/${GITHUB_REPO}/releases/download/${DEPS_RELEASE_TAG}/${file}"
    fi
  fi
}

asset_url() {
  local src="$1"
  local ad_path="$2"
  local gh_path="$3"
  if [ "${src}" = "alwaysdata" ]; then
    echo "${ALWAYSDATA_BASE}/${ad_path}"
  else
    echo "https://github.com/${GITHUB_REPO}/${gh_path}"
  fi
}

fetch_and_verify_manifest() {
  local kind="$1"       # panel | deps
  local active_src="$2" # alwaysdata | github
  local workdir="$3"
  local json_name="${kind}-manifest.json"
  local sig_name="${kind}-manifest.sig"
  local m_url s_url

  m_url="$(manifest_url "${active_src}" "${kind}" "${json_name}")"
  s_url="$(manifest_url "${active_src}" "${kind}" "${sig_name}")"

  info "正在从 $(source_label "${active_src}") 拉取 ${json_name} 与签名..."
  if ! curl -fsSL --connect-timeout 15 --max-time 60 -o "${workdir}/${json_name}" "${m_url}"; then
    return 1
  fi
  if ! curl -fsSL --connect-timeout 15 --max-time 60 -o "${workdir}/${sig_name}" "${s_url}"; then
    return 2
  fi
  if ! verify_ed25519_sig "${workdir}/${json_name}" "${workdir}/${sig_name}" "${workdir}"; then
    return 3
  fi
  return 0
}

download_verified_asset() {
  local label="$1"
  local ad_path="$2"
  local gh_path="$3"
  local expected_sha="$4"
  local dest="$5"
  local src="$ACTIVE_SRC"
  local url

  url="$(asset_url "${src}" "${ad_path}" "${gh_path}")"
  info "正在下载 ${label}：${url}"
  if ! curl -fsSL --connect-timeout 15 --max-time 300 -o "${dest}" "${url}"; then
    if ask_switch_source "${src}" "下载 ${label} 失败"; then
      src="$(other_source "${src}")"
      url="$(asset_url "${src}" "${ad_path}" "${gh_path}")"
      info "正在从备用源临时下载 ${label}：${url}"
      curl -fsSL --connect-timeout 15 --max-time 300 -o "${dest}" "${url}" || die "备用源下载 ${label} 仍失败，安装中止。"
    else
      die "用户取消切换下载源，安装中止。"
    fi
  fi

  verify_sha256 "${dest}" "${expected_sha}" || die "${label} 哈希校验未通过，已拦截安装。"
  ok "${label} 下载及 SHA-256 校验通过。"
}

choose_preferred_source() {
  echo ""
  echo "============================================================"
  echo "  请选择 VPS Hub 首选下载源（将写入面板配置持久化保存）"
  echo "============================================================"
  echo "  1) Alwaysdata（https://guitu.alwaysdata.net/，不走 CDN，防额外扣费，默认回车推荐）"
  echo "  2) GitHub Releases（https://github.com/${GITHUB_REPO}）"
  echo ""
  local choice=""
  read_tty "请输入编号 [1-2，默认 1]: " choice
  case "${choice:-1}" in
    1|"") PREFERRED_SRC="alwaysdata" ;;
    2)    PREFERRED_SRC="github" ;;
    *)
      warn "输入无效，已使用默认推荐源 Alwaysdata。"
      PREFERRED_SRC="alwaysdata"
      ;;
  esac
  ACTIVE_SRC="${PREFERRED_SRC}"
  ok "已选定首选下载源：$(source_label "${PREFERRED_SRC}")"
}

check_existing_install() {
  INSTALL_MODE="fresh"
  if [ -x "${PANEL_BIN}" ] || [ -f "${PANEL_DATA_DIR}/vpshub.db" ]; then
    echo ""
    echo "============================================================"
    echo "  检测到本机已安装过 VPS Hub"
    echo "============================================================"
    echo "  1) 保留现有数据与配置进行升级（推荐）"
    echo "  2) 覆盖重装（清空面板数据库与账号配置，需二次确认）"
    echo "  3) 取消退出"
    echo ""
    local ans=""
    read_tty "请选择操作编号 [1-3，默认 1]: " ans
    case "${ans:-1}" in
      1|"")
        INSTALL_MODE="upgrade"
        ok "已选择：保留数据升级。"
        ;;
      2)
        local confirm=""
        read_tty "覆盖重装将清空面板账号、端口与配置，请输入大写 REINSTALL 确认: " confirm
        if [ "${confirm}" != "REINSTALL" ]; then
          die "未确认覆盖重装，已安全退出。"
        fi
        INSTALL_MODE="reinstall"
        warn "已确认覆盖重装，将在部署前清理旧面板数据库。"
        ;;
      3)
        info "已取消安装。"
        exit 0
        ;;
      *)
        die "选项无效，已退出。"
        ;;
    esac
  fi
}

check_ports_available() {
  info "正在执行核心端口（80 / 443 / 8443）占用预检..."
  local conflicts=()
  local port line proc_name

  for port in 80 443 8443; do
    line="$(run_with_timeout 3 ss -tlnpH "sport = :${port}" </dev/null 2>/dev/null || true)"
    if [ -n "${line}" ]; then
      proc_name="$(echo "${line}" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p' | head -n 1)"
      [ -z "${proc_name}" ] && proc_name="未知进程"
      # 升级模式下放行本机已安装的 caddy/xray
      if [ "${INSTALL_MODE}" = "upgrade" ] && { [ "${proc_name}" = "caddy" ] || [ "${proc_name}" = "xray" ]; }; then
        continue
      fi
      conflicts+=("TCP ${port} -> 被 ${proc_name} 占用")
    fi
  done

  if [ "${#conflicts[@]}" -eq 0 ]; then
    ok "端口 80 / 443 / 8443 预检通过，无外部冲突。"
    return 0
  fi

  echo ""
  warn "检测到以下核心端口已被其他程序占用："
  for c in "${conflicts[@]}"; do
    printf "  - %s\n" "${c}" >&2
  done
  echo ""
  warn "VPS Hub 固定拓扑：TCP 443 归 Xray，TCP 8443 与 TCP 80 归 Caddy。"
  local cont=""
  read_tty "建议先停止上述冲突服务后再安装。是否仍强制继续？[y/N] " cont
  case "${cont:-N}" in
    [Yy]|[Yy][Ee][Ss])
      warn "已按用户确认继续执行，如端口被占用，相关服务启动可能会失败。"
      ;;
    *)
      die "已取消安装。请先停止占用 80/443/8443 的服务（如 nginx / apache2）后再重试。"
      ;;
  esac
}

random_port() {
  local out=""
  out="$(run_with_timeout 5 python3 - </dev/null <<'PY' 2>/dev/null || true
import random, socket
for _ in range(100):
    p = random.randint(20000, 60000)
    if p in (80, 443, 8443):
        continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("0.0.0.0", p))
            print(p)
            raise SystemExit(0)
        except OSError:
            continue
print(18443)
PY
)"
  if [[ "${out}" =~ ^[0-9]+$ ]] && [ "${out}" -ge 1024 ] && [ "${out}" -le 65535 ] && [ "${out}" -ne 8443 ]; then
    echo "${out}"
    return 0
  fi
  echo $(( 20000 + (RANDOM % 35000) ))
}

random_entry_path() {
  local out=""
  out="$(run_with_timeout 5 python3 - </dev/null <<'PY' 2>/dev/null || true
import secrets, string
alphabet = string.ascii_lowercase + string.digits
print("/" + "".join(secrets.choice(alphabet) for _ in range(10)))
PY
)"
  if [[ "${out}" =~ ^/[a-z0-9]{6,}$ ]]; then
    echo "${out}"
    return 0
  fi
  if command -v openssl >/dev/null 2>&1; then
    out="$(run_with_timeout 3 openssl rand -hex 5 </dev/null 2>/dev/null || true)"
    if [ -n "${out}" ]; then
      echo "/${out}"
      return 0
    fi
  fi
  echo "/vh$(date +%s)${RANDOM}"
}

random_strong_password() {
  local out=""
  out="$(run_with_timeout 5 python3 - </dev/null <<'PY' 2>/dev/null || true
import secrets, string
low = string.ascii_lowercase
up = string.ascii_uppercase
dig = string.digits
pool = low + up + dig + "@#_-!"
chars = [secrets.choice(low), secrets.choice(up), secrets.choice(dig), secrets.choice("@#_-!")]
chars += [secrets.choice(pool) for _ in range(12)]
secrets.SystemRandom().shuffle(chars)
print("".join(chars))
PY
)"
  if [ "${#out}" -ge 12 ]; then
    echo "${out}"
    return 0
  fi
  if command -v openssl >/dev/null 2>&1; then
    out="$(run_with_timeout 3 openssl rand -base64 18 </dev/null 2>/dev/null | tr -d '+/=\n' | cut -c1-16 || true)"
    if [ "${#out}" -ge 12 ]; then
      echo "${out}A1!"
      return 0
    fi
  fi
  die "随机密码生成超时失败，请手动输入一个 ≥8 位的密码后重试。"
}

prompt_security_config() {
  echo ""
  echo "============================================================"
  echo "  交互式面板安全配置（直接回车即可使用随机/推荐默认值）"
  echo "============================================================"
  info "正在生成默认随机端口与安全入口路径..."

  local def_port def_path
  def_port="$(random_port)"
  def_path="$(random_entry_path)"

  local input_port=""
  while true; do
    read_tty "1) 面板监听端口 [1024-65535，默认随机 ${def_port}]: " input_port
    input_port="${input_port:-${def_port}}"
    if [[ "${input_port}" =~ ^[0-9]+$ ]] && [ "${input_port}" -ge 1024 ] && [ "${input_port}" -le 65535 ]; then
      if [ "${input_port}" -eq 8443 ]; then
        warn "端口 8443 专供 Caddy 本机回落使用，请换一个端口。"
        continue
      fi
      if run_with_timeout 3 ss -tlnH "sport = :${input_port}" </dev/null 2>/dev/null | grep -q .; then
        warn "端口 ${input_port} 当前已被占用，请换一个端口。"
        continue
      fi
      PANEL_PORT="${input_port}"
      break
    fi
    warn "端口格式无效，请输入 1024–65535 之间的数字。"
  done

  local input_path=""
  while true; do
    read_tty "2) 面板安全入口路径 [如 /my-panel，默认随机 ${def_path}]: " input_path
    input_path="${input_path:-${def_path}}"
    [[ "${input_path}" != /* ]] && input_path="/${input_path}"
    input_path="${input_path%/}"
    if [ -z "${input_path}" ] || [ "${input_path}" = "/" ]; then
      warn "入口路径不能是根路径 /。"
      continue
    fi
    if [[ "${input_path}" == *".."* ]] || [[ "${input_path}" == *"//"* ]]; then
      warn "入口路径不能包含 .. 或连续斜杠。"
      continue
    fi
    PANEL_ENTRY_PATH="${input_path}"
    break
  done

  local input_user=""
  while true; do
    read_tty "3) 管理员用户名 [默认 admin]: " input_user
    input_user="${input_user:-admin}"
    if [[ "${input_user}" =~ ^[A-Za-z0-9._-]{3,32}$ ]]; then
      ADMIN_USER="${input_user}"
      break
    fi
    warn "用户名须为 3–32 位，且只能包含字母、数字、点、下划线或短横线。"
  done

  local input_pass=""
  ADMIN_PASS_GENERATED=0
  while true; do
    read_tty "4) 管理员密码 [隐藏输入，≥8 位，直接回车自动生成强密码]: " input_pass 1
    if [ -z "${input_pass}" ]; then
      ADMIN_PASS="$(random_strong_password)"
      ADMIN_PASS_GENERATED=1
      break
    fi
    if [ "${#input_pass}" -lt 8 ]; then
      warn "密码长度至少需要 8 位，请重新输入或直接回车自动生成。"
      continue
    fi
    local pw_bytes
    pw_bytes="$(printf '%s' "${input_pass}" | wc -c)"
    if [ "${pw_bytes}" -gt 72 ]; then
      warn "密码 UTF-8 字节长度不能超过 72 字节（bcrypt 算法上限），请缩短后再试。"
      continue
    fi
    ADMIN_PASS="${input_pass}"
    break
  done
}

detect_public_ip() {
  local ip=""
  ip="$(run_with_timeout 6 curl -fsSL -4 --connect-timeout 3 --max-time 5 https://api.ipify.org </dev/null 2>/dev/null || true)"
  if [ -z "${ip}" ]; then
    ip="$(run_with_timeout 6 curl -fsSL -4 --connect-timeout 3 --max-time 5 https://ifconfig.me </dev/null 2>/dev/null || true)"
  fi
  if [ -z "${ip}" ]; then
    ip="$(run_with_timeout 3 hostname -I </dev/null 2>/dev/null | awk '{print $1}' || true)"
  fi
  echo "${ip}"
}

detect_ssh_ports() {
  run_with_timeout 5 python3 - </dev/null <<'PY' 2>/dev/null || echo "22"
import glob, os, re

ports = set()

def scan_file(path):
    if not os.path.isfile(path):
        return
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.lower().startswith("match "):
                    break
                m = re.match(r"(?i)^port\s+(\d+)\b", line)
                if m:
                    p = int(m.group(1))
                    if 1 <= p <= 65535:
                        ports.add(p)
    except OSError:
        pass

scan_file("/etc/ssh/sshd_config")
for cfg in sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
    scan_file(cfg)

conn = os.environ.get("SSH_CONNECTION", "").split()
if len(conn) >= 4 and conn[3].isdigit():
    p = int(conn[3])
    if 1 <= p <= 65535:
        ports.add(p)

if not ports:
    ports.add(22)

print(" ".join(str(p) for p in sorted(ports)))
PY
}

setup_nftables() {
  local panel_port="$1"
  local ssh_ports
  ssh_ports="$(detect_ssh_ports)"

  if [ "${INSTALL_MODE}" = "upgrade" ] && [ -f "${NFT_CONF}" ]; then
    info "升级模式：保留现有防火墙规则文件 ${NFT_CONF}。"
    return 0
  fi

  info "正在初始化 nftables 独立防火墙表（table inet vpshub），锁定 SSH(${ssh_ports}) 与面板(${panel_port})..."
  mkdir -p /etc/nftables.d

  local tmp_nft="${WORKDIR}/vpshub.nft"
  {
    echo "#!/usr/sbin/nft -f"
    echo "# Generated by VPS Hub install.sh"
    echo "# 仅管理独立表 table inet vpshub，绝不清空系统其他表。"
    echo ""
    echo "table inet vpshub"
    echo "delete table inet vpshub"
    echo ""
    echo "table inet vpshub {"
    echo "    chain input {"
    echo "        type filter hook input priority 0; policy drop;"
    echo ""
    echo "        # 基础放行：本机回环、已建立连接、ICMP/ICMPv6"
    echo "        iifname \"lo\" accept"
    echo "        ct state established,related accept"
    echo "        ct state invalid drop"
    echo "        ip protocol icmp accept"
    echo "        ip6 nexthdr ipv6-icmp accept"
    echo ""
    echo "        # 防锁死硬保护：无条件放行 SSH 与面板管理端口"
    for sp in ${ssh_ports}; do
      echo "        tcp dport ${sp} accept comment \"vpshub-locked-ssh\""
    done
    echo "        tcp dport ${panel_port} accept comment \"vpshub-locked-panel\""
    echo ""
    echo "        # 核心 Web 与代理端口"
    echo "        tcp dport 80 accept comment \"vpshub-http-acme\""
    echo "        tcp dport 443 accept comment \"vpshub-xray-443\""
    echo "    }"
    echo "}"
  } > "${tmp_nft}"

  nft -c -f "${tmp_nft}" || die "nftables 规则语法校验失败，未应用任何防火墙变更。"
  install -m 0644 "${tmp_nft}" "${NFT_CONF}"
  nft -f "${NFT_CONF}" || die "加载 nftables 防火墙规则失败。"

  # 仅追加 include 行，绝不覆写用户现有 /etc/nftables.conf
  if [ -f "${NFT_MAIN_CONF}" ]; then
    if ! grep -Fq "${NFT_CONF}" "${NFT_MAIN_CONF}"; then
      printf '\ninclude "%s"\n' "${NFT_CONF}" >> "${NFT_MAIN_CONF}"
    fi
  else
    printf '#!/usr/sbin/nft -f\ninclude "%s"\n' "${NFT_CONF}" > "${NFT_MAIN_CONF}"
    chmod 0644 "${NFT_MAIN_CONF}"
  fi
  systemctl enable nftables >/dev/null 2>&1 || true
  ok "nftables 防火墙初始化完成（已锁定 SSH：${ssh_ports}，面板：${panel_port}，放行 80 / 443）。"
}

write_xray_minimal_config() {
  mkdir -p "${XRAY_CONF_DIR}" "${XRAY_SHARE_DIR}"
  if [ "${INSTALL_MODE}" = "upgrade" ] && [ -f "${XRAY_CONF}" ]; then
    info "升级模式：保留现有 Xray 配置文件 ${XRAY_CONF}。"
    return 0
  fi

  # 强红线：严禁生成任何默认节点（无默认 UUID、REALITY 密钥、ShortID、分享链接或二维码）
  cat > "${XRAY_CONF}" <<'JSON'
{
  "log": {
    "loglevel": "warning"
  },
  "inbounds": [],
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom"
    }
  ]
}
JSON
  chmod 0644 "${XRAY_CONF}"
  "${XRAY_BIN}" run -test -config "${XRAY_CONF}" >/dev/null || die "Xray 最小基础配置校验失败。"
  ok "已写入 Xray 最小基础配置（无任何默认节点）并通过校验。"
}

write_caddy_base_config() {
  mkdir -p "${CADDY_CONF_DIR}" "${ACME_WEBROOT}"
  chmod 0755 "${ACME_WEBROOT}"
  if [ "${INSTALL_MODE}" = "upgrade" ] && [ -f "${CADDY_CONF}" ]; then
    info "升级模式：保留现有 Caddyfile ${CADDY_CONF}。"
    return 0
  fi

  # 强红线：auto_https off、servers 127.0.0.1:8443 原生 proxy_protocol 在 tls 之前、:80 开放 webroot + 308 跳转
  cat > "${CADDY_CONF}" <<'CADDYFILE'
{
	auto_https off
	admin unix//run/caddy/admin.sock
	servers 127.0.0.1:8443 {
		protocols h1 h2
		listener_wrappers {
			proxy_protocol {
				timeout 2s
				allow 127.0.0.1/32 ::1/128
				fallback_policy reject
			}
			tls
		}
		trusted_proxies static 127.0.0.1/32 ::1/128
		trusted_proxies_strict
	}
}

:80 {
	handle /.well-known/acme-challenge/* {
		root * /var/www/_acme
		file_server
	}
	handle {
		redir https://{host}{uri} 308
	}
}
CADDYFILE
  chmod 0644 "${CADDY_CONF}"
  mkdir -p /run/caddy
  "${CADDY_BIN}" validate --config "${CADDY_CONF}" >/dev/null || die "Caddy 基础配置 caddy validate 校验失败。"
  ok "已写入 Caddy 基础配置（auto_https off + 原生 proxy_protocol + 80 webroot）并通过校验。"
}

write_systemd_units() {
  # VPS Hub 面板服务：OOMScoreAdjust=-350，绝不在单元文件中写入明文密码
  cat > "${PANEL_UNIT}" <<EOF
[Unit]
Description=VPS Hub Control Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment="HOME=/root"
ExecStart=${PANEL_BIN} serve --data-dir ${PANEL_DATA_DIR}
Restart=always
RestartSec=5s
OOMScoreAdjust=-350
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  # Xray 核心服务：OOMScoreAdjust=-500
  cat > "${XRAY_UNIT}" <<EOF
[Unit]
Description=Xray Service (VPS Hub Core)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${XRAY_BIN} run -config ${XRAY_CONF}
Restart=on-failure
RestartSec=5s
OOMScoreAdjust=-500
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  # Caddy 核心服务：OOMScoreAdjust=-300
  cat > "${CADDY_UNIT}" <<EOF
[Unit]
Description=Caddy Web Server (VPS Hub Core)
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
RuntimeDirectory=caddy
ExecStart=${CADDY_BIN} run --config ${CADDY_CONF}
ExecReload=${CADDY_BIN} reload --config ${CADDY_CONF} --force
TimeoutStopSec=5s
Restart=on-failure
RestartSec=5s
OOMScoreAdjust=-300
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  ok "已注册 vpshub(-400) / xray(-500) / caddy(-300) 独立 systemd 服务。"
}

install_cli_shortcuts() {
  mkdir -p /usr/local/bin

  cat > /usr/local/bin/vps_info <<'__VPSHUB_CLI_VPS_INFO__'
#!/usr/bin/env bash
set -euo pipefail

BIN="/usr/local/bin/vpshub"
if [ ! -x "${BIN}" ]; then
  echo "[ERROR] 未找到面板主程序：${BIN}" >&2
  exit 1
fi

# 若显式要求 --json，直接透传确保脚本解析纯净
for arg in "$@"; do
  if [ "${arg}" = "--json" ]; then
    exec "${BIN}" info "$@"
  fi
done

"${BIN}" info "$@"

echo ""
echo "=== 底座服务状态 ==="
if command -v systemctl >/dev/null 2>&1; then
  for svc in vpshub xray caddy; do
    load_state=""
    state=""
    enabled=""
    while IFS='=' read -r k v; do
      case "${k}" in
        LoadState) load_state="${v}" ;;
        ActiveState) state="${v}" ;;
        UnitFileState) enabled="${v}" ;;
      esac
    done < <(systemctl show "${svc}.service" -p LoadState -p ActiveState -p UnitFileState 2>/dev/null || true)
    if [ "${load_state}" = "loaded" ]; then
      printf "  %-8s : %s (开机自启: %s)\n" "${svc}" "${state:-unknown}" "${enabled:-unknown}"
    else
      printf "  %-8s : 未注册 systemd 服务\n" "${svc}"
    fi
  done
else
  echo "  当前环境无 systemctl，跳过服务状态检测。"
fi

echo ""
echo "=== 系统资源摘要 ==="
if [ -r /proc/uptime ]; then
  uptime_str="$(uptime -p 2>/dev/null || uptime 2>/dev/null || echo '未知')"
  echo "  运行时长 : ${uptime_str}"
fi
if command -v free >/dev/null 2>&1; then
  mem_line="$(free -h | awk '/^Mem:/ {print "已用 "$3" / 总计 "$2" (可用 "$7")"}')"
  swap_line="$(free -h | awk '/^Swap:/ {print "已用 "$3" / 总计 "$2}')"
  echo "  物理内存 : ${mem_line:-未知}"
  echo "  Swap 空间: ${swap_line:-未启用}"
fi
if command -v df >/dev/null 2>&1; then
  disk_line="$(df -h / | awk 'NR==2 {print "已用 "$3" / 总计 "$2" ("$5")"}')"
  echo "  根分区 / : ${disk_line:-未知}"
fi
__VPSHUB_CLI_VPS_INFO__

  cat > /usr/local/bin/vps_reset <<'__VPSHUB_CLI_VPS_RESET__'
#!/usr/bin/env bash
set -euo pipefail

BIN="/usr/local/bin/vpshub"
if [ ! -x "${BIN}" ]; then
  echo "[ERROR] 未找到面板主程序：${BIN}" >&2
  exit 1
fi

"${BIN}" reset "$@"
rc=$?
if [ ${rc} -eq 0 ]; then
  echo ""
  echo "提示：如修改了监听端口、入口路径或关闭了 2FA/IP 限制，请执行 vps_restart 使新配置立即生效。"
fi
exit ${rc}
__VPSHUB_CLI_VPS_RESET__

  cat > /usr/local/bin/vps_reset_pwd <<'__VPSHUB_CLI_VPS_RESET_PWD__'
#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] 请使用 root 或 sudo 运行 vps_reset_pwd。" >&2
  exit 1
fi

BIN="/usr/local/bin/vpshub"
if [ ! -x "${BIN}" ]; then
  echo "[ERROR] 未找到面板主程序：${BIN}" >&2
  exit 1
fi

exec "${BIN}" reset-pwd "$@"
__VPSHUB_CLI_VPS_RESET_PWD__

  cat > /usr/local/bin/vps_restart <<'__VPSHUB_CLI_VPS_RESTART__'
#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] 请使用 root 或 sudo 运行 vps_restart。" >&2
  exit 1
fi

DO_ALL=0
DO_XRAY=0
DO_CADDY=0
PANEL_ONLY=0

for arg in "$@"; do
  case "${arg}" in
    --all|-a) DO_ALL=1 ;;
    --xray) DO_XRAY=1 ;;
    --caddy) DO_CADDY=1 ;;
    --panel-only) PANEL_ONLY=1 ;;
    -h|--help)
      echo "用法: vps_restart [--panel-only | --all | --xray | --caddy]"
      exit 0
      ;;
    *)
      echo "[ERROR] 未知参数：${arg}" >&2
      echo "用法: vps_restart [--panel-only | --all | --xray | --caddy]" >&2
      exit 1
      ;;
  esac
done

echo "正在重启 VPS Hub 面板服务（vpshub）..."
systemctl restart vpshub
sleep 1
if systemctl is-active --quiet vpshub; then
  echo "[OK] vpshub 已成功重启并运行中。"
else
  echo "[ERROR] vpshub 重启后未处于运行状态，请查看日志：journalctl -u vpshub -n 50 --no-pager" >&2
  exit 1
fi

if [ "${DO_ALL}" -eq 1 ]; then
  DO_XRAY=1
  DO_CADDY=1
elif [ "${PANEL_ONLY}" -eq 0 ] && [ "${DO_XRAY}" -eq 0 ] && [ "${DO_CADDY}" -eq 0 ] && [ -t 0 ]; then
  echo ""
  read -r -p "是否同时重载/重启 Xray 与 Caddy？[y/N] " ans
  case "${ans:-N}" in
    [Yy]|[Yy][Ee][Ss])
      DO_XRAY=1
      DO_CADDY=1
      ;;
  esac
fi

if [ "${DO_XRAY}" -eq 1 ]; then
  if systemctl list-unit-files xray.service >/dev/null 2>&1 && systemctl list-unit-files xray.service | grep -q "^xray.service"; then
    if [ -x /usr/local/bin/xray ] && [ -f /usr/local/etc/xray/config.json ]; then
      echo "正在校验并重启 Xray..."
      if /usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json >/dev/null 2>&1; then
        systemctl restart xray
        echo "[OK] Xray 已重启（状态：$(systemctl is-active xray 2>/dev/null || echo unknown)）。"
      else
        echo "[WARN] Xray 配置校验失败，已跳过重启以免中断现有服务。" >&2
      fi
    else
      systemctl restart xray
      echo "[OK] Xray 已重启。"
    fi
  else
    echo "[WARN] 未检测到 xray.service，已跳过。"
  fi
fi

if [ "${DO_CADDY}" -eq 1 ]; then
  if systemctl list-unit-files caddy.service >/dev/null 2>&1 && systemctl list-unit-files caddy.service | grep -q "^caddy.service"; then
    if [ -x /usr/local/bin/caddy ] && [ -f /etc/caddy/Caddyfile ]; then
      echo "正在校验并重载 Caddy..."
      if /usr/local/bin/caddy validate --config /etc/caddy/Caddyfile >/dev/null 2>&1; then
        systemctl reload caddy || systemctl restart caddy
        echo "[OK] Caddy 已重载（状态：$(systemctl is-active caddy 2>/dev/null || echo unknown)）。"
      else
        echo "[WARN] Caddyfile 校验失败，已跳过重载以免影响线上站点。" >&2
      fi
    else
      systemctl reload caddy || systemctl restart caddy
      echo "[OK] Caddy 已重载。"
    fi
  else
    echo "[WARN] 未检测到 caddy.service，已跳过。"
  fi
fi
__VPSHUB_CLI_VPS_RESTART__

  cat > /usr/local/bin/vps_update <<'__VPSHUB_CLI_VPS_UPDATE__'
#!/usr/bin/env bash
set -euo pipefail

# 与仓库 keys/ed25519_public.key 完全一致的 Ed25519 公钥（单行 Base64，解码后 32 字节）
VPSHUB_ED25519_PUB_B64="NEA/mAdSr5Q+cR8N/XIgthwAqpLkbcJU/3uEdT5Qdoc="
# RFC 8410 Ed25519 SubjectPublicKeyInfo 固定 12 字节 DER 前缀
VPSHUB_ED25519_SPKI_PREFIX_HEX="302a300506032b6570032100"

ALWAYSDATA_BASE="https://guitu.alwaysdata.net"
GITHUB_REPO="meijia115/2028vpshub"
BIN="/usr/local/bin/vpshub"
DATA_DIR="/var/lib/vpshub"
OVERRIDE_SOURCE=""
FORCE_REINSTALL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --source)
      OVERRIDE_SOURCE="${2:-}"
      case "${OVERRIDE_SOURCE}" in
        alwaysdata|github) ;;
        *)
          echo "[ERROR] 无效的下载源：${OVERRIDE_SOURCE}（仅支持 alwaysdata 或 github）" >&2
          exit 1
          ;;
      esac
      shift 2
      ;;
    --data-dir)
      DATA_DIR="${2:-/var/lib/vpshub}"
      shift 2
      ;;
    --force)
      FORCE_REINSTALL=1
      shift
      ;;
    -h|--help)
      echo "用法: vps_update [--source alwaysdata|github] [--data-dir /var/lib/vpshub] [--force]"
      exit 0
      ;;
    *)
      echo "[ERROR] 未知参数：$1" >&2
      exit 1
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] 请使用 root 或 sudo 运行 vps_update。" >&2
  exit 1
fi

for cmd in curl openssl python3 sha256sum; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "[ERROR] 缺少基础命令 ${cmd}，请先执行 apt-get update && apt-get install -y curl openssl python3 coreutils。" >&2
    exit 1
  fi
done

if [ ! -x "${BIN}" ]; then
  echo "[ERROR] 未找到已安装的面板主程序：${BIN}" >&2
  exit 1
fi

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "[ERROR] 不支持的 CPU 架构：$(uname -m)（仅支持 amd64 / arm64）" >&2
      exit 1
      ;;
  esac
}

verify_ed25519_sig() {
  local data_file="$1"
  local sig_file="$2"
  local workdir="$3"
  local pub_der="${workdir}/vpshub_pub.der"
  local sig_bin="${workdir}/manifest_sig.bin"

  rm -f "${pub_der}" "${sig_bin}"
  if ! python3 - "$VPSHUB_ED25519_PUB_B64" "$VPSHUB_ED25519_SPKI_PREFIX_HEX" "$sig_file" "$pub_der" "$sig_bin" <<'PY'
import base64
import binascii
import sys
from pathlib import Path

pub_b64, prefix_hex, sig_path, out_pub, out_sig = sys.argv[1:6]
pub_raw = base64.b64decode("".join(pub_b64.split()), validate=True)
if len(pub_raw) != 32:
    raise SystemExit("内置 Ed25519 公钥长度异常")
prefix = bytes.fromhex(prefix_hex)
if len(prefix) != 12:
    raise SystemExit("Ed25519 SPKI DER 前缀长度异常")
sig_text = Path(sig_path).read_text(encoding="utf-8")
sig_clean = "".join(sig_text.strip().split())
try:
    sig_raw = base64.b64decode(sig_clean, validate=True)
except (binascii.Error, ValueError) as exc:
    raise SystemExit(f"签名文件 Base64 格式无效: {exc}")
if len(sig_raw) != 64:
    raise SystemExit(f"签名长度异常：预期 64 字节，实际 {len(sig_raw)} 字节")
Path(out_pub).write_bytes(prefix + pub_raw)
Path(out_sig).write_bytes(sig_raw)
PY
  then
    rm -f "${pub_der}" "${sig_bin}"
    return 1
  fi

  if ! openssl pkeyutl -verify -pubin -inkey "${pub_der}" -keyform DER -rawin -in "${data_file}" -sigfile "${sig_bin}" >/dev/null 2>&1; then
    rm -f "${pub_der}" "${sig_bin}"
    echo "[ERROR] Ed25519 签名校验失败！清单文件可能被篡改或密钥不匹配。" >&2
    return 1
  fi
  rm -f "${pub_der}" "${sig_bin}"
  return 0
}

verify_sha256() {
  local target_file="$1"
  local expected="$2"
  local actual
  actual="$(sha256sum "${target_file}" | awk '{print $1}')"
  if [ "${actual}" != "${expected}" ]; then
    echo "[ERROR] 文件 SHA-256 校验失败：预期 ${expected}，实际 ${actual}" >&2
    return 1
  fi
  return 0
}

other_source() {
  if [ "$1" = "alwaysdata" ]; then
    echo "github"
  else
    echo "alwaysdata"
  fi
}

source_label() {
  if [ "$1" = "alwaysdata" ]; then
    echo "Alwaysdata（${ALWAYSDATA_BASE}/）"
  else
    echo "GitHub Releases（${GITHUB_REPO}）"
  fi
}

ask_switch_source() {
  local failed_src="$1"
  local reason="$2"
  local fallback_src
  fallback_src="$(other_source "${failed_src}")"

  echo ""
  echo "[WARN] 从 $(source_label "${failed_src}") 拉取失败：${reason}" >&2
  echo "遵循安全原则，不会静默切换下载源。" >&2
  if [ -r /dev/tty ]; then
    read -r -p "是否临时切换到另一源 $(source_label "${fallback_src}") 重试？[y/N] " ans </dev/tty
    case "${ans:-N}" in
      [Yy]|[Yy][Ee][Ss]) return 0 ;;
    esac
  fi
  return 1
}

manifest_url() {
  local src="$1"
  local name="$2"
  if [ "${src}" = "alwaysdata" ]; then
    echo "${ALWAYSDATA_BASE}/panel/${name}"
  else
    echo "https://github.com/${GITHUB_REPO}/releases/latest/download/${name}"
  fi
}

download_asset_url() {
  local src="$1"
  local ad_path="$2"
  local gh_path="$3"
  if [ "${src}" = "alwaysdata" ]; then
    echo "${ALWAYSDATA_BASE}/${ad_path}"
  else
    echo "https://github.com/${GITHUB_REPO}/${gh_path}"
  fi
}

ARCH="$(detect_arch)"
INFO_JSON="$("${BIN}" info --data-dir "${DATA_DIR}" --json 2>/dev/null || echo '{}')"
CURRENT_VER="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("version","unknown"))' <<<"${INFO_JSON}")"
SAVED_SRC="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("preferred_source","alwaysdata"))' <<<"${INFO_JSON}")"

ACTIVE_SRC="${OVERRIDE_SOURCE:-${SAVED_SRC}}"
if [ "${ACTIVE_SRC}" != "alwaysdata" ] && [ "${ACTIVE_SRC}" != "github" ]; then
  ACTIVE_SRC="alwaysdata"
fi

WORKDIR="$(mktemp -d -t vpshub_update_XXXXXX)"
cleanup() {
  rm -rf "${WORKDIR}"
}
trap cleanup EXIT

echo "当前面板版本：${CURRENT_VER} | 架构：${ARCH} | 首选源：$(source_label "${ACTIVE_SRC}")"

fetch_manifest_with_confirm() {
  local src="$1"
  local m_url s_url
  m_url="$(manifest_url "${src}" "panel-manifest.json")"
  s_url="$(manifest_url "${src}" "panel-manifest.sig")"

  if ! curl -fsSL --connect-timeout 15 --max-time 60 -o "${WORKDIR}/panel-manifest.json" "${m_url}"; then
    return 1
  fi
  if ! curl -fsSL --connect-timeout 15 --max-time 60 -o "${WORKDIR}/panel-manifest.sig" "${s_url}"; then
    return 2
  fi
  if ! verify_ed25519_sig "${WORKDIR}/panel-manifest.json" "${WORKDIR}/panel-manifest.sig" "${WORKDIR}"; then
    return 3
  fi
  return 0
}

rc=0
fetch_manifest_with_confirm "${ACTIVE_SRC}" || rc=$?
if [ "${rc}" -ne 0 ]; then
  case "${rc}" in
    1) reason="下载 panel-manifest.json 失败" ;;
    2) reason="下载 panel-manifest.sig 失败" ;;
    *) reason="panel-manifest Ed25519 签名校验失败" ;;
  esac
  if [ "${rc}" -eq 3 ]; then
    echo "[ERROR] 已拦截不安全的清单：${reason}。" >&2
    exit 1
  fi
  if ask_switch_source "${ACTIVE_SRC}" "${reason}"; then
    ACTIVE_SRC="$(other_source "${ACTIVE_SRC}")"
    if ! fetch_manifest_with_confirm "${ACTIVE_SRC}"; then
      echo "[ERROR] 切换至 $(source_label "${ACTIVE_SRC}") 后仍然失败，升级已中止。" >&2
      exit 1
    fi
  else
    echo "已取消升级。"
    exit 1
  fi
fi

echo "[OK] panel-manifest.json Ed25519 验签通过（来源：${ACTIVE_SRC}）。"

PARSED="$(python3 - "${WORKDIR}/panel-manifest.json" "${ARCH}" <<'PY'
import json
import sys

manifest_path, arch = sys.argv[1:3]
with open(manifest_path, "r", encoding="utf-8") as f:
    data = json.load(f)

version = data.get("version", "")
for b in data.get("binaries", []):
    if b.get("arch") == arch:
        print(version)
        print(b["filename"])
        print(b["sha256"])
        print(b["alwaysdata_path"])
        print(b["github_path"])
        raise SystemExit(0)
raise SystemExit(f"清单中未找到架构 {arch} 的面板二进制")
PY
)"

LATEST_VER="$(sed -n '1p' <<<"${PARSED}")"
BIN_NAME="$(sed -n '2p' <<<"${PARSED}")"
BIN_SHA="$(sed -n '3p' <<<"${PARSED}")"
BIN_AD_PATH="$(sed -n '4p' <<<"${PARSED}")"
BIN_GH_PATH="$(sed -n '5p' <<<"${PARSED}")"

echo "远端最新版本：${LATEST_VER} | 目标包：${BIN_NAME}"

if [ "${LATEST_VER}" = "${CURRENT_VER}" ] && [ "${FORCE_REINSTALL}" -ne 1 ]; then
  echo "[OK] 当前已是最新版本（${CURRENT_VER}），无需升级。如需强制重装请加 --force。"
  exit 0
fi

if [ "${FORCE_REINSTALL}" -ne 1 ] && [ -n "${CURRENT_VER}" ] && [ "${CURRENT_VER}" != "unknown" ]; then
  if ! python3 - "${CURRENT_VER}" "${LATEST_VER}" <<'PY'
import re, sys
def parse_ver(s):
    s = s.strip().lower().lstrip('v')
    core = s.split('-', 1)[0]
    parts = [int(x) if x.isdigit() else 0 for x in re.split(r'[._]', core) if x != '']
    return parts
cur, lat = parse_ver(sys.argv[1]), parse_ver(sys.argv[2])
if cur and lat and lat < cur:
    raise SystemExit(1)
PY
  then
    echo "[ERROR] 远端清单版本 (${LATEST_VER}) 低于当前版本 (${CURRENT_VER})，已拦截降级；如需强制安装请加 --force。" >&2
    exit 1
  fi
fi

fetch_binary() {
  local src="$1"
  local url
  url="$(download_asset_url "${src}" "${BIN_AD_PATH}" "${BIN_GH_PATH}")"
  echo "正在下载：${url}"
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 -o "${WORKDIR}/${BIN_NAME}" "${url}"
}

if ! fetch_binary "${ACTIVE_SRC}"; then
  if ask_switch_source "${ACTIVE_SRC}" "下载 ${BIN_NAME} 失败"; then
    ACTIVE_SRC="$(other_source "${ACTIVE_SRC}")"
    if ! fetch_binary "${ACTIVE_SRC}"; then
      echo "[ERROR] 切换至 $(source_label "${ACTIVE_SRC}") 下载仍然失败，升级已中止。" >&2
      exit 1
    fi
  else
    echo "已取消升级。"
    exit 1
  fi
fi

verify_sha256 "${WORKDIR}/${BIN_NAME}" "${BIN_SHA}"
echo "[OK] ${BIN_NAME} SHA-256 校验通过。"

BACKUP_BIN="${WORKDIR}/vpshub.bak"
cp -a "${BIN}" "${BACKUP_BIN}"
install -m 0755 "${WORKDIR}/${BIN_NAME}" "${BIN}.new"
mv -f "${BIN}.new" "${BIN}"

echo "正在重启 vpshub 服务以应用新版本..."
systemctl restart vpshub
UP_OK=0
for _ in $(seq 1 10); do
  if systemctl is-active --quiet vpshub; then
    UP_OK=1
    break
  fi
  sleep 0.5
done
if [ "${UP_OK}" -eq 1 ]; then
  echo "[OK] 面板已成功升级至 ${LATEST_VER}，所有数据与配置均已保留。"
  exit 0
else
  echo "[ERROR] 新版本启动失败，正在自动回滚至旧版本..." >&2
  install -m 0755 "${BACKUP_BIN}" "${BIN}.rollback"
  mv -f "${BIN}.rollback" "${BIN}"
  systemctl restart vpshub || true
  echo "[WARN] 已回滚至旧版本，请检查日志：journalctl -u vpshub -n 50 --no-pager" >&2
  exit 1
fi
__VPSHUB_CLI_VPS_UPDATE__

  cat > /usr/local/bin/vps_restore <<'__VPSHUB_CLI_VPS_RESTORE__'
#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] 请使用 root 或 sudo 运行 vps_restore。" >&2
  exit 1
fi

BIN="/usr/local/bin/vpshub"

if [ ! -x "${BIN}" ]; then
  echo "[ERROR] 未找到 VPS Hub 主程序 ${BIN}，请先运行一键安装脚本 install.sh 部署底座后再执行还原。" >&2
  exit 1
fi

exec "${BIN}" restore "$@"
__VPSHUB_CLI_VPS_RESTORE__

  cat > /usr/local/bin/vps_uninstall <<'__VPSHUB_CLI_VPS_UNINSTALL__'
#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[ERROR] 请使用 root 或 sudo 运行 vps_uninstall。" >&2
  exit 1
fi

CLI_CMDS=(vps_info vps_restart vps_reset vps_reset_pwd vps_update vps_restore vps_uninstall)

echo "============================================================"
echo "  VPS Hub 安全卸载向导"
echo "============================================================"
echo "1) 仅卸载面板主程序，保留面板数据（/var/lib/vpshub）、Xray、Caddy 与网站数据（推荐）"
echo "2) 彻底清理面板及底座组件（Xray / Caddy / 防火墙独立表 / 面板数据）"
echo "3) 取消退出"
echo ""
read -r -p "请选择操作编号 [1-3，默认 3]: " choice

case "${choice:-3}" in
  1)
    echo "正在停用并移除 vpshub 面板服务与主程序..."
    systemctl disable --now vpshub >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/vpshub.service
    systemctl daemon-reload >/dev/null 2>&1 || true
    rm -f /usr/local/bin/vpshub
    for cmd in "${CLI_CMDS[@]}"; do
      rm -f "/usr/local/bin/${cmd}"
    done
    echo ""
    echo "[OK] 已仅卸载 VPS Hub 面板。"
    echo "已保留：/var/lib/vpshub、Xray、Caddy、/etc/nftables.d/vpshub.nft 及 /var/www 网站数据。"
    ;;
  2)
    echo ""
    echo "[警告] 彻底清理将删除："
    echo "  - vpshub、xray、caddy 的 systemd 服务与二进制文件"
    echo "  - /var/lib/vpshub（面板数据库、账号、自签证书）"
    echo "  - /usr/local/etc/xray、/etc/caddy、/etc/nftables.d/vpshub.nft"
    echo "  - 独立防火墙表 table inet vpshub（不清空系统其他防火墙表）"
    echo "  - 全部 7 个 vps_* 快捷命令"
    echo "  （为防误删业务文件，/var/www 目录不会被自动删除，如需删除请手动确认）"
    echo ""
    read -r -p "如确认彻底清理，请输入大写 DELETE: " confirm
    if [ "${confirm}" != "DELETE" ]; then
      echo "未输入 DELETE，已取消卸载。"
      exit 0
    fi

    for svc in vpshub xray caddy; do
      systemctl disable --now "${svc}" >/dev/null 2>&1 || true
      rm -f "/etc/systemd/system/${svc}.service"
    done
    systemctl daemon-reload >/dev/null 2>&1 || true

    if command -v nft >/dev/null 2>&1; then
      nft delete table inet vpshub >/dev/null 2>&1 || true
    fi
    rm -f /etc/nftables.d/vpshub.nft
    if [ -f /etc/nftables.conf ]; then
      python3 - <<'PY'
from pathlib import Path
p = Path("/etc/nftables.conf")
lines = p.read_text(encoding="utf-8", errors="ignore").splitlines(keepends=True)
filtered = [ln for ln in lines if "/etc/nftables.d/vpshub.nft" not in ln]
if len(filtered) != len(lines):
    p.write_text("".join(filtered), encoding="utf-8")
PY
      if command -v nft >/dev/null 2>&1; then
        nft -c -f /etc/nftables.conf >/dev/null 2>&1 || true
      fi
    fi

    rm -f /usr/local/bin/vpshub /usr/local/bin/xray /usr/local/bin/caddy
    rm -rf /var/lib/vpshub /usr/local/etc/xray /etc/caddy /usr/local/share/xray
    for cmd in "${CLI_CMDS[@]}"; do
      rm -f "/usr/local/bin/${cmd}"
    done
    echo ""
    echo "[OK] 彻底清理完成。请手动检查 /var/www 网站目录（如不再需要可自行删除）。"
    ;;
  *)
    echo "已取消卸载。"
    exit 0
    ;;
esac
__VPSHUB_CLI_VPS_UNINSTALL__

  chmod 0755 \
    /usr/local/bin/vps_info \
    /usr/local/bin/vps_reset \
    /usr/local/bin/vps_reset_pwd \
    /usr/local/bin/vps_restart \
    /usr/local/bin/vps_update \
    /usr/local/bin/vps_restore \
    /usr/local/bin/vps_uninstall
  ok "已自包含安装 7 个快捷命令至 /usr/local/bin/（vps_info / vps_restart / vps_reset / vps_reset_pwd / vps_update / vps_restore / vps_uninstall）。"
}

extract_binary_from_archive() {
  local archive="$1"
  local bin_name="$2"
  local dest_dir="$3"
  local share_dir="${4:-}"

  rm -rf "${dest_dir}"
  mkdir -p "${dest_dir}"

  case "${archive}" in
    *.zip)
      unzip -q "${archive}" -d "${dest_dir}"
      ;;
    *.tar.gz|*.tgz)
      tar -xzf "${archive}" -C "${dest_dir}"
      ;;
    *.tar.xz)
      tar -xJf "${archive}" -C "${dest_dir}"
      ;;
    *)
      die "不支持的压缩包格式：${archive}"
      ;;
  esac

  local found
  found="$(find "${dest_dir}" -type f -name "${bin_name}" | head -n 1)"
  [ -n "${found}" ] || die "解压 ${archive} 后未找到可执行文件 ${bin_name}。"
  install -m 0755 "${found}" "/usr/local/bin/${bin_name}"

  if [ -n "${share_dir}" ]; then
    mkdir -p "${share_dir}"
    find "${dest_dir}" -maxdepth 2 -type f -name "*.dat" -exec install -m 0644 {} "${share_dir}/" \;
  fi
}

parse_panel_manifest() {
  local manifest_path="$1"
  local arch="$2"
  python3 - "${manifest_path}" "${arch}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
arch = sys.argv[2]
ver = data.get("version", "")
for b in data.get("binaries", []):
    if b.get("arch") == arch:
        print(ver)
        print(b["filename"])
        print(b["sha256"])
        print(b["alwaysdata_path"])
        print(b["github_path"])
        raise SystemExit(0)
raise SystemExit(f"panel-manifest.json 中未找到架构 {arch} 的面板二进制")
PY
}

parse_dep_asset() {
  local manifest_path="$1"
  local pkg_id="$2"
  local arch="$3"
  python3 - "${manifest_path}" "${pkg_id}" "${arch}" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
pkg_id, arch = sys.argv[2], sys.argv[3]
for pkg in data.get("packages", []):
    if pkg.get("id") == pkg_id:
        for asset in pkg.get("assets", []):
            if asset.get("arch") == arch:
                print(pkg.get("version", ""))
                print(asset["filename"])
                print(asset["sha256"])
                print(asset["alwaysdata_path"])
                print(asset["github_path"])
                raise SystemExit(0)
raise SystemExit(f"deps-manifest.json 中未找到 {pkg_id} ({arch}) 资产")
PY
}

main() {
  echo ""
  printf "%b============================================================%b\n" "${C_BOLD}${C_CYAN}" "${C_RESET}"
  printf "%b  VPS Hub 一键交互式安装向导（Debian 12+ / Ubuntu 24.04+）%b\n" "${C_BOLD}${C_CYAN}" "${C_RESET}"
  printf "%b============================================================%b\n" "${C_BOLD}${C_CYAN}" "${C_RESET}"
  echo ""

  check_root
  check_os_and_arch
  maybe_switch_non_cdn_apt_source
  ensure_base_packages
  check_existing_install
  choose_preferred_source
  check_ports_available

  info "正在探测本机公网 IP..."
  PUBLIC_IP="$(detect_public_ip)"

  if [ "${INSTALL_MODE}" != "upgrade" ]; then
    prompt_security_config
  fi

  WORKDIR="$(mktemp -d -t vpshub_install_XXXXXX)"
  trap cleanup_all EXIT

  # 1. 拉取并 Ed25519 验签 panel-manifest.json
  local rc=0
  fetch_and_verify_manifest "panel" "${ACTIVE_SRC}" "${WORKDIR}" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    if [ "${rc}" -eq 3 ]; then
      die "已拦截不安全的 panel-manifest.json（签名校验失败）。"
    fi
    if ask_switch_source "${ACTIVE_SRC}" "拉取 panel-manifest.json 或其签名失败"; then
      ACTIVE_SRC="$(other_source "${ACTIVE_SRC}")"
      fetch_and_verify_manifest "panel" "${ACTIVE_SRC}" "${WORKDIR}" || die "备用源拉取或验签 panel-manifest.json 失败，安装中止。"
    else
      die "用户取消切换下载源，安装中止。"
    fi
  fi
  ok "panel-manifest.json Ed25519 验签通过。"

  # 2. 拉取并 Ed25519 验签 deps-manifest.json
  rc=0
  fetch_and_verify_manifest "deps" "${ACTIVE_SRC}" "${WORKDIR}" || rc=$?
  if [ "${rc}" -ne 0 ]; then
    if [ "${rc}" -eq 3 ]; then
      die "已拦截不安全的 deps-manifest.json（签名校验失败）。"
    fi
    if ask_switch_source "${ACTIVE_SRC}" "拉取 deps-manifest.json 或其签名失败"; then
      ACTIVE_SRC="$(other_source "${ACTIVE_SRC}")"
      fetch_and_verify_manifest "deps" "${ACTIVE_SRC}" "${WORKDIR}" || die "备用源拉取或验签 deps-manifest.json 失败，安装中止。"
    else
      die "用户取消切换下载源，安装中止。"
    fi
  fi
  ok "deps-manifest.json Ed25519 验签通过。"

  # 3. 解析清单并下载验哈希底座三件套
  local p_info x_info c_info
  p_info="$(parse_panel_manifest "${WORKDIR}/panel-manifest.json" "${ARCH}")"
  PANEL_VER="$(sed -n '1p' <<<"${p_info}")"
  PANEL_FILE="$(sed -n '2p' <<<"${p_info}")"
  PANEL_SHA="$(sed -n '3p' <<<"${p_info}")"
  PANEL_AD="$(sed -n '4p' <<<"${p_info}")"
  PANEL_GH="$(sed -n '5p' <<<"${p_info}")"

  x_info="$(parse_dep_asset "${WORKDIR}/deps-manifest.json" "xray" "${ARCH}")"
  XRAY_VER="$(sed -n '1p' <<<"${x_info}")"
  XRAY_FILE="$(sed -n '2p' <<<"${x_info}")"
  XRAY_SHA="$(sed -n '3p' <<<"${x_info}")"
  XRAY_AD="$(sed -n '4p' <<<"${x_info}")"
  XRAY_GH="$(sed -n '5p' <<<"${x_info}")"

  c_info="$(parse_dep_asset "${WORKDIR}/deps-manifest.json" "caddy" "${ARCH}")"
  CADDY_VER="$(sed -n '1p' <<<"${c_info}")"
  CADDY_FILE="$(sed -n '2p' <<<"${c_info}")"
  CADDY_SHA="$(sed -n '3p' <<<"${c_info}")"
  CADDY_AD="$(sed -n '4p' <<<"${c_info}")"
  CADDY_GH="$(sed -n '5p' <<<"${c_info}")"

  download_verified_asset "VPS Hub ${PANEL_VER}" "${PANEL_AD}" "${PANEL_GH}" "${PANEL_SHA}" "${WORKDIR}/${PANEL_FILE}"
  download_verified_asset "Xray ${XRAY_VER}"    "${XRAY_AD}"  "${XRAY_GH}"  "${XRAY_SHA}"  "${WORKDIR}/${XRAY_FILE}"
  download_verified_asset "Caddy ${CADDY_VER}"   "${CADDY_AD}" "${CADDY_GH}" "${CADDY_SHA}" "${WORKDIR}/${CADDY_FILE}"

  # 4. 部署二进制
  if [ "${INSTALL_MODE}" = "reinstall" ]; then
    systemctl disable --now vpshub >/dev/null 2>&1 || true
    rm -rf "${PANEL_DATA_DIR}"
  fi
  mkdir -p "${PANEL_DATA_DIR}"
  chmod 0700 "${PANEL_DATA_DIR}"

  install -m 0755 "${WORKDIR}/${PANEL_FILE}" "${PANEL_BIN}.new"
  mv -f "${PANEL_BIN}.new" "${PANEL_BIN}"
  extract_binary_from_archive "${WORKDIR}/${XRAY_FILE}" "xray" "${WORKDIR}/xray_extract" "${XRAY_SHARE_DIR}"
  extract_binary_from_archive "${WORKDIR}/${CADDY_FILE}" "caddy" "${WORKDIR}/caddy_extract"
  ok "底座三件套二进制部署完成（面板 ${PANEL_VER} / Xray ${XRAY_VER} / Caddy ${CADDY_VER}）。"

  # 5. 使用 vpshub init 干净初始化数据库与自签证书（严禁把密码写入 systemd 单元）
  local san_arg=""
  [ -n "${PUBLIC_IP}" ] && san_arg="${PUBLIC_IP}"
  if [ "${INSTALL_MODE}" = "upgrade" ]; then
    "${PANEL_BIN}" init --data-dir "${PANEL_DATA_DIR}" --tls-san "${san_arg}"
    # 升级模式下按用户本次显式选择更新首选源
    "${PANEL_BIN}" reset --data-dir "${PANEL_DATA_DIR}" --source "${PREFERRED_SRC}" >/dev/null
    local cur_info
    cur_info="$("${PANEL_BIN}" info --data-dir "${PANEL_DATA_DIR}" --json)"
    PANEL_PORT="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("port",18443))' <<<"${cur_info}")"
    PANEL_ENTRY_PATH="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("entry_path","/vpshub"))' <<<"${cur_info}")"
    ADMIN_USER="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("admin_username","admin"))' <<<"${cur_info}")"
  else
    VPSHUB_INIT_PASSWORD="${ADMIN_PASS}" "${PANEL_BIN}" init \
      --data-dir "${PANEL_DATA_DIR}" \
      --port "${PANEL_PORT}" \
      --entry-path "${PANEL_ENTRY_PATH}" \
      --source "${PREFERRED_SRC}" \
      --username "${ADMIN_USER}" \
      --tls-san "${san_arg}"
  fi

  # 6. 写入 Xray / Caddy 基础配置并校验
  write_xray_minimal_config
  write_caddy_base_config

  # 7. 初始化 nftables 独立防火墙表（锁定 SSH + 面板 + 80 + 443）
  setup_nftables "${PANEL_PORT}"

  # 8. 注册并启动 systemd 三大服务 + 安装 7 个快捷命令
  write_systemd_units
  install_cli_shortcuts

  systemctl enable --now vpshub
  systemctl enable --now xray
  systemctl enable --now caddy
  sleep 1

  local display_ip="${PUBLIC_IP:-<你的服务器公网IP>}"
  local login_url="https://${display_ip}:${PANEL_PORT}${PANEL_ENTRY_PATH}/"

  echo ""
  printf "%b============================================================%b\n" "${C_BOLD}${C_GREEN}" "${C_RESET}"
  printf "%b  VPS Hub 安装完成！请妥善保存以下登录信息%b\n" "${C_BOLD}${C_GREEN}" "${C_RESET}"
  printf "%b============================================================%b\n" "${C_BOLD}${C_GREEN}" "${C_RESET}"
  printf "  面板地址  : %b%s%b\n" "${C_BOLD}${C_CYAN}" "${login_url}" "${C_RESET}"
  printf "  管理员用户: %b%s%b\n" "${C_BOLD}" "${ADMIN_USER}" "${C_RESET}"
  if [ "${INSTALL_MODE}" = "upgrade" ]; then
    echo "  管理员密码: （升级模式已保留原有密码不变）"
  elif [ "${ADMIN_PASS_GENERATED}" -eq 1 ]; then
    printf "  管理员密码: %b%s%b （系统已自动生成，登录后建议修改）\n" "${C_BOLD}${C_YELLOW}" "${ADMIN_PASS}" "${C_RESET}"
  else
    echo "  管理员密码: （你刚才输入的自定义密码）"
  fi
  printf "  首选下载源: %s\n" "$(source_label "${PREFERRED_SRC}")"
  printf "  底座版本  : 面板 %s | Xray %s | Caddy %s\n" "${PANEL_VER}" "${XRAY_VER}" "${CADDY_VER}"
  printf "  服务状态  : vpshub=%s | xray=%s | caddy=%s\n" \
    "$(systemctl is-active vpshub 2>/dev/null || echo unknown)" \
    "$(systemctl is-active xray 2>/dev/null || echo unknown)" \
    "$(systemctl is-active caddy 2>/dev/null || echo unknown)"
  echo ""
  echo "  【浏览器首次打开提示（必看）】"
  echo "  因为面板初始使用本机自签 SSL 证书，浏览器会弹出："
  echo "  「您的连接不是私密连接 / Your connection is not private」"
  echo "  这属于完全正常现象，只需点击「高级（Advanced）」→「继续前往（Proceed）」即可登录。"
  echo ""
  echo "  【Xray 安全说明】"
  echo "  当前仅启动 Xray 最小底座服务，未生成任何默认节点。"
  echo "  请登录面板后前往「代理服务」按需创建节点。"
  echo ""
  echo "  【常用快捷命令】"
  echo "  vps_info       — 查看公网/本机 IP、完整 URL、用户名、2FA 状态与资源摘要"
  echo "  vps_restart    — 重启面板服务（可选同时重载 Xray / Caddy）"
  echo "  vps_reset      — 重置账密/端口/入口路径，或紧急关 2FA 与解锁"
  echo "  vps_reset_pwd  — 仅本机 root 重置管理员密码（更新哈希立即生效）"
  echo "  vps_update     — 按首选源验签升级面板主程序（保留数据）"
  echo "  vps_restore    — 换机一键搬家/紧急还原向导（GitHub / FTPS / 本地加密包）"
  echo "  vps_uninstall  — 安全卸载（保留数据或彻底清理）"
  printf "%b============================================================%b\n" "${C_BOLD}${C_GREEN}" "${C_RESET}"
  echo ""
}

if [ "${VPSHUB_INSTALL_LIB_ONLY:-0}" != "1" ]; then
  main "$@"
fi
