import { apiGet, apiPost } from "../api.js";
import { copyText, esc, toast } from "../ui.js";
import { mountHysteriaSection } from "./proxy_hysteria.js";

function splitLines(text) {
  return String(text || "")
    .split(/\r?\n|,/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseOptionalInt(val) {
  const s = String(val ?? "").trim();
  if (!s) return 0;
  const n = Number(s);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0;
}

function limitFromInputs(afterVal, rateVal, burstVal) {
  const afterBytes = parseOptionalInt(afterVal);
  const bytesPerSec = parseOptionalInt(rateVal);
  const burstBytesPerSec = parseOptionalInt(burstVal);
  if (!afterBytes && !bytesPerSec && !burstBytesPerSec) return null;
  return { afterBytes, bytesPerSec, burstBytesPerSec };
}

export function renderProxyPage(container, { navigate } = {}) {
  let disposed = false;
  let snap = null;
  let draftSecrets = null; // 仅点击“生成新密钥”后暂存在前端，保存才落盘
  let reloadRefreshTimer = null;
  let cleanupHysteria = null;
  let activeTab = "xray";
  try {
    const hashTab = window.location.hash.includes("tab=hysteria") ? "hysteria" : window.location.hash.includes("tab=xray") ? "xray" : "";
    const savedTab = window.sessionStorage.getItem("vpshub_proxy_tab") || "";
    if (hashTab === "hysteria" || (!hashTab && savedTab === "hysteria")) {
      activeTab = "hysteria";
    }
  } catch {
    // ignore storage error
  }

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>代理服务</h1>
        <p class="page-desc">双协议并行管理：Xray v26.11.9（443/TCP）与 Hysteria 2（默认 443/UDP），协议互不冲突。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="px-refresh">↻ 刷新状态</button>
      </div>
    </div>

    <div class="px-tabs" role="tablist" aria-label="代理协议切换">
      <button type="button" class="px-tab ${activeTab === "xray" ? "active" : ""}" role="tab" data-px-tab="xray" aria-selected="${activeTab === "xray"}">Xray (REALITY · 443/TCP)</button>
      <button type="button" class="px-tab ${activeTab === "hysteria" ? "active" : ""}" role="tab" data-px-tab="hysteria" aria-selected="${activeTab === "hysteria"}">Hysteria 2 (HTTP/3 · 443/UDP)</button>
    </div>

    <div id="px-tab-xray" class="${activeTab === "xray" ? "" : "hidden"}">
      <div id="px-root">
        <div class="card"><span class="td-muted">正在加载 Xray 运行状态与本机公开站点...</span></div>
      </div>
    </div>

    <div id="px-tab-hysteria" class="${activeTab === "hysteria" ? "" : "hidden"}">
      <div id="px-hysteria-slot"></div>
    </div>
  `;

  function setTab(tab) {
    activeTab = tab === "hysteria" ? "hysteria" : "xray";
    try {
      window.sessionStorage.setItem("vpshub_proxy_tab", activeTab);
    } catch {
      // ignore storage error
    }
    container.querySelectorAll("[data-px-tab]").forEach((btn) => {
      const isAct = btn.dataset.pxTab === activeTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
    });
    document.getElementById("px-tab-xray")?.classList.toggle("hidden", activeTab !== "xray");
    document.getElementById("px-tab-hysteria")?.classList.toggle("hidden", activeTab !== "hysteria");
  }

  container.querySelectorAll("[data-px-tab]").forEach((btn) => {
    btn.addEventListener("click", () => setTab(btn.dataset.pxTab));
  });

  const hySlotInit = document.getElementById("px-hysteria-slot");
  if (hySlotInit) {
    cleanupHysteria = mountHysteriaSection(hySlotInit, { navigate });
  }

  document.getElementById("px-refresh")?.addEventListener("click", () => loadStatus(true));

  async function loadStatus(showToast = false) {
    try {
      const res = await apiGet("/api/proxy/xray");
      if (disposed) return;
      snap = res.data || {};
      draftSecrets = null;
      renderAll();
      if (showToast) toast("已刷新 Xray 配置与运行状态", "ok", 2200);
    } catch (err) {
      if (disposed) return;
      const root = document.getElementById("px-root");
      if (root) {
        root.innerHTML = `<div class="alert danger">加载代理服务状态失败：${esc(err.message)}</div>`;
      }
    }
  }

  function schedulePostReloadRefresh(delayMs) {
    if (reloadRefreshTimer) window.clearTimeout(reloadRefreshTimer);
    reloadRefreshTimer = window.setTimeout(() => {
      if (!disposed) loadStatus(false);
    }, Math.max(delayMs + 500, 2000));
  }

  function renderAll() {
    const root = document.getElementById("px-root");
    if (!root || !snap) return;

    const st = snap.state || {};
    const meta = snap.meta || {};
    const candidates = snap.self_steal_candidates || [];
    const blockedDomains = snap.blocked_panel_domains || [];
    const decoys = snap.recommended_decoys || [];
    const fps = snap.allowed_fingerprints || ["chrome"];
    const xModes = snap.allowed_xhttp_modes || ["auto"];
    const links = snap.share_links || [];

    const activeScheme = st.configured ? (st.scheme || "vision") : (meta.scheme || "vision");
    const defaultTargetType = st.configured
      ? (st.target_type || (candidates.length ? "self_steal" : "external"))
      : (candidates.length ? "self_steal" : "external");
    const defaultSelfSteal =
      (st.target_type === "self_steal" && (st.server_names || [])[0]) ||
      meta.self_steal_domain ||
      (candidates[0]?.domain || "");
    const defaultExternal =
      (st.target_type === "external" && st.target) ||
      meta.external_target ||
      (decoys[0]?.target || "www.microsoft.com:443");
    const activeFP = meta.fingerprint || "chrome";
    const activeClients = st.clients && st.clients.length ? st.clients : [{ id: draftSecrets?.uuid || "", email: "" }];
    const activeServerNames = (st.server_names && st.server_names.length)
      ? st.server_names
      : (defaultSelfSteal ? [defaultSelfSteal] : ["www.microsoft.com"]);
    const activeShortIDs = (st.short_ids && st.short_ids.length)
      ? st.short_ids
      : (draftSecrets?.short_id ? [draftSecrets.short_id] : []);

    const banners = [];
    if (snap.last_reload_error) {
      banners.push(`<div class="alert danger"><strong>上次延迟重启出现异常（已自动尝试回滚）：</strong>${esc(snap.last_reload_error)}</div>`);
    }
    if (st.legacy_warning) {
      banners.push(`<div class="alert warn">${esc(st.legacy_warning)}</div>`);
    }
    if (snap.reload_pending) {
      banners.push(`<div class="alert info">配置已通过校验并写入磁盘，后台正在倒计时平滑重启 Xray（避免经由代理访问时断连）...</div>`);
    }
    if (!snap.configured) {
      banners.push(`
        <div class="alert info m2-banner">
          <div>
            <strong>当前尚未配置任何节点（遵循初始无默认节点原则）。</strong>
            <div style="margin-top:3px;font-size:12.5px">请选择下方方案与伪装目标，点击「一键生成并保存配置」即可立即生成 UUID、X25519 密钥、ShortID 与二维码。</div>
          </div>
          ${candidates.length === 0 ? `<button type="button" class="btn btn-sm" id="px-goto-sites">前往网站管理建站</button>` : ""}
        </div>
      `);
    }

    const shareSectionHTML = snap.configured ? `
      <div class="card px-section">
        <div class="card-head">
          <div>
            <h2>客户端分享链接与离线二维码</h2>
            <p class="card-sub">由后端纯 Go 离线生成，不请求任何第三方二维码接口。扫码或复制即可导入主流客户端。</p>
          </div>
          <span class="badge ${st.scheme === "xhttp" ? "accent" : "ok"}">${st.scheme === "xhttp" ? "VLESS + REALITY + XHTTP" : "VLESS + REALITY + Vision"}</span>
        </div>
        ${snap.server_address_missing ? `<div class="alert warn" style="margin-bottom:12px">当前使用外部公共伪装目标，且尚未填写「服务器公网 IP / 域名」。请先在下方填写后保存，再生成可扫码的完整二维码。</div>` : ""}
        <div class="px-links-grid">
          ${links.map((item, idx) => `
            <div class="px-link-card">
              <div class="px-link-meta">
                <div>
                  <strong>用户 ${idx + 1}${item.email ? `（${esc(item.email)}）` : ""}</strong>
                  <div class="mono td-muted" style="font-size:11.5px;margin-top:2px">UUID：${esc(item.uuid)}</div>
                </div>
                <button type="button" class="btn btn-sm btn-primary" data-copy-link="${idx}">复制链接</button>
              </div>
              <div class="px-link-row">
                <div class="mono px-link-text">${esc(item.link)}</div>
                ${item.qr_data_url
                  ? `<div class="px-qr-box"><img src="${esc(item.qr_data_url)}" alt="VLESS 节点二维码" /><span>离线二维码</span></div>`
                  : `<div class="px-qr-box px-qr-empty"><span>待填写公网地址</span></div>`}
              </div>
            </div>
          `).join("")}
        </div>
        <div class="kv-grid" style="margin-top:12px">
          <div class="kv-item"><div class="kv-label">公钥（PublicKey / pbk）</div><div class="kv-val mono" style="font-size:12px;word-break:break-all">${esc(st.public_key || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">伪装域名（SNI）</div><div class="kv-val mono" style="font-size:12px">${esc((st.server_names || []).join(", ") || "—")}</div></div>
          <div class="kv-item"><div class="kv-label">回落目标（target / xver）</div><div class="kv-val mono" style="font-size:12px">${esc(st.target || "—")} / xver=${esc(st.xver)}</div></div>
          <div class="kv-item"><div class="kv-label">ShortID（sid）</div><div class="kv-val mono" style="font-size:12px">${esc((st.short_ids || [])[0] || "—")}</div></div>
        </div>
      </div>
    ` : "";

    root.innerHTML = `
      <div class="card m2-status-strip">
        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-label">Xray 服务状态</div>
            <div class="kv-val">
              <span class="badge ${snap.service_active ? "ok" : "warn"}">${snap.service_active ? "运行中" : esc(snap.service_status || "未运行")}</span>
            </div>
          </div>
          <div class="kv-item">
            <div class="kv-label">节点配置状态</div>
            <div class="kv-val">
              <span class="badge ${snap.configured ? "ok" : "muted"}">${snap.configured ? "已配置（443）" : "初始无节点"}</span>
            </div>
          </div>
          <div class="kv-item">
            <div class="kv-label">Xray 版本</div>
            <div class="kv-val mono" style="font-size:12px">${esc(snap.xray_version || "未检测到二进制")}</div>
          </div>
          <div class="kv-item">
            <div class="kv-label">配置文件路径</div>
            <div class="kv-val mono" style="font-size:11.5px;word-break:break-all">${esc(snap.config_path || "/usr/local/etc/xray/config.json")}</div>
          </div>
        </div>
      </div>

      ${banners.join("")}
      ${shareSectionHTML}

      <div class="card px-section">
        <div class="card-head">
          <div>
            <h2>Xray 小白一键强抗审查模式（默认推荐）</h2>
            <p class="card-sub">自动使用 Xray v26.11.9 官方参数（<span class="mono">method: "raw"</span> 或 <span class="mono">method: "xhttp"</span>），自偷本机站点时自动开启 <span class="mono">127.0.0.1:8443</span> + <span class="mono">xver: 1</span> 透传真实访客 IP。</p>
          </div>
          <button type="button" class="btn btn-sm" id="px-gen-btn">🎲 预览生成新密钥</button>
        </div>

        <form id="px-simple-form">
          <div class="form-group">
            <label>选择抗审查方案</label>
            <div class="m2-radio-row">
              <label class="m2-radio-card ${activeScheme === "vision" ? "active" : ""}" data-px-scheme="vision">
                <input type="radio" name="px-scheme" value="vision" ${activeScheme === "vision" ? "checked" : ""} />
                <div>
                  <strong>方案 1：VLESS + REALITY + Vision（主推）</strong>
                  <div class="field-hint">官方 <span class="mono">method: "raw"</span> + <span class="mono">xtls-rprx-vision</span>，延迟低、兼容性最佳。</div>
                </div>
              </label>
              <label class="m2-radio-card ${activeScheme === "xhttp" ? "active" : ""}" data-px-scheme="xhttp">
                <input type="radio" name="px-scheme" value="xhttp" ${activeScheme === "xhttp" ? "checked" : ""} />
                <div>
                  <strong>方案 2：VLESS + REALITY + XHTTP（备选）</strong>
                  <div class="field-hint">官方 <span class="mono">method: "xhttp"</span> + <span class="mono">xhttpSettings</span>（禁用过时 splithttp），适合特殊网络环境。</div>
                </div>
              </label>
            </div>
          </div>

          <div class="form-group">
            <label>选择 REALITY 伪装目标</label>
            <div class="m2-radio-row">
              <label class="m2-radio-card ${defaultTargetType === "self_steal" ? "active" : ""} ${candidates.length === 0 ? "is-disabled" : ""}" data-px-ttype="self_steal">
                <input type="radio" name="px-ttype" value="self_steal" ${defaultTargetType === "self_steal" ? "checked" : ""} ${candidates.length === 0 ? "disabled" : ""} />
                <div>
                  <strong>自偷本机公开站点（推荐）</strong>
                  <div class="field-hint">自动写入 <span class="mono">target: "127.0.0.1:8443"</span> 与 <span class="mono">xver: 1</span>，与同机多站点共存且保留真实访客 IP。</div>
                </div>
              </label>
              <label class="m2-radio-card ${defaultTargetType === "external" ? "active" : ""}" data-px-ttype="external">
                <input type="radio" name="px-ttype" value="external" ${defaultTargetType === "external" ? "checked" : ""} />
                <div>
                  <strong>外部公共伪装目标（未建站时可用）</strong>
                  <div class="field-hint">自动写入 <span class="mono">xver: 0</span>，无需提前建站即可开箱使用。</div>
                </div>
              </label>
            </div>
          </div>

          <div id="px-self-steal-box" class="form-group ${defaultTargetType === "self_steal" ? "" : "hidden"}">
            <label for="px-self-domain">本机公开站点（已自动排除面板后台域名）</label>
            <select id="px-self-domain">
              ${candidates.length === 0
                ? `<option value="">暂无已启用且有证书的公开站点</option>`
                : candidates.map((c) => `<option value="${esc(c.domain)}" ${c.domain === defaultSelfSteal ? "selected" : ""}>${esc(c.domain)}（${esc(c.mode === "php" ? "PHP 站点" : c.mode === "proxy" ? "反向代理" : "静态站点")}）</option>`).join("")}
            </select>
            ${blockedDomains.length > 0 ? `<div class="field-hint">安全策略已自动屏蔽面板后台域名：<span class="mono">${esc(blockedDomains.join(", "))}</span>（接口层同步硬拦截）。</div>` : ""}
          </div>

          <div id="px-external-box" class="form-group ${defaultTargetType === "external" ? "" : "hidden"}">
            <div class="form-row">
              <div>
                <label for="px-ext-preset">快速选择公共伪装域名</label>
                <select id="px-ext-preset">
                  <option value="">-- 自定义填写 --</option>
                  ${decoys.map((d) => `<option value="${esc(d.target)}" ${d.target === defaultExternal ? "selected" : ""}>${esc(d.label)}（${esc(d.server_name)}）</option>`).join("")}
                </select>
              </div>
              <div>
                <label for="px-ext-target">外部伪装目标（host:port）</label>
                <input id="px-ext-target" class="mono" type="text" placeholder="www.microsoft.com:443" value="${esc(defaultExternal)}" />
              </div>
            </div>
          </div>

          <div class="form-row-3">
            <div class="form-group">
              <label for="px-server-addr">客户端连接地址（选填）</label>
              <input id="px-server-addr" class="mono" type="text" placeholder="自偷时留空自动用站点域名" value="${esc(meta.server_address || "")}" />
              <div class="field-hint">外部伪装时请填入本机公网 IP 或解析域名，用于生成二维码。</div>
            </div>
            <div class="form-group">
              <label for="px-fp">客户端 uTLS 指纹</label>
              <select id="px-fp">
                ${fps.map((f) => `<option value="${esc(f)}" ${f === activeFP ? "selected" : ""}>${esc(f)}${f === "chrome" ? "（默认推荐）" : ""}</option>`).join("")}
              </select>
            </div>
            <div class="form-group">
              <label for="px-remark">节点备注名称（选填）</label>
              <input id="px-remark" type="text" placeholder="VPSHub-REALITY" value="${esc(meta.remark || "")}" />
            </div>
          </div>

          <div id="px-draft-secrets" class="alert ok hidden" style="margin-bottom:12px"></div>

          <div class="btn-row">
            <button type="submit" class="btn btn-primary" id="px-simple-save">
              ${snap.configured ? "保存并应用配置（1.5s 后平滑重启）" : "一键生成并保存配置（1.5s 后平滑重启）"}
            </button>
          </div>
        </form>
      </div>

      <details class="card px-section px-collapse">
        <summary>
          <span>专业化配置模式（进阶展开：多用户 / 多 SNI / XHTTP 子模式 / 防探测与后量子）</span>
          <span class="badge muted">进阶</span>
        </summary>
        <div class="px-collapse-body">
          <form id="px-adv-form">
            <div class="form-row">
              <div class="form-group">
                <label for="px-adv-scheme">传输方案</label>
                <select id="px-adv-scheme">
                  <option value="vision" ${activeScheme === "vision" ? "selected" : ""}>VLESS + REALITY + Vision（method: "raw"）</option>
                  <option value="xhttp" ${activeScheme === "xhttp" ? "selected" : ""}>VLESS + REALITY + XHTTP（method: "xhttp"）</option>
                </select>
              </div>
              <div class="form-group">
                <label for="px-adv-ttype">伪装目标模式</label>
                <select id="px-adv-ttype">
                  <option value="self_steal" ${defaultTargetType === "self_steal" ? "selected" : ""} ${candidates.length === 0 ? "disabled" : ""}>本机公开站点自偷（127.0.0.1:8443 + xver: 1）</option>
                  <option value="external" ${defaultTargetType === "external" ? "selected" : ""}>外部公共伪装目标（xver: 0）</option>
                </select>
              </div>
            </div>

            <div class="form-row" id="px-adv-xhttp-row">
              <div class="form-group">
                <label for="px-adv-xmode">XHTTP 子模式</label>
                <select id="px-adv-xmode">
                  ${xModes.map((m) => `<option value="${esc(m)}" ${m === (st.xhttp_mode || "auto") ? "selected" : ""}>${esc(m)}</option>`).join("")}
                </select>
              </div>
              <div class="form-group">
                <label for="px-adv-xpath">XHTTP 自定义 Path</label>
                <input id="px-adv-xpath" class="mono" type="text" value="${esc(st.xhttp_path || "/xhttp")}" placeholder="/xhttp" />
              </div>
            </div>

            <div class="form-group">
              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
                <label style="margin:0">多用户 UUID 列表</label>
                <button type="button" class="btn btn-sm" id="px-add-client">+ 添加用户</button>
              </div>
              <div id="px-clients-wrap" class="px-clients-wrap">
                ${activeClients.map((c, idx) => renderClientRow(c, idx)).join("")}
              </div>
            </div>

            <div class="form-row">
              <div class="form-group">
                <label for="px-adv-snis">serverNames 列表（每行一个，严禁 * 通配符与面板域名）</label>
                <textarea id="px-adv-snis" class="mono" rows="3" placeholder="blog.example.com">${esc(activeServerNames.join("\n"))}</textarea>
              </div>
              <div class="form-group">
                <label for="px-adv-sids">shortIds 列表（每行一个，2–16 位偶数十六进制）</label>
                <textarea id="px-adv-sids" class="mono" rows="3" placeholder="a1b2c3d4e5f6">${esc(activeShortIDs.join("\n"))}</textarea>
              </div>
            </div>

            <div class="form-row">
              <div class="form-group">
                <label for="px-adv-priv">X25519 私钥（留空保留现有私钥）</label>
                <input id="px-adv-priv" class="mono" type="text" value="${esc(st.private_key || "")}" placeholder="43 位 Base64URL 私钥" />
              </div>
              <div class="form-group">
                <label for="px-adv-ext">外部伪装目标（仅 external 模式生效）</label>
                <input id="px-adv-ext" class="mono" type="text" value="${esc(defaultExternal)}" placeholder="www.microsoft.com:443" />
              </div>
            </div>

            <div class="form-row-3">
              <div class="form-group">
                <label for="px-adv-timediff">maxTimeDiff（毫秒，0 为不限制）</label>
                <input id="px-adv-timediff" type="number" min="0" value="${esc(st.max_time_diff || 0)}" />
              </div>
              <div class="form-group">
                <label for="px-adv-minver">minClientVer（选填）</label>
                <input id="px-adv-minver" class="mono" type="text" value="${esc(st.min_client_ver || "")}" placeholder="例如 1.8.0" />
              </div>
              <div class="form-group">
                <label for="px-adv-maxver">maxClientVer（选填）</label>
                <input id="px-adv-maxver" class="mono" type="text" value="${esc(st.max_client_ver || "")}" placeholder="留空不限" />
              </div>
            </div>

            <div class="form-group">
              <label for="px-adv-mldsa">后量子参数 mldsa65Seed（选填）</label>
              <input id="px-adv-mldsa" class="mono" type="text" value="${esc(st.mldsa65_seed || "")}" placeholder="留空不启用后量子签名校验" />
            </div>

            <div class="form-row">
              <div class="form-group">
                <label>limitFallbackUpload（防探测上传限速，全 0 禁用）</label>
                <div class="px-limit-row">
                  <input id="px-adv-lu-after" type="number" min="0" placeholder="afterBytes" value="${esc(st.limit_fallback_upload?.afterBytes || "")}" />
                  <input id="px-adv-lu-rate" type="number" min="0" placeholder="bytesPerSec" value="${esc(st.limit_fallback_upload?.bytesPerSec || "")}" />
                  <input id="px-adv-lu-burst" type="number" min="0" placeholder="burstBytesPerSec" value="${esc(st.limit_fallback_upload?.burstBytesPerSec || "")}" />
                </div>
              </div>
              <div class="form-group">
                <label>limitFallbackDownload（防探测下载限速，全 0 禁用）</label>
                <div class="px-limit-row">
                  <input id="px-adv-ld-after" type="number" min="0" placeholder="afterBytes" value="${esc(st.limit_fallback_download?.afterBytes || "")}" />
                  <input id="px-adv-ld-rate" type="number" min="0" placeholder="bytesPerSec" value="${esc(st.limit_fallback_download?.bytesPerSec || "")}" />
                  <input id="px-adv-ld-burst" type="number" min="0" placeholder="burstBytesPerSec" value="${esc(st.limit_fallback_download?.burstBytesPerSec || "")}" />
                </div>
              </div>
            </div>

            <div class="btn-row">
              <button type="submit" class="btn btn-primary" id="px-adv-save">保存专业化配置（1.5s 后平滑重启）</button>
            </div>
          </form>
        </div>
      </details>

      <details class="card px-section px-collapse">
        <summary>
          <span>原始 JSON 高级编辑器（保存前强制执行语法 + 安全拦截 + xray run -test）</span>
          <span class="badge muted">高级</span>
        </summary>
        <div class="px-collapse-body">
          <p class="field-hint" style="margin:0 0 8px">可直接编辑完整 <span class="mono">config.json</span>。后端严格拦截已过时的 <span class="mono">splithttp</span> 字段、通配符 <span class="mono">*</span> 以及面板后台域名。</p>
          <textarea id="px-raw-json" class="mono px-raw-editor" rows="16" spellcheck="false">${esc(snap.raw_json || "")}</textarea>
          <div class="btn-row" style="margin-top:10px">
            <button type="button" class="btn" id="px-raw-validate">仅校验语法与安全规则</button>
            <button type="button" class="btn btn-primary" id="px-raw-save">校验并保存原始 JSON（1.5s 后平滑重启）</button>
          </div>
        </div>
      </details>
    `;

    bindEvents();
  }

  function renderClientRow(c, idx) {
    return `
      <div class="px-client-row" data-client-row>
        <input type="text" class="mono" data-client-uuid placeholder="UUID（留空点右侧按钮生成）" value="${esc(c.id || "")}" />
        <input type="text" data-client-email placeholder="用户备注（选填）" value="${esc(c.email || "")}" />
        <button type="button" class="btn btn-sm" data-client-gen title="生成随机 UUID">生成</button>
        <button type="button" class="btn btn-sm btn-danger" data-client-del ${idx === 0 ? "title=\"移除此行\"" : ""}>删除</button>
      </div>
    `;
  }

  function randomUUIDFallback() {
    if (crypto && typeof crypto.randomUUID === "function") return crypto.randomUUID();
    return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (ch) => {
      const r = (Math.random() * 16) | 0;
      const v = ch === "x" ? r : (r & 0x3) | 0x8;
      return v.toString(16);
    });
  }

  function bindEvents() {
    document.getElementById("px-goto-sites")?.addEventListener("click", () => {
      if (typeof navigate === "function") navigate("sites");
    });

    document.querySelectorAll("[data-copy-link]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.copyLink);
        const item = (snap.share_links || [])[idx];
        if (item?.link) copyText(item.link, "已复制 VLESS 分享链接");
      });
    });

    // 小白模式 radio 样式联动
    document.querySelectorAll('input[name="px-scheme"]').forEach((r) => {
      r.addEventListener("change", () => {
        document.querySelectorAll("[data-px-scheme]").forEach((card) => {
          card.classList.toggle("active", card.dataset.pxScheme === r.value);
        });
      });
    });
    document.querySelectorAll('input[name="px-ttype"]').forEach((r) => {
      r.addEventListener("change", () => {
        document.querySelectorAll("[data-px-ttype]").forEach((card) => {
          card.classList.toggle("active", card.dataset.pxTtype === r.value);
        });
        document.getElementById("px-self-steal-box")?.classList.toggle("hidden", r.value !== "self_steal");
        document.getElementById("px-external-box")?.classList.toggle("hidden", r.value !== "external");
      });
    });
    document.getElementById("px-ext-preset")?.addEventListener("change", (e) => {
      if (e.target.value) {
        const inp = document.getElementById("px-ext-target");
        if (inp) inp.value = e.target.value;
      }
    });

    // 纯 Go 生成随机密钥预览（不落盘）
    document.getElementById("px-gen-btn")?.addEventListener("click", async () => {
      try {
        const res = await apiPost("/api/proxy/xray/generate", {});
        draftSecrets = res.data;
        const box = document.getElementById("px-draft-secrets");
        if (box) {
          box.classList.remove("hidden");
          box.innerHTML = `
            <strong>已生成新密钥预览（尚未写入配置文件，点击下方“保存”才生效）：</strong>
            <div class="mono" style="font-size:11.5px;margin-top:4px;word-break:break-all">
              UUID: ${esc(draftSecrets.uuid)}<br/>
              PublicKey: ${esc(draftSecrets.public_key)}<br/>
              ShortID: ${esc(draftSecrets.short_id)}
            </div>
          `;
        }
        toast("已生成新的 X25519 密钥、UUID 与 ShortID 预览", "ok");
      } catch (err) {
        toast(`生成密钥失败：${err.message}`, "danger");
      }
    });

    // 小白模式提交
    document.getElementById("px-simple-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("px-simple-save");
      const scheme = document.querySelector('input[name="px-scheme"]:checked')?.value || "vision";
      const targetType = document.querySelector('input[name="px-ttype"]:checked')?.value || "external";
      const payload = {
        scheme,
        target_type: targetType,
        self_steal_domain: document.getElementById("px-self-domain")?.value || "",
        external_target: document.getElementById("px-ext-target")?.value.trim() || "",
        server_address: document.getElementById("px-server-addr")?.value.trim() || "",
        fingerprint: document.getElementById("px-fp")?.value || "chrome",
        remark: document.getElementById("px-remark")?.value.trim() || "",
      };
      if (draftSecrets) {
        payload.uuid = draftSecrets.uuid;
        payload.private_key = draftSecrets.private_key;
        payload.short_id = draftSecrets.short_id;
      }
      if (btn) btn.disabled = true;
      try {
        const res = await apiPost("/api/proxy/xray/simple", payload);
        snap = res.data || snap;
        draftSecrets = null;
        renderAll();
        toast(`已通过校验并保存，后台将在 ${((res.reload_delay_ms || 1500) / 1000).toFixed(1)} 秒后平滑重启 Xray`, "ok", 4500);
        schedulePostReloadRefresh(res.reload_delay_ms || 1500);
      } catch (err) {
        toast(`保存失败：${err.message}`, "danger", 5500);
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    // 专业化模式：XHTTP 参数可见性联动
    const advScheme = document.getElementById("px-adv-scheme");
    const syncAdvXhttpRow = () => {
      document.getElementById("px-adv-xhttp-row")?.classList.toggle("hidden", advScheme?.value !== "xhttp");
    };
    advScheme?.addEventListener("change", syncAdvXhttpRow);
    syncAdvXhttpRow();

    const bindClientRow = (row) => {
      row.querySelector("[data-client-gen]")?.addEventListener("click", () => {
        const input = row.querySelector("[data-client-uuid]");
        if (input) input.value = randomUUIDFallback();
      });
      row.querySelector("[data-client-del]")?.addEventListener("click", () => {
        const wrap = document.getElementById("px-clients-wrap");
        if (wrap && wrap.querySelectorAll("[data-client-row]").length <= 1) {
          toast("至少需要保留一个用户行", "warn");
          return;
        }
        row.remove();
      });
    };
    document.querySelectorAll("#px-clients-wrap [data-client-row]").forEach(bindClientRow);

    document.getElementById("px-add-client")?.addEventListener("click", () => {
      const wrap = document.getElementById("px-clients-wrap");
      if (!wrap) return;
      const tmp = document.createElement("div");
      tmp.innerHTML = renderClientRow({ id: randomUUIDFallback(), email: "" }, wrap.children.length);
      const row = tmp.firstElementChild;
      bindClientRow(row);
      wrap.appendChild(row);
    });

    // 专业化模式提交
    document.getElementById("px-adv-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("px-adv-save");
      const clients = [];
      document.querySelectorAll("#px-clients-wrap [data-client-row]").forEach((row) => {
        const id = row.querySelector("[data-client-uuid]")?.value.trim() || "";
        const email = row.querySelector("[data-client-email]")?.value.trim() || "";
        if (id) clients.push({ id, email });
      });
      const payload = {
        scheme: document.getElementById("px-adv-scheme")?.value || "vision",
        target_type: document.getElementById("px-adv-ttype")?.value || "external",
        self_steal_domain: document.getElementById("px-self-domain")?.value || "",
        external_target: document.getElementById("px-adv-ext")?.value.trim() || "",
        server_address: document.getElementById("px-server-addr")?.value.trim() || "",
        fingerprint: document.getElementById("px-fp")?.value || "chrome",
        remark: document.getElementById("px-remark")?.value.trim() || "",
        clients,
        server_names: splitLines(document.getElementById("px-adv-snis")?.value || ""),
        short_ids: splitLines(document.getElementById("px-adv-sids")?.value || ""),
        private_key: document.getElementById("px-adv-priv")?.value.trim() || "",
        xhttp_mode: document.getElementById("px-adv-xmode")?.value || "auto",
        xhttp_path: document.getElementById("px-adv-xpath")?.value.trim() || "/xhttp",
        max_time_diff: parseOptionalInt(document.getElementById("px-adv-timediff")?.value),
        min_client_ver: document.getElementById("px-adv-minver")?.value.trim() || "",
        max_client_ver: document.getElementById("px-adv-maxver")?.value.trim() || "",
        mldsa65_seed: document.getElementById("px-adv-mldsa")?.value.trim() || "",
        limit_fallback_upload: limitFromInputs(
          document.getElementById("px-adv-lu-after")?.value,
          document.getElementById("px-adv-lu-rate")?.value,
          document.getElementById("px-adv-lu-burst")?.value
        ),
        limit_fallback_download: limitFromInputs(
          document.getElementById("px-adv-ld-after")?.value,
          document.getElementById("px-adv-ld-rate")?.value,
          document.getElementById("px-adv-ld-burst")?.value
        ),
      };
      if (btn) btn.disabled = true;
      try {
        const res = await apiPost("/api/proxy/xray/advanced", payload);
        snap = res.data || snap;
        renderAll();
        toast("专业化配置已通过校验并保存，1.5 秒后平滑重启 Xray", "ok", 4500);
        schedulePostReloadRefresh(res.reload_delay_ms || 1500);
      } catch (err) {
        toast(`保存专业化配置失败：${err.message}`, "danger", 5500);
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    // 原始 JSON 仅校验 / 保存
    const submitRaw = async (validateOnly) => {
      const rawText = document.getElementById("px-raw-json")?.value || "";
      const payload = {
        raw_json: rawText,
        validate_only: validateOnly,
        server_address: document.getElementById("px-server-addr")?.value.trim() || "",
        fingerprint: document.getElementById("px-fp")?.value || "chrome",
        remark: document.getElementById("px-remark")?.value.trim() || "",
      };
      try {
        const res = await apiPost("/api/proxy/xray/raw", payload);
        if (validateOnly) {
          toast("JSON 语法、安全规则与 xray run -test 校验全部通过", "ok", 3500);
          return;
        }
        snap = res.data || snap;
        renderAll();
        toast("原始 JSON 配置已通过校验并保存，1.5 秒后平滑重启 Xray", "ok", 4500);
        schedulePostReloadRefresh(res.reload_delay_ms || 1500);
      } catch (err) {
        toast(`原始 JSON 校验失败：${err.message}`, "danger", 6000);
      }
    };
    document.getElementById("px-raw-validate")?.addEventListener("click", () => submitRaw(true));
    document.getElementById("px-raw-save")?.addEventListener("click", () => submitRaw(false));
  }

  loadStatus(false);

  return () => {
    disposed = true;
    if (reloadRefreshTimer) window.clearTimeout(reloadRefreshTimer);
    if (typeof cleanupHysteria === "function") cleanupHysteria();
  };
}
