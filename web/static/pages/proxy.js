import { apiGet, apiPost } from "../api.js";
import { copyText, esc, svgIcon, toast } from "../ui.js";
import { mountHysteriaSection } from "./proxy_hysteria.js";
import { mountDaeSection, mountTrafficSection } from "./routing.js";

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

function renderHeaderActions(el, actions) {
  if (!el) return;
  el.innerHTML = "";
  (actions || []).forEach((a) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `btn btn-sm ${a.className || ""}`.trim();
    if (a.icon) {
      btn.innerHTML = `${svgIcon(a.icon)} ${esc(a.label)}`;
    } else {
      btn.textContent = a.label;
    }
    btn.disabled = Boolean(a.disabled);
    btn.addEventListener("click", a.onClick);
    el.appendChild(btn);
  });
}

function mountRealitySection(container, { navigate, onRegisterActions } = {}) {
  let disposed = false;
  let snap = null;
  let draftSecrets = null;
  let reloadRefreshTimer = null;

  container.innerHTML = `<div class="card"><span class="td-muted">正在加载 Xray 运行状态与本机公开站点...</span></div>`;

  let generatingSecrets = false;

  if (typeof onRegisterActions === "function") {
    onRegisterActions([
      { label: "刷新状态", icon: "refresh", onClick: () => loadStatus(true) },
      { label: "预览生成新密钥", icon: "dice", onClick: () => generateSecrets() },
    ]);
  }

  async function generateSecrets(targetMode = "simple") {
    if (generatingSecrets) return;
    generatingSecrets = true;
    const genBtns = [container.querySelector("#px-gen-btn"), container.querySelector("#px-adv-gen-keys")].filter(Boolean);
    genBtns.forEach((b) => { b.disabled = true; });
    try {
      const res = await apiPost("/api/proxy/xray/generate", {});
      draftSecrets = res.data;
      const box = container.querySelector("#px-draft-secrets");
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
      if (targetMode === "adv_key") {
        const privInp = container.querySelector("#px-adv-priv");
        const pubEl = container.querySelector("#px-adv-pub-preview");
        if (privInp && draftSecrets.private_key) privInp.value = draftSecrets.private_key;
        if (pubEl && draftSecrets.public_key) pubEl.textContent = draftSecrets.public_key;
        toast("已生成新的 X25519 密钥对并填入专业表单（点击保存后生效）", "ok");
      } else {
        toast("已生成新的 X25519 密钥、UUID 与 ShortID 预览", "ok");
      }
    } catch (err) {
      toast(`生成密钥失败：${err.message}`, "danger");
    } finally {
      generatingSecrets = false;
      genBtns.forEach((b) => { b.disabled = false; });
    }
  }

  function randomShortIDHex(len = 12) {
    const bytes = new Uint8Array(Math.floor(len / 2));
    if (crypto && typeof crypto.getRandomValues === "function") {
      crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < bytes.length; i += 1) bytes[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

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
      container.innerHTML = `<div class="alert danger">加载代理服务状态失败：${esc(err.message)}</div>`;
    }
  }

  function schedulePostReloadRefresh(delayMs) {
    if (reloadRefreshTimer) window.clearTimeout(reloadRefreshTimer);
    reloadRefreshTimer = window.setTimeout(() => {
      if (!disposed) loadStatus(false);
    }, Math.max(delayMs + 500, 2000));
  }

  function renderClientRow(c, idx) {
    const flowVal = c.flow || "";
    return `
      <div class="px-client-row" data-client-row>
        <input type="text" class="mono" data-client-uuid placeholder="UUID（留空点右侧按钮生成）" value="${esc(c.id || "")}" />
        <input type="text" data-client-email placeholder="用户备注（选填）" value="${esc(c.email || "")}" />
        <select data-client-flow title="Vision 模式下流控选项；XHTTP 模式下自动留空">
          <option value="" ${flowVal === "" ? "selected" : ""}>flow: 自动</option>
          <option value="xtls-rprx-vision" ${flowVal === "xtls-rprx-vision" ? "selected" : ""}>xtls-rprx-vision</option>
          <option value="none" ${flowVal === "none" ? "selected" : ""}>禁用 flow（空）</option>
        </select>
        <button type="button" class="btn btn-sm" data-client-gen title="生成随机 UUID">生成</button>
        <button type="button" class="btn btn-sm btn-danger" data-client-del ${idx === 0 ? 'title="移除此行"' : ""}>删除</button>
      </div>
    `;
  }

  function randomUUIDFallback() {
    if (crypto && typeof crypto.randomUUID === "function") return crypto.randomUUID();
    if (crypto && typeof crypto.getRandomValues === "function") {
      const b = new Uint8Array(16);
      crypto.getRandomValues(b);
      b[6] = (b[6] & 0x0f) | 0x40;
      b[8] = (b[8] & 0x3f) | 0x80;
      const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
      return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
    }
    throw new Error("当前浏览器环境不支持安全随机数生成");
  }

  function renderAll() {
    if (!snap) return;

    const st = snap.state || {};
    const meta = snap.meta || {};
    const candidates = snap.self_steal_candidates || [];
    const blockedDomains = snap.blocked_panel_domains || [];
    const decoys = snap.recommended_decoys || [];
    const fps = snap.allowed_fingerprints || ["chrome"];
    const xModes = snap.allowed_xhttp_modes || ["auto"];
    const domStrategies = snap.allowed_domain_strategies || ["AsIs", "UseIP", "UseIPv4", "UseIPv6", "UseIPv4v6", "UseIPv6v4"];
    const sniffProtos = snap.allowed_sniff_dest_override || ["http", "tls", "quic", "fakedns"];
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
    const activeSpiderX = meta.spider_x || "";
    const activeXver = st.configured ? Number(st.xver ?? (defaultTargetType === "self_steal" ? 1 : 0)) : (defaultTargetType === "self_steal" ? 1 : 0);
    const activeDomStrategy = st.domain_strategy || "UseIPv4v6";
    const activeSniff = st.sniffing || { enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: true };
    const activeSniffProtos = new Set((activeSniff.destOverride || []).map((x) => String(x).toLowerCase()));
    const activeClients = st.clients && st.clients.length ? st.clients : [{ id: draftSecrets?.uuid || "", email: "", flow: "" }];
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

    const hasActiveSelfCandidate = Boolean(defaultSelfSteal && candidates.some((c) => c.domain === defaultSelfSteal));
    const shareBodyHTML = snap.configured
      ? `${snap.server_address_missing ? `<div class="alert warn" style="margin-bottom:10px">当前使用外部公共伪装目标，且尚未填写「连接地址」。请先在上方填写后保存，再生成完整二维码。</div>` : ""}
        <div class="px-links-grid">
          ${links.map((item, idx) => `
            <div class="px-link-card">
              <div class="px-link-meta">
                <div>
                  <strong>用户 ${idx + 1}${item.email ? `（${esc(item.email)}）` : ""}</strong>
                  <div class="mono td-muted" style="font-size:11px;margin-top:2px;word-break:break-all">UUID：${esc(item.uuid)}</div>
                </div>
                <button type="button" class="btn btn-sm btn-primary" data-copy-link="${idx}">${svgIcon("copy")} 复制链接</button>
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
        <div class="px-kv-grid-3">
          <div class="px-kv-stack">
            <div class="k">
              <span>公钥（pbk）</span>
              ${st.public_key ? `<button type="button" class="btn btn-sm" data-copy-text="${esc(st.public_key)}" data-copy-label="已复制公钥">${svgIcon("copy")} 复制</button>` : ""}
            </div>
            <div class="v mono">${esc(st.public_key || "—")}</div>
          </div>
          <div class="px-kv-stack">
            <div class="k"><span>SNI / 回落目标</span></div>
            <div class="v mono">${esc((st.server_names || []).join(", ") || "—")} → ${esc(st.target || "—")}${Number(st.xver) > 0 ? ` (xver=${esc(st.xver)})` : ""}</div>
          </div>
          <div class="px-kv-stack">
            <div class="k">
              <span>ShortID（sid）</span>
              ${(st.short_ids || [])[0] ? `<button type="button" class="btn btn-sm" data-copy-text="${esc((st.short_ids || [])[0])}" data-copy-label="已复制 ShortID">${svgIcon("copy")} 复制</button>` : ""}
            </div>
            <div class="v mono">${esc((st.short_ids || [])[0] || "—")}</div>
          </div>
        </div>`
      : `<div class="empty-box">保存配置后，此处将自动展示分享链接、离线二维码及关键参数摘要。</div>`;

    container.innerHTML = `
      ${banners.join("")}

      <div class="grid-2-1">
        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Xray REALITY 快捷配置</h2>
              <p class="card-sub">443/TCP 端口复用：选择本机已签发证书的自建站点作为伪装目标，或指定外部域名进行回落伪装。</p>
            </div>
            <button type="button" class="btn btn-sm" id="px-gen-btn">${svgIcon("dice")} 生成新密钥</button>
          </div>

          <form id="px-simple-form">
            <div class="form-group">
              <label>传输方案</label>
              <div class="m2-radio-row">
                <label class="m2-radio-card ${activeScheme === "vision" ? "active" : ""}" data-px-scheme="vision">
                  <input type="radio" name="px-scheme" value="vision" ${activeScheme === "vision" ? "checked" : ""} />
                  <div>
                    <strong>VLESS + REALITY + Vision（主推）</strong>
                    <div class="field-hint"><span class="mono">method: "raw"</span> + <span class="mono">xtls-rprx-vision</span>，延迟低。</div>
                  </div>
                </label>
                <label class="m2-radio-card ${activeScheme === "xhttp" ? "active" : ""}" data-px-scheme="xhttp">
                  <input type="radio" name="px-scheme" value="xhttp" ${activeScheme === "xhttp" ? "checked" : ""} />
                  <div>
                    <strong>VLESS + REALITY + XHTTP（备选）</strong>
                    <div class="field-hint"><span class="mono">method: "xhttp"</span> + <span class="mono">xhttpSettings</span>（禁用 splithttp）。</div>
                  </div>
                </label>
              </div>
            </div>

            <div class="form-group">
              <label>REALITY 伪装目标</label>
              <div class="m2-radio-row">
                <label class="m2-radio-card ${defaultTargetType === "self_steal" ? "active" : ""} ${candidates.length === 0 && !defaultSelfSteal ? "is-disabled" : ""}" data-px-ttype="self_steal">
                  <input type="radio" name="px-ttype" value="self_steal" ${defaultTargetType === "self_steal" ? "checked" : ""} ${candidates.length === 0 && !defaultSelfSteal ? "disabled" : ""} />
                  <div>
                    <strong>本机自建站点 <span class="badge ok">推荐</span></strong>
                    <div class="field-hint">自动启用 PROXY Protocol（<span class="mono">127.0.0.1:8443</span>），与站点共存</div>
                  </div>
                </label>
                <label class="m2-radio-card ${defaultTargetType === "external" ? "active" : ""}" data-px-ttype="external">
                  <input type="radio" name="px-ttype" value="external" ${defaultTargetType === "external" ? "checked" : ""} />
                  <div>
                    <strong>外部公共域名（免建站）</strong>
                    <div class="field-hint">回落到受信任的公共 TLS 站点，开箱即用</div>
                  </div>
                </label>
              </div>
            </div>

            <div id="px-self-steal-box" class="form-group ${defaultTargetType === "self_steal" ? "" : "hidden"}">
              <label for="px-self-domain">本机公开站点（已自动排除面板后台域名）</label>
              <select id="px-self-domain">
                ${defaultSelfSteal && !hasActiveSelfCandidate
                  ? `<option value="${esc(defaultSelfSteal)}" selected>${esc(defaultSelfSteal)}（当前配置，站点已禁用或证书不可用）</option>`
                  : ""}
                ${candidates.length === 0 && !defaultSelfSteal
                  ? `<option value="">暂无已启用且有证书的公开站点</option>`
                  : candidates.map((c) => `<option value="${esc(c.domain)}" ${c.domain === defaultSelfSteal ? "selected" : ""}>${esc(c.domain)}（${esc(c.mode === "php" ? "PHP 站点" : c.mode === "proxy" ? "反向代理" : "静态站点")}）</option>`).join("")}
              </select>
              ${defaultTargetType === "self_steal" && defaultSelfSteal && !hasActiveSelfCandidate
                ? `<div class="alert warn" style="margin-top:8px">当前绑定的自建域名 <strong>${esc(defaultSelfSteal)}</strong> 不在可用候选站点列表中（可能已禁用或证书缺失），请检查站点与证书状态或更换目标。</div>`
                : ""}
              ${blockedDomains.length > 0 ? `<div class="field-hint">安全策略已自动屏蔽面板后台域名：<span class="mono">${esc(blockedDomains.join(", "))}</span></div>` : ""}
            </div>

            <div id="px-external-box" class="form-group ${defaultTargetType === "external" ? "" : "hidden"}">
              <div class="form-2">
                <div class="field" style="margin-bottom:0">
                  <label for="px-ext-preset">快速选择公共伪装域名</label>
                  <select id="px-ext-preset">
                    <option value="">-- 自定义填写 --</option>
                    ${decoys.map((d) => `<option value="${esc(d.target)}" ${d.target === defaultExternal ? "selected" : ""}>${esc(d.label)}（${esc(d.server_name)}）</option>`).join("")}
                  </select>
                </div>
                <div class="field" style="margin-bottom:0">
                  <label for="px-ext-target">外部伪装目标（host:port）</label>
                  <input id="px-ext-target" class="mono" type="text" placeholder="www.microsoft.com:443" value="${esc(defaultExternal)}" />
                </div>
              </div>
            </div>

            <div class="form-row-3">
              <div class="field">
                <label for="px-server-addr">客户端连接地址（选填）</label>
                <input id="px-server-addr" class="mono" type="text" placeholder="自偷时留空自动用域名" value="${esc(meta.server_address || "")}" />
              </div>
              <div class="field">
                <label for="px-fp">客户端 uTLS 指纹</label>
                <select id="px-fp">
                  ${fps.map((f) => `<option value="${esc(f)}" ${f === activeFP ? "selected" : ""}>${esc(f)}${f === "chrome" ? "（推荐）" : ""}</option>`).join("")}
                </select>
              </div>
              <div class="field">
                <label for="px-remark">节点备注名称（选填）</label>
                <input id="px-remark" type="text" placeholder="VPSHub-REALITY" value="${esc(meta.remark || "")}" />
              </div>
            </div>

            <div id="px-draft-secrets" class="alert ok hidden" style="margin-bottom:12px"></div>

            <div class="btn-row">
              <button type="submit" class="btn btn-primary" id="px-simple-save">
                ${snap.configured ? "保存并应用配置" : "生成并保存配置"}
              </button>
            </div>
          </form>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">服务运行状态</h2>
              <p class="card-sub">${snap.configured ? (st.scheme === "xhttp" ? "VLESS + REALITY + XHTTP" : "VLESS + REALITY + Vision") : "尚未生成节点"}</p>
            </div>
            <span class="badge ${snap.service_active ? "ok" : "warn"}"><i class="dot"></i>${snap.service_active ? "运行中" : esc(snap.service_status || "未运行")}</span>
          </div>

          <div class="status-list">
            <div class="status-kv">
              <span class="k">节点配置</span>
              <span class="v">${snap.configured ? `<span class="badge ok">已配置（443/TCP）</span>` : `<span class="badge">未配置</span>`}</span>
            </div>
            <div class="status-kv">
              <span class="k">Xray 版本</span>
              <span class="v mono" style="font-size:11.5px">${esc(snap.xray_version || "未检测到二进制")}</span>
            </div>
            <div class="status-kv">
              <span class="k">配置文件</span>
              <span class="v mono" style="font-size:11.5px">${esc(snap.config_path || "/usr/local/etc/xray/config.json")}</span>
            </div>
            <div class="status-kv">
              <span class="k">客户端数量</span>
              <span class="v">${snap.configured ? `${links.length} 个` : "0 个"}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="card" style="margin-top:16px">
        <div class="card-head">
          <div>
            <h2 class="card-title">客户端分享与连接信息</h2>
            <p class="card-sub">离线生成本地二维码，不经过任何第三方接口。</p>
          </div>
        </div>
        ${shareBodyHTML}
      </div>

      <div class="adv-panel" id="px-adv-details" data-adv-panel style="margin-top:16px">
        <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="px-adv-details-body">
          <span class="adv-panel-arrow" aria-hidden="true">▸</span>
          <span class="adv-panel-label">专业参数配置</span>
          <span class="badge">进阶</span>
        </button>
        <div class="adv-panel-body" id="px-adv-details-body">
          <p class="field-hint" style="margin:0 0 12px">以下共享字段（传输方案、伪装目标、连接地址、指纹、备注）与上方精简表单<strong>双向实时同步</strong>；从上方保存时不会覆盖下方已设置的多用户与专业参数。</p>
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

            <div class="form-row">
              <div class="form-group">
                <label for="px-adv-self-domain">本机自偷站点（仅 self_steal 生效）</label>
                <select id="px-adv-self-domain">
                  ${candidates.length === 0
                    ? `<option value="">暂无已启用且有证书的公开站点</option>`
                    : candidates.map((c) => `<option value="${esc(c.domain)}" ${c.domain === defaultSelfSteal ? "selected" : ""}>${esc(c.domain)}</option>`).join("")}
                </select>
              </div>
              <div class="form-group">
                <label for="px-adv-ext">外部伪装目标 target / dest（仅 external 生效）</label>
                <input id="px-adv-ext" class="mono" type="text" value="${esc(defaultExternal)}" placeholder="www.microsoft.com:443" />
                ${st.dest ? `<div class="field-hint">当前配置兼容读取旧字段 dest：<span class="mono">${esc(st.dest)}</span>（保存时将规范化为 target）</div>` : ""}
              </div>
            </div>

            <div class="form-row-3">
              <div class="form-group">
                <label for="px-adv-server-addr">客户端连接地址</label>
                <input id="px-adv-server-addr" class="mono" type="text" value="${esc(meta.server_address || "")}" placeholder="自偷时留空自动用域名" />
              </div>
              <div class="form-group">
                <label for="px-adv-fp">客户端 uTLS 指纹（fp）</label>
                <select id="px-adv-fp">
                  ${fps.map((f) => `<option value="${esc(f)}" ${f === activeFP ? "selected" : ""}>${esc(f)}${f === "chrome" ? "（推荐）" : ""}</option>`).join("")}
                </select>
              </div>
              <div class="form-group">
                <label for="px-adv-remark">节点备注名称</label>
                <input id="px-adv-remark" type="text" value="${esc(meta.remark || "")}" placeholder="VPSHub-REALITY" />
              </div>
            </div>

            <div class="form-row-3">
              <div class="form-group">
                <label for="px-adv-spx">spiderX（分享链接 spx，选填）</label>
                <input id="px-adv-spx" class="mono" type="text" value="${esc(activeSpiderX)}" placeholder="如 / 或 /assets" />
              </div>
              <div class="form-group">
                <label for="px-adv-xver">Proxy Protocol 版本（xver）</label>
                <select id="px-adv-xver">
                  <option value="0" ${activeXver === 0 ? "selected" : ""}>0（外部伪装目标）</option>
                  <option value="1" ${activeXver === 1 ? "selected" : ""}>1（本机 Caddy 自偷推荐）</option>
                  <option value="2" ${activeXver === 2 ? "selected" : ""}>2（Proxy Protocol v2）</option>
                </select>
                <div class="field-hint">自偷 127.0.0.1:8443 必须为 1，否则 Caddy 无法解析真实 IP。</div>
              </div>
              <div class="form-group">
                <label for="px-adv-dom-strategy">出站 domainStrategy</label>
                <select id="px-adv-dom-strategy">
                  ${domStrategies.map((ds) => `<option value="${esc(ds)}" ${ds === activeDomStrategy ? "selected" : ""}>${esc(ds)}</option>`).join("")}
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

            <div class="form-group" style="padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--bg-inset)">
              <div style="display:flex;flex-wrap:wrap;align-items:center;gap:14px">
                <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer;font-weight:600">
                  <input type="checkbox" id="px-adv-sniff-enabled" style="width:auto" ${activeSniff.enabled !== false ? "checked" : ""} />
                  <span>启用流量嗅探（sniffing.enabled）</span>
                </label>
                <label style="display:flex;align-items:center;gap:6px;margin:0;cursor:pointer">
                  <input type="checkbox" id="px-adv-sniff-routeonly" style="width:auto" ${activeSniff.routeOnly !== false ? "checked" : ""} />
                  <span>仅用于路由（routeOnly）</span>
                </label>
              </div>
              <div style="display:flex;flex-wrap:wrap;gap:12px;margin-top:8px">
                ${sniffProtos.map((p) => `
                  <label style="display:flex;align-items:center;gap:5px;margin:0;cursor:pointer;font-size:12.5px">
                    <input type="checkbox" data-sniff-proto="${esc(p)}" style="width:auto" ${activeSniffProtos.has(p) ? "checked" : ""} />
                    <span class="mono">${esc(p)}</span>
                  </label>
                `).join("")}
              </div>
            </div>

            <div class="form-group">
              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
                <label style="margin:0;font-weight:550;font-size:13px">多用户 UUID / 备注 / Flow 列表</label>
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
                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
                  <label for="px-adv-sids" style="margin:0">shortIds 列表（每行一个，2–16 位偶数 hex）</label>
                  <button type="button" class="btn btn-sm" id="px-adv-add-sid">+ 生成 ShortID</button>
                </div>
                <textarea id="px-adv-sids" class="mono" rows="3" placeholder="a1b2c3d4e5f6">${esc(activeShortIDs.join("\n"))}</textarea>
              </div>
            </div>

            <div class="form-row">
              <div class="form-group">
                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
                  <label for="px-adv-priv" style="margin:0">X25519 私钥（留空保留现有私钥）</label>
                  <button type="button" class="btn btn-sm" id="px-adv-gen-keys">${svgIcon("dice")} 重新生成密钥对</button>
                </div>
                <div class="pwd-wrap">
                  <input id="px-adv-priv" class="mono" type="password" autocomplete="off" value="${esc(st.private_key || "")}" placeholder="43 位 Base64URL 私钥" />
                  <button type="button" class="pwd-toggle" data-pwd-toggle="px-adv-priv" aria-label="显示或隐藏私钥" title="显示或隐藏">${svgIcon("eye")}</button>
                </div>
                <div class="field-hint">当前公钥（pbk）：<span id="px-adv-pub-preview" class="mono">${esc(st.public_key || "保存或点击生成后显示")}</span></div>
              </div>
              <div class="form-group">
                <label for="px-adv-mldsa">后量子参数 mldsa65Seed（选填）</label>
                <div class="pwd-wrap">
                  <input id="px-adv-mldsa" class="mono" type="password" autocomplete="off" value="${esc(st.mldsa65_seed || "")}" placeholder="留空不启用后量子签名校验" />
                  <button type="button" class="pwd-toggle" data-pwd-toggle="px-adv-mldsa" aria-label="显示或隐藏 Seed" title="显示或隐藏">${svgIcon("eye")}</button>
                </div>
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
      </div>

      <div class="adv-panel" id="px-raw-details" data-adv-panel>
        <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="px-raw-details-body">
          <span class="adv-panel-arrow" aria-hidden="true">▸</span>
          <span class="adv-panel-label">原始 JSON 高级编辑器（保存前强制执行语法 + 安全拦截 + xray run -test）</span>
          <span class="badge">高级</span>
        </button>
        <div class="adv-panel-body" id="px-raw-details-body">
          <p class="field-hint" style="margin:0 0 8px">可直接编辑完整 <span class="mono">config.json</span>。后端严格拦截已过时的 <span class="mono">splithttp</span> 字段、通配符 <span class="mono">*</span> 以及面板后台域名。</p>
          <textarea id="px-raw-json" class="mono px-raw-editor" rows="16" spellcheck="false">${esc(snap.raw_json || "")}</textarea>
          <div class="btn-row" style="margin-top:10px">
            <button type="button" class="btn btn-sm" id="px-raw-validate">仅校验语法与安全规则</button>
            <button type="button" class="btn btn-sm btn-primary" id="px-raw-save">校验并保存原始 JSON（1.5s 后平滑重启）</button>
          </div>
        </div>
      </div>
    `;

    bindEvents();
  }

  function bindEvents() {
    const setAdvPanelOpen = (panel, shouldOpen) => {
      if (!panel) return;
      panel.classList.toggle("is-open", Boolean(shouldOpen));
      const head = panel.querySelector("[data-adv-toggle]");
      if (head) head.setAttribute("aria-expanded", String(Boolean(shouldOpen)));
      const arrow = panel.querySelector(".adv-panel-arrow");
      if (arrow) arrow.textContent = shouldOpen ? "▾" : "▸";
    };

    try {
      container.querySelectorAll("[data-adv-toggle]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const panel = btn.closest("[data-adv-panel]");
          if (!panel) return;
          setAdvPanelOpen(panel, !panel.classList.contains("is-open"));
        });
      });

      container.querySelector("#px-jump-adv")?.addEventListener("click", () => {
        const box = container.querySelector("#px-adv-details");
        if (!box) return;
        setAdvPanelOpen(box, true);
        const scrollToBox = () => {
          try {
            box.scrollIntoView({ behavior: "smooth", block: "start" });
          } catch {
            box.scrollIntoView(true);
          }
        };
        if (typeof window.requestAnimationFrame === "function") {
          window.requestAnimationFrame(scrollToBox);
        } else {
          scrollToBox();
        }
      });
    } catch (err) {
      console.error("绑定 Reality 专业配置折叠面板失败：", err);
    }

    container.querySelector("#px-goto-sites")?.addEventListener("click", () => {
      if (typeof navigate === "function") navigate("sites/list");
    });

    container.querySelectorAll("[data-copy-link]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.copyLink);
        const item = (snap.share_links || [])[idx];
        if (item?.link) copyText(item.link, "已复制 VLESS 分享链接");
      });
    });

    container.querySelectorAll("[data-copy-text]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const val = btn.dataset.copyText || "";
        if (val) copyText(val, btn.dataset.copyLabel || "已复制");
      });
    });

    container.querySelectorAll("[data-pwd-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const inp = container.querySelector(`#${btn.dataset.pwdToggle}`);
        if (!inp) return;
        inp.type = inp.type === "password" ? "text" : "password";
      });
    });

    // 精简表单与专业表单双向实时同步
    const bindInputSync = (selA, selB, evt = "input") => {
      const a = container.querySelector(selA);
      const b = container.querySelector(selB);
      if (!a || !b) return;
      a.addEventListener(evt, () => {
        if (b.value !== a.value) b.value = a.value;
      });
      b.addEventListener(evt, () => {
        if (a.value !== b.value) a.value = b.value;
      });
    };
    bindInputSync("#px-server-addr", "#px-adv-server-addr", "input");
    bindInputSync("#px-remark", "#px-adv-remark", "input");
    bindInputSync("#px-fp", "#px-adv-fp", "change");
    bindInputSync("#px-self-domain", "#px-adv-self-domain", "change");
    bindInputSync("#px-ext-target", "#px-adv-ext", "input");

    const syncTargetUI = (ttype) => {
      container.querySelectorAll('input[name="px-ttype"]').forEach((rad) => {
        rad.checked = rad.value === ttype;
      });
      container.querySelectorAll("[data-px-ttype]").forEach((card) => {
        card.classList.toggle("active", card.dataset.pxTtype === ttype);
      });
      container.querySelector("#px-self-steal-box")?.classList.toggle("hidden", ttype !== "self_steal");
      container.querySelector("#px-external-box")?.classList.toggle("hidden", ttype !== "external");
      const advTtype = container.querySelector("#px-adv-ttype");
      if (advTtype && advTtype.value !== ttype) advTtype.value = ttype;
      const xverSel = container.querySelector("#px-adv-xver");
      if (xverSel) xverSel.value = ttype === "self_steal" ? "1" : "0";
    };

    const syncSchemeUI = (schemeVal) => {
      container.querySelectorAll('input[name="px-scheme"]').forEach((rad) => {
        rad.checked = rad.value === schemeVal;
      });
      container.querySelectorAll("[data-px-scheme]").forEach((card) => {
        card.classList.toggle("active", card.dataset.pxScheme === schemeVal);
      });
      const advS = container.querySelector("#px-adv-scheme");
      if (advS && advS.value !== schemeVal) advS.value = schemeVal;
      container.querySelector("#px-adv-xhttp-row")?.classList.toggle("hidden", schemeVal !== "xhttp");
      container.querySelectorAll("[data-client-flow]").forEach((sel) => {
        sel.disabled = schemeVal === "xhttp";
      });
    };

    const updateFirstSNIFromTarget = (host) => {
      const clean = String(host || "").trim().replace(/^https?:\/\//i, "").split("/")[0].split(":")[0].trim();
      const sniBox = container.querySelector("#px-adv-snis");
      if (!sniBox || !clean) return;
      const lines = splitLines(sniBox.value);
      if (lines.length === 0) {
        sniBox.value = clean;
      } else {
        lines[0] = clean;
        sniBox.value = Array.from(new Set(lines)).join("\n");
      }
    };

    container.querySelectorAll('input[name="px-scheme"]').forEach((r) => {
      r.addEventListener("change", () => syncSchemeUI(r.value));
    });
    container.querySelectorAll('input[name="px-ttype"]').forEach((r) => {
      r.addEventListener("change", () => {
        syncTargetUI(r.value);
        if (r.value === "self_steal") {
          updateFirstSNIFromTarget(container.querySelector("#px-self-domain")?.value);
        } else {
          updateFirstSNIFromTarget(container.querySelector("#px-ext-target")?.value);
        }
      });
    });
    container.querySelector("#px-ext-preset")?.addEventListener("change", (e) => {
      if (e.target.value) {
        const inp = container.querySelector("#px-ext-target");
        const advInp = container.querySelector("#px-adv-ext");
        if (inp) inp.value = e.target.value;
        if (advInp) advInp.value = e.target.value;
        updateFirstSNIFromTarget(e.target.value);
      }
    });
    container.querySelector("#px-self-domain")?.addEventListener("change", (e) => {
      if (container.querySelector("#px-adv-ttype")?.value === "self_steal") updateFirstSNIFromTarget(e.target.value);
    });
    container.querySelector("#px-adv-self-domain")?.addEventListener("change", (e) => {
      if (container.querySelector("#px-adv-ttype")?.value === "self_steal") updateFirstSNIFromTarget(e.target.value);
    });

    container.querySelector("#px-gen-btn")?.addEventListener("click", () => generateSecrets("simple"));
    container.querySelector("#px-adv-gen-keys")?.addEventListener("click", () => generateSecrets("adv_key"));
    container.querySelector("#px-adv-add-sid")?.addEventListener("click", () => {
      const box = container.querySelector("#px-adv-sids");
      if (!box) return;
      const lines = splitLines(box.value);
      lines.push(randomShortIDHex(12));
      box.value = lines.join("\n");
      toast("已生成并追加新的 12 位 ShortID（点击保存后生效）", "ok", 2200);
    });
    container.querySelector("#px-adv-xver")?.addEventListener("change", (e) => {
      if (container.querySelector("#px-adv-ttype")?.value === "self_steal" && e.target.value !== "1") {
        toast("提醒：自偷本机 Caddy（127.0.0.1:8443）通常需要 xver=1 才能透传真实访客 IP", "warn", 4000);
      }
    });

    container.querySelector("#px-simple-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = container.querySelector("#px-simple-save");
      const scheme = container.querySelector('input[name="px-scheme"]:checked')?.value || "vision";
      const targetType = container.querySelector('input[name="px-ttype"]:checked')?.value || "external";
      const payload = {
        scheme,
        target_type: targetType,
        self_steal_domain: container.querySelector("#px-self-domain")?.value || "",
        external_target: container.querySelector("#px-ext-target")?.value.trim() || "",
        server_address: container.querySelector("#px-server-addr")?.value.trim() || "",
        fingerprint: container.querySelector("#px-fp")?.value || "chrome",
        remark: container.querySelector("#px-remark")?.value.trim() || "",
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

    const advScheme = container.querySelector("#px-adv-scheme");
    advScheme?.addEventListener("change", () => syncSchemeUI(advScheme.value));
    const advTtype = container.querySelector("#px-adv-ttype");
    advTtype?.addEventListener("change", () => syncTargetUI(advTtype.value));
    syncSchemeUI(advScheme?.value || "vision");

    const bindClientRow = (row) => {
      row.querySelector("[data-client-gen]")?.addEventListener("click", () => {
        const input = row.querySelector("[data-client-uuid]");
        if (input) input.value = randomUUIDFallback();
      });
      row.querySelector("[data-client-del]")?.addEventListener("click", () => {
        const wrap = container.querySelector("#px-clients-wrap");
        if (wrap && wrap.querySelectorAll("[data-client-row]").length <= 1) {
          toast("至少需要保留一个用户行", "warn");
          return;
        }
        row.remove();
      });
    };
    container.querySelectorAll("#px-clients-wrap [data-client-row]").forEach(bindClientRow);

    container.querySelector("#px-add-client")?.addEventListener("click", () => {
      const wrap = container.querySelector("#px-clients-wrap");
      if (!wrap) return;
      const tmp = document.createElement("div");
      tmp.innerHTML = renderClientRow({ id: randomUUIDFallback(), email: "" }, wrap.children.length);
      const row = tmp.firstElementChild;
      bindClientRow(row);
      wrap.appendChild(row);
    });

    container.querySelector("#px-adv-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = container.querySelector("#px-adv-save");
      const schemeVal = container.querySelector("#px-adv-scheme")?.value || "vision";
      const clients = [];
      container.querySelectorAll("#px-clients-wrap [data-client-row]").forEach((row) => {
        const id = row.querySelector("[data-client-uuid]")?.value.trim() || "";
        const email = row.querySelector("[data-client-email]")?.value.trim() || "";
        const flow = schemeVal === "xhttp" ? "" : (row.querySelector("[data-client-flow]")?.value || "");
        if (id) clients.push({ id, email, flow });
      });
      const destOverride = [];
      container.querySelectorAll("[data-sniff-proto]").forEach((cb) => {
        if (cb.checked) destOverride.push(cb.dataset.sniffProto);
      });
      const xverRaw = container.querySelector("#px-adv-xver")?.value;
      const xverVal = xverRaw !== undefined && xverRaw !== "" ? Number(xverRaw) : null;
      const payload = {
        scheme: schemeVal,
        target_type: container.querySelector("#px-adv-ttype")?.value || "external",
        self_steal_domain: container.querySelector("#px-adv-self-domain")?.value || container.querySelector("#px-self-domain")?.value || "",
        external_target: container.querySelector("#px-adv-ext")?.value.trim() || "",
        server_address: container.querySelector("#px-adv-server-addr")?.value.trim() || "",
        fingerprint: container.querySelector("#px-adv-fp")?.value || "chrome",
        spider_x: container.querySelector("#px-adv-spx")?.value.trim() || "",
        remark: container.querySelector("#px-adv-remark")?.value.trim() || "",
        xver: xverVal,
        sniffing: {
          enabled: Boolean(container.querySelector("#px-adv-sniff-enabled")?.checked),
          destOverride,
          routeOnly: Boolean(container.querySelector("#px-adv-sniff-routeonly")?.checked),
        },
        domain_strategy: container.querySelector("#px-adv-dom-strategy")?.value || "UseIPv4v6",
        clients,
        server_names: splitLines(container.querySelector("#px-adv-snis")?.value || ""),
        short_ids: splitLines(container.querySelector("#px-adv-sids")?.value || ""),
        private_key: container.querySelector("#px-adv-priv")?.value.trim() || "",
        xhttp_mode: container.querySelector("#px-adv-xmode")?.value || "auto",
        xhttp_path: container.querySelector("#px-adv-xpath")?.value.trim() || "/xhttp",
        max_time_diff: parseOptionalInt(container.querySelector("#px-adv-timediff")?.value),
        min_client_ver: container.querySelector("#px-adv-minver")?.value.trim() || "",
        max_client_ver: container.querySelector("#px-adv-maxver")?.value.trim() || "",
        mldsa65_seed: container.querySelector("#px-adv-mldsa")?.value.trim() || "",
        limit_fallback_upload: limitFromInputs(
          container.querySelector("#px-adv-lu-after")?.value,
          container.querySelector("#px-adv-lu-rate")?.value,
          container.querySelector("#px-adv-lu-burst")?.value
        ),
        limit_fallback_download: limitFromInputs(
          container.querySelector("#px-adv-ld-after")?.value,
          container.querySelector("#px-adv-ld-rate")?.value,
          container.querySelector("#px-adv-ld-burst")?.value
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

    const rawValBtn = container.querySelector("#px-raw-validate");
    const rawSaveBtn = container.querySelector("#px-raw-save");
    const submitRaw = async (validateOnly) => {
      const rawText = container.querySelector("#px-raw-json")?.value || "";
      const payload = {
        raw_json: rawText,
        validate_only: validateOnly,
        server_address: container.querySelector("#px-server-addr")?.value.trim() || "",
        fingerprint: container.querySelector("#px-fp")?.value || "chrome",
        remark: container.querySelector("#px-remark")?.value.trim() || "",
      };
      if (rawValBtn) rawValBtn.disabled = true;
      if (rawSaveBtn) rawSaveBtn.disabled = true;
      try {
        const res = await apiPost("/api/proxy/xray/raw", payload);
        if (validateOnly) {
          toast("JSON 语法、安全规则与配置自检全部通过", "ok", 3500);
          return;
        }
        snap = res.data || snap;
        renderAll();
        toast("原始 JSON 配置已通过校验并保存，1.5 秒后平滑重启 Xray", "ok", 4500);
        schedulePostReloadRefresh(res.reload_delay_ms || 1500);
      } catch (err) {
        toast(`原始 JSON 校验失败：${err.message}`, "danger", 6000);
      } finally {
        if (rawValBtn) rawValBtn.disabled = false;
        if (rawSaveBtn) rawSaveBtn.disabled = false;
      }
    };
    rawValBtn?.addEventListener("click", () => submitRaw(true));
    rawSaveBtn?.addEventListener("click", () => submitRaw(false));
  }

  loadStatus(false);

  return () => {
    disposed = true;
    if (reloadRefreshTimer) window.clearTimeout(reloadRefreshTimer);
  };
}

export function renderProxyPage(container, { navigate, initialTab = "reality", onTabChange } = {}) {
  const validTabs = ["reality", "hy2", "dae", "traffic"];
  let activeTab = validTabs.includes(initialTab) ? initialTab : "reality";
  let cleanupInner = null;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>代理与分流</h1>
        <p class="page-desc">统一管理 Xray REALITY（443/TCP）、Hysteria 2（默认 443/UDP）、dae CDN 透明分流与月度出站防超额保护。</p>
      </div>
      <div class="header-actions" id="px-header-actions"></div>
    </div>

    <div class="pill-tabs" role="tablist" aria-label="代理与分流切换">
      <button type="button" class="pill-tab ${activeTab === "reality" ? "active" : ""}" role="tab" data-px-tab="reality" aria-selected="${activeTab === "reality"}">Reality 代理</button>
      <button type="button" class="pill-tab ${activeTab === "hy2" ? "active" : ""}" role="tab" data-px-tab="hy2" aria-selected="${activeTab === "hy2"}">Hy2 代理</button>
      <button type="button" class="pill-tab ${activeTab === "dae" ? "active" : ""}" role="tab" data-px-tab="dae" aria-selected="${activeTab === "dae"}">dae 分流</button>
      <button type="button" class="pill-tab ${activeTab === "traffic" ? "active" : ""}" role="tab" data-px-tab="traffic" aria-selected="${activeTab === "traffic"}">防超额保护</button>
    </div>

    <div id="px-tab-slot"></div>
  `;

  const actionsEl = container.querySelector("#px-header-actions");

  function teardownInner() {
    if (typeof cleanupInner === "function") {
      try {
        cleanupInner();
      } catch {
        // ignore cleanup error
      }
      cleanupInner = null;
    }
  }

  function setTab(tab) {
    activeTab = validTabs.includes(tab) ? tab : "reality";
    container.querySelectorAll("[data-px-tab]").forEach((btn) => {
      const isAct = btn.dataset.pxTab === activeTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
    });
    if (typeof onTabChange === "function") onTabChange(activeTab);

    teardownInner();
    const slot = container.querySelector("#px-tab-slot");
    if (!slot) return;
    slot.innerHTML = "";
    renderHeaderActions(actionsEl, []);

    const onRegisterActions = (actions) => renderHeaderActions(actionsEl, actions);

    if (activeTab === "reality") {
      cleanupInner = mountRealitySection(slot, { navigate, onRegisterActions });
    } else if (activeTab === "hy2") {
      cleanupInner = mountHysteriaSection(slot, { navigate, onRegisterActions });
    } else if (activeTab === "dae") {
      cleanupInner = mountDaeSection(slot, { navigate, onRegisterActions });
    } else {
      cleanupInner = mountTrafficSection(slot, { onRegisterActions });
    }
  }

  container.querySelectorAll("[data-px-tab]").forEach((btn) => {
    btn.addEventListener("click", () => setTab(btn.dataset.pxTab));
  });

  setTab(activeTab);

  return () => {
    teardownInner();
  };
}
