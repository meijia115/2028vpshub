import { apiGet, apiPost } from "../api.js";
import { copyText, esc, svgIcon, toast } from "../ui.js";

function splitLines(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseUserPassText(text) {
  const out = {};
  for (const line of splitLines(text)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const u = line.slice(0, idx).trim();
    const p = line.slice(idx + 1).trim();
    if (u && p) out[u] = p;
  }
  return out;
}

function formatUserPass(mapObj) {
  if (!mapObj || typeof mapObj !== "object") return "";
  return Object.entries(mapObj)
    .map(([u, p]) => `${u}:${p}`)
    .join("\n");
}

function parseHeadersText(text) {
  const out = {};
  for (const line of splitLines(text)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    const v = line.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function formatHeaders(mapObj) {
  if (!mapObj || typeof mapObj !== "object") return "";
  return Object.entries(mapObj)
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

export function mountHysteriaSection(container, { navigate, onRegisterActions } = {}) {
  let disposed = false;
  let snap = null;

  let generatingPW = false;

  container.innerHTML = `<div class="card"><span class="td-muted">正在加载 Hysteria 2 状态与可用证书...</span></div>`;

  function registerActions() {
    if (typeof onRegisterActions !== "function") return;
    const acts = [{ label: "刷新状态", icon: "refresh", onClick: () => load(true) }];
    if (snap && snap.installed) {
      acts.push({ label: "随机生成密码", icon: "dice", onClick: () => generatePassword() });
    }
    onRegisterActions(acts);
  }

  registerActions();

  async function generatePassword() {
    if (generatingPW) return;
    generatingPW = true;
    const genBtns = [container.querySelector("#hy-gen-pw-inline"), container.querySelector("#hy-adv-gen-pw")].filter(Boolean);
    genBtns.forEach((b) => { b.disabled = true; });
    try {
      const res = await apiPost("/api/proxy/hysteria/generate", {});
      const d = res.data || {};
      for (const sel of ["#hy-auth-pw", "#hy-adv-auth-pw"]) {
        const el = container.querySelector(sel);
        if (el && d.auth_password) el.value = d.auth_password;
      }
      for (const sel of ["#hy-obfs-pw", "#hy-adv-obfs-pw"]) {
        const el = container.querySelector(sel);
        if (el && d.obfs_password) el.value = d.obfs_password;
      }
      toast("已生成新的强随机密码与混淆密码（点击保存后生效）", "ok", 2800);
    } catch (err) {
      toast(`生成密码失败：${err.message}`, "danger");
    } finally {
      generatingPW = false;
      genBtns.forEach((b) => { b.disabled = false; });
    }
  }

  async function load(showToast = false) {
    try {
      const res = await apiGet("/api/proxy/hysteria");
      if (disposed) return;
      snap = res.data || {};
      registerActions();
      render();
      if (showToast) toast("已刷新 Hysteria 2 状态", "ok", 2000);
    } catch (err) {
      if (disposed) return;
      container.innerHTML = `<div class="card"><div class="alert danger">加载 Hysteria 2 状态失败：${esc(err.message)}</div></div>`;
    }
  }

  function render() {
    if (!snap) return;

    if (!snap.installed) {
      container.innerHTML = `
        <div class="card">
          <div class="card-head" style="margin-bottom:0">
            <div>
              <h2 class="card-title">
                Hysteria 2（高速 UDP / 端口跳跃抗审查）
                <span class="badge warn">未安装</span>
              </h2>
              <p class="card-sub">未检测到 <span class="mono">${esc(snap.binary_path || "/usr/local/bin/hysteria")}</span>。请先前往软件商城按需安装 Hysteria 2 后，再回来一键配置证书、混淆与端口跳跃。</p>
            </div>
            <button type="button" class="btn btn-primary btn-sm" id="hy-goto-store">前往软件商城安装</button>
          </div>
        </div>
      `;
      container.querySelector("#hy-goto-store")?.addEventListener("click", () => {
        if (typeof navigate === "function") navigate("appstore");
      });
      return;
    }

    const cfg = snap.config || {};
    const meta = snap.meta || {};
    const certs = snap.cert_options || [];
    const links = snap.share_links || [];
    const activeCertDomain = meta.cert_domain || (certs.find((c) => c.exists)?.domain || "");
    const activeListen = cfg.listen || ":443";
    const activeAuth = cfg.auth || { type: "password", password: "" };
    const activeObfs = cfg.obfs || {};
    const activeObfsType = activeObfs.type || "salamander";
    const activeObfsPW = activeObfs.salamander?.password || activeObfs.gecko?.password || "";
    const activeMasq = cfg.masquerade || { type: "proxy", proxy: { url: "https://news.ycombinator.com/", rewriteHost: true } };
    const activeCong = cfg.congestion || { type: "bbr", bbrProfile: "standard" };
    const activeBW = cfg.bandwidth || { up: "", down: "" };
    const activeQUIC = cfg.quic || {};
    const activeTLS = cfg.tls || {};
    const activeMimic = Boolean(cfg.mimic?.enabled);
    const activeACL = cfg.acl || {};
    const activeACLInline = (activeACL.inline || []).join("\n");
    const activeTraffic = cfg.trafficStats || {};
    const activeSniff = cfg.sniff || {};
    const activeHopOn = !activeMimic && Boolean(meta.port_hopping);
    const hopStart = meta.hop_start || 20000;
    const hopEnd = meta.hop_end || 50000;
    const hopIface = meta.hop_interface || snap.detected_interface || "";

    const banners = [];
    if (!snap.update_check_disabled) {
      banners.push(`<div class="alert warn">未在 systemd 单元检测到 <span class="mono">HYSTERIA_DISABLE_UPDATE_CHECK=1</span>，建议在软件商城重装/检查单元以防止后台自动联网查更新。</div>`);
    }
    if (snap.permission_warning) {
      banners.push(`<div class="alert warn">${esc(snap.permission_warning)}</div>`);
    }
    if (snap.firewall_notice) {
      banners.push(`<div class="alert info">${esc(snap.firewall_notice)}</div>`);
    }
    if (certs.length === 0) {
      banners.push(`
        <div class="alert warn m2-banner">
          <div>尚未在「网站与证书 → 证书管理」签发真实域名证书。Hysteria 2 强抗审查模式必须复用真实域名证书（sniGuard: strict）。</div>
          <button type="button" class="btn btn-sm" id="hy-goto-certs">前往证书管理</button>
        </div>
      `);
    }

    const statusBadge = snap.service_active
      ? `<span class="badge ok"><i class="dot"></i>运行中</span>`
      : `<span class="badge warn"><i class="dot"></i>${esc(snap.service_status || "未启动")}</span>`;

    const shareHTML = snap.configured && links.length
      ? `<div class="px-links-grid">
          ${links.map((item, idx) => `
            <div class="px-link-card">
              <div class="px-link-meta">
                <div><strong>${esc(item.label)}</strong></div>
                <button type="button" class="btn btn-sm btn-primary" data-hy-copy="${idx}">${svgIcon("copy")} 复制链接</button>
              </div>
              <div class="px-link-row">
                <div class="mono px-link-text">${esc(item.link)}</div>
                ${item.qr_data_url
                  ? `<div class="px-qr-box"><img src="${esc(item.qr_data_url)}" alt="Hysteria 2 二维码" /><span>离线二维码</span></div>`
                  : `<div class="px-qr-box px-qr-empty"><span>待填写公网地址</span></div>`}
              </div>
            </div>
          `).join("")}
        </div>`
      : `<div class="empty-box">保存配置后，此处将自动生成客户端分享链接与离线二维码。</div>`;

    container.innerHTML = `
      ${banners.join("")}

      <div class="grid-2-1">
        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Hysteria 2 快速配置</h2>
              <p class="card-sub">UDP 端口传输配置，默认启用 BBR 拥塞控制与严格 SNI 证书校验。</p>
            </div>
            <button type="button" class="btn btn-sm" id="hy-gen-pw-inline">${svgIcon("dice")} 生成密码</button>
          </div>

          <form id="hy-simple-form">
            <div class="form-2">
              <div class="field">
                <label for="hy-listen">监听端口（listen）</label>
                <input id="hy-listen" class="input mono" value="${esc(activeListen)}" placeholder=":443" />
                <span class="field-hint">默认 UDP 443，与 Xray TCP 443 互不冲突。</span>
              </div>

              <div class="field">
                <label for="hy-cert-domain">复用证书（sniGuard: strict）</label>
                <select id="hy-cert-domain" class="input">
                  <option value="">— 请选择已签发域名证书 —</option>
                  ${certs.map((c) => `
                    <option value="${esc(c.domain)}" data-cert="${esc(c.cert_path)}" data-key="${esc(c.key_path)}" ${c.domain === activeCertDomain ? "selected" : ""}>
                      ${esc(c.domain)}${c.exists ? "" : "（文件缺失）"}
                    </option>`).join("")}
                </select>
                <span class="field-hint">来自独立证书目录，不可直接引用 acme.sh 内部路径。</span>
              </div>

              <div class="field">
                <label for="hy-auth-pw">连接密码（auth.password）</label>
                <div class="pwd-wrap">
                  <input id="hy-auth-pw" class="input mono" type="password" autocomplete="off" value="${esc(activeAuth.type === "password" ? (activeAuth.password || "") : "")}" placeholder="留空保存时自动生成强密码" />
                  <button type="button" class="pwd-toggle" data-pwd-toggle="hy-auth-pw" aria-label="显示或隐藏密码" title="显示或隐藏">${svgIcon("eye")}</button>
                </div>
              </div>

              <div class="field">
                <label for="hy-remark">节点备注</label>
                <input id="hy-remark" class="input" value="${esc(meta.remark || "VPSHub-Hy2")}" placeholder="VPSHub-Hy2" />
              </div>
            </div>

            <div class="btn-row" style="margin-top:6px">
              <button type="submit" class="btn btn-primary" id="hy-simple-save">保存并应用配置</button>
            </div>
          </form>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">服务运行状态</h2>
              <p class="card-sub">UDP 443 · QUIC / HTTP3</p>
            </div>
            ${statusBadge}
          </div>
          <div class="status-list">
            <div class="status-kv">
              <span class="k">程序版本</span>
              <span class="v">${esc(snap.hysteria_version || "已安装")}</span>
            </div>
            <div class="status-kv">
              <span class="k">运行用户</span>
              <span class="v">${esc(snap.service_user || "root")}</span>
            </div>
            <div class="status-kv">
              <span class="k">禁用查更新</span>
              <span class="v">${snap.update_check_disabled ? `<span class="badge ok">已启用</span>` : `<span class="badge warn">未检测到</span>`}</span>
            </div>
            <div class="status-kv">
              <span class="k">配置文件</span>
              <span class="v mono" style="font-size:11.5px">${esc(snap.config_path)}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="card" style="margin-top:16px">
        <div class="card-head">
          <div>
            <h2 class="card-title">客户端分享与连接信息</h2>
            <p class="card-sub">离线生成本地二维码，不请求任何第三方接口。</p>
          </div>
        </div>
        ${shareHTML}
      </div>

      <div class="adv-panel" id="hy-extra-details" data-adv-panel>
        <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="hy-extra-details-body">
          <span class="adv-panel-arrow" aria-hidden="true">▸</span>
          <span class="adv-panel-label">伪装网站、公网连接地址、Salamander 混淆与端口跳跃（进阶可选）</span>
          <span class="badge">${activeHopOn ? "已开跳跃" : activeObfs.type ? "已开混淆" : "默认"}</span>
        </button>
        <div class="adv-panel-body" id="hy-extra-details-body">
          <div class="form-2">
            <div class="field">
              <label for="hy-server-addr">公网连接地址 / 域名（用于生成分享链接）</label>
              <input id="hy-server-addr" class="input mono" value="${esc(meta.server_address || activeCertDomain)}" placeholder="例如 hy2.example.com" />
            </div>

            <div class="field">
              <label for="hy-masq-url">伪装网站（masquerade.type: proxy）</label>
              <input id="hy-masq-url" class="input mono" value="${esc(activeMasq.proxy?.url || "https://news.ycombinator.com/")}" placeholder="https://news.ycombinator.com/" />
              <span class="field-hint">默认开启 rewriteHost: true，主动探测流量会透明反代合法网站。</span>
            </div>
          </div>

          <div class="field" style="margin-top:4px">
            <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
              <input type="checkbox" id="hy-obfs-enabled" style="width:auto" ${activeObfs.type ? "checked" : ""} />
              <span>开启 Salamander 混淆（默认关闭）</span>
            </label>
            <div class="field-hint">默认关闭以保持完整 HTTP/3 伪装抗主动探测；仅当本地网络专门拦截 QUIC/HTTP3 时再开启混淆（开启后 HTTP/3 伪装会失效）。</div>
            <input id="hy-obfs-pw" class="input mono" type="password" autocomplete="off" style="margin-top:6px" value="${esc(activeObfsPW)}" placeholder="混淆密码（开启混淆时填写或留空自动生成）" />
            <div class="field-hint" style="margin-top:4px"><button type="button" class="btn btn-sm" data-pwd-toggle="hy-obfs-pw">显示/隐藏混淆密码</button></div>
          </div>

          <div style="padding:12px;border:1px solid var(--border);border-radius:8px;background:var(--bg-inset);margin-top:10px">
            <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-weight:600">
              <input type="checkbox" id="hy-hop-enabled" style="width:auto" ${activeHopOn ? "checked" : ""} />
              <span>一键开启端口跳跃（Port Hopping，缓解运营商 UDP 限速）</span>
            </label>
            <div class="form-row-3" style="margin-top:10px">
              <div class="field" style="margin-bottom:0">
                <label for="hy-hop-start">起始端口</label>
                <input id="hy-hop-start" type="number" min="1" max="65535" class="input mono" value="${esc(String(hopStart))}" />
              </div>
              <div class="field" style="margin-bottom:0">
                <label for="hy-hop-end">结束端口</label>
                <input id="hy-hop-end" type="number" min="1" max="65535" class="input mono" value="${esc(String(hopEnd))}" />
              </div>
              <div class="field" style="margin-bottom:0">
                <label for="hy-hop-iface">公网网卡（自动探测）</label>
                <input id="hy-hop-iface" class="input mono" value="${esc(hopIface)}" placeholder="自动探测（如 eth0 / ens3）" />
              </div>
            </div>
            <p class="field-hint" style="margin:8px 0 0">开启后自动写入独立表 <span class="mono">table inet hysteria_porthopping</span> 并持久化到 <span class="mono">/etc/nftables.conf</span>（重启不丢失），同时联动防火墙放行主 UDP 端口与跳跃端口段。</p>
            <p class="field-hint" style="margin:4px 0 0;color:var(--warn, #d29922)">重要提醒：甲骨文云（OCI）/ AWS / GCP 等云主机还需同时在<strong>云控制台安全组 / 安全列表</strong>中放行入站 <strong>UDP 443</strong> 及上述跳跃端口段，否则客户端 UDP 包会被云防火墙拦截。</p>
          </div>
          <div class="field-hint" style="margin-top:8px">提示：修改以上选项后，请点击上方「一键保存并应用」或下方「保存专业化配置」使其生效。</div>
        </div>
      </div>

      <div class="adv-panel" id="hy-adv-details" data-adv-panel>
        <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="hy-adv-details-body">
          <span class="adv-panel-arrow" aria-hidden="true">▸</span>
          <span class="adv-panel-label">专业参数配置</span>
          <span class="badge">进阶</span>
        </button>
        <div class="adv-panel-body" id="hy-adv-details-body">
          <p class="field-hint" style="margin:0 0 12px">以下共享字段（监听端口、证书、密码、混淆、伪装 URL、连接地址、备注）与上方精简表单<strong>双向实时同步</strong>；从上方保存时不会覆盖已设置的多用户与专业参数。</p>
          <form id="hy-adv-form" class="form-grid">
            <div class="field">
              <label for="hy-adv-listen">监听地址（listen）</label>
              <input id="hy-adv-listen" class="input mono" value="${esc(activeListen)}" placeholder=":443" />
            </div>
            <div class="field">
              <label for="hy-adv-cert-domain">复用证书域名</label>
              <select id="hy-adv-cert-domain" class="input">
                <option value="">— 请选择已签发域名证书 —</option>
                ${certs.map((c) => `
                  <option value="${esc(c.domain)}" data-cert="${esc(c.cert_path)}" data-key="${esc(c.key_path)}" ${c.domain === activeCertDomain ? "selected" : ""}>
                    ${esc(c.domain)}${c.exists ? "" : "（文件缺失）"}
                  </option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label for="hy-adv-server-addr">公网连接地址 / 域名</label>
              <input id="hy-adv-server-addr" class="input mono" value="${esc(meta.server_address || activeCertDomain)}" placeholder="例如 hy2.example.com" />
            </div>
            <div class="field">
              <label for="hy-adv-remark">节点备注</label>
              <input id="hy-adv-remark" class="input" value="${esc(meta.remark || "VPSHub-Hy2")}" placeholder="VPSHub-Hy2" />
            </div>

            <div class="field">
              <label for="hy-adv-sni-guard">TLS SNIGuard（tls.sniGuard）</label>
              <select id="hy-adv-sni-guard" class="input">
                <option value="strict" ${(activeTLS.sniGuard || "strict") === "strict" ? "selected" : ""}>strict（推荐）</option>
                <option value="dns-san" ${activeTLS.sniGuard === "dns-san" ? "selected" : ""}>dns-san</option>
                <option value="disable" ${activeTLS.sniGuard === "disable" ? "selected" : ""}>disable</option>
              </select>
            </div>
            <div class="field">
              <label>TLS 版本范围（minVersion / maxVersion）</label>
              <div style="display:flex;gap:8px">
                <select id="hy-adv-tls-min" class="input">
                  <option value="" ${!activeTLS.minVersion ? "selected" : ""}>最低: 默认</option>
                  <option value="1.2" ${activeTLS.minVersion === "1.2" ? "selected" : ""}>1.2</option>
                  <option value="1.3" ${activeTLS.minVersion === "1.3" ? "selected" : ""}>1.3</option>
                </select>
                <select id="hy-adv-tls-max" class="input">
                  <option value="" ${!activeTLS.maxVersion ? "selected" : ""}>最高: 默认</option>
                  <option value="1.2" ${activeTLS.maxVersion === "1.2" ? "selected" : ""}>1.2</option>
                  <option value="1.3" ${activeTLS.maxVersion === "1.3" ? "selected" : ""}>1.3</option>
                </select>
              </div>
            </div>
            <div class="field">
              <label for="hy-adv-tls-ca">TLS 客户端 CA（tls.clientCA，可选）</label>
              <input id="hy-adv-tls-ca" class="input mono" value="${esc(activeTLS.clientCA || "")}" placeholder="/etc/ssl/vpshub/client-ca.pem" />
            </div>
            <div class="field">
              <label for="hy-adv-ech">ECH 私钥路径（ech.keyPath，可选）</label>
              <input id="hy-adv-ech" class="input mono" value="${esc(cfg.ech?.keyPath || "")}" placeholder="/etc/ssl/vpshub/ech.key" />
            </div>

            <div class="field">
              <label for="hy-adv-auth-type">认证方式（auth.type）</label>
              <select id="hy-adv-auth-type" class="input">
                <option value="password" ${(activeAuth.type || "password") === "password" ? "selected" : ""}>password（单密码）</option>
                <option value="userpass" ${activeAuth.type === "userpass" ? "selected" : ""}>userpass（多用户）</option>
                <option value="http" ${activeAuth.type === "http" ? "selected" : ""}>http（外部鉴权接口）</option>
              </select>
            </div>
            <div class="field" data-hy-auth-pane="password">
              <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
                <label for="hy-adv-auth-pw" style="margin:0">单密码（auth.password）</label>
                <button type="button" class="btn btn-sm" id="hy-adv-gen-pw">${svgIcon("dice")} 随机生成</button>
              </div>
              <div class="pwd-wrap">
                <input id="hy-adv-auth-pw" class="input mono" type="password" autocomplete="off" value="${esc(activeAuth.type === "password" ? (activeAuth.password || "") : "")}" placeholder="留空或点击随机生成" />
                <button type="button" class="pwd-toggle" data-pwd-toggle="hy-adv-auth-pw" aria-label="显示或隐藏密码" title="显示或隐藏">${svgIcon("eye")}</button>
              </div>
            </div>
            <div class="field" data-hy-auth-pane="http">
              <label for="hy-adv-auth-url">HTTP 鉴权地址（auth.http.url）</label>
              <input id="hy-adv-auth-url" class="input mono" value="${esc(activeAuth.http?.url || "")}" placeholder="https://auth.example.com/check" />
              <label style="display:flex;align-items:center;gap:6px;margin-top:6px;cursor:pointer;font-size:12.5px">
                <input type="checkbox" id="hy-adv-auth-insecure" style="width:auto" ${activeAuth.http?.insecure ? "checked" : ""} />
                <span>忽略 TLS 证书校验（insecure）</span>
              </label>
            </div>
            <div class="field field-full" data-hy-auth-pane="userpass">
              <label for="hy-adv-userpass">多用户列表（userpass，每行 格式：用户名:密码）</label>
              <textarea id="hy-adv-userpass" class="input mono" rows="3" placeholder="alice:StrongPass1&#10;bob:StrongPass2">${esc(formatUserPass(activeAuth.userpass))}</textarea>
            </div>

            <div class="field">
              <label for="hy-adv-obfs-type">混淆模式（obfs.type）</label>
              <select id="hy-adv-obfs-type" class="input">
                <option value="none" ${!activeObfs.type ? "selected" : ""}>关闭（保留完整 HTTP/3 伪装）</option>
                <option value="salamander" ${activeObfsType === "salamander" && activeObfs.type ? "selected" : ""}>salamander（稳定推荐）</option>
                <option value="gecko" ${activeObfsType === "gecko" ? "selected" : ""}>gecko（实验性分片混淆）</option>
              </select>
            </div>
            <div class="field" id="hy-adv-obfs-pw-wrap">
              <label for="hy-adv-obfs-pw">混淆密码（salamander / gecko）</label>
              <div class="pwd-wrap">
                <input id="hy-adv-obfs-pw" class="input mono" type="password" autocomplete="off" value="${esc(activeObfsPW)}" placeholder="留空不改变或先点随机生成" />
                <button type="button" class="pwd-toggle" data-pwd-toggle="hy-adv-obfs-pw" aria-label="显示或隐藏混淆密码" title="显示或隐藏">${svgIcon("eye")}</button>
              </div>
            </div>
            <div class="field field-full" id="hy-adv-gecko-wrap">
              <label>Gecko 分片范围（obfs.gecko.min / max，选填）</label>
              <div style="display:flex;gap:8px">
                <input id="hy-adv-gecko-min" type="number" min="0" class="input mono" value="${esc(String(activeObfs.gecko?.min || ""))}" placeholder="min（留空默认）" />
                <input id="hy-adv-gecko-max" type="number" min="0" class="input mono" value="${esc(String(activeObfs.gecko?.max || ""))}" placeholder="max（留空默认）" />
              </div>
            </div>

            <div class="field">
              <label for="hy-adv-masq-type">伪装类型（masquerade.type）</label>
              <select id="hy-adv-masq-type" class="input">
                <option value="proxy" ${(activeMasq.type || "proxy") === "proxy" ? "selected" : ""}>proxy（反代合法站点）</option>
                <option value="file" ${activeMasq.type === "file" ? "selected" : ""}>file（本地静态目录）</option>
                <option value="string" ${activeMasq.type === "string" ? "selected" : ""}>string（自定义响应文本）</option>
              </select>
            </div>
            <div class="field" data-hy-masq-pane="proxy">
              <label for="hy-adv-masq-url">伪装反代地址（masquerade.proxy.url）</label>
              <input id="hy-adv-masq-url" class="input mono" value="${esc(activeMasq.proxy?.url || "https://news.ycombinator.com/")}" placeholder="https://news.ycombinator.com/" />
              <div style="display:flex;flex-wrap:wrap;gap:12px;margin-top:6px;font-size:12.5px">
                <label style="display:flex;align-items:center;gap:5px;cursor:pointer"><input type="checkbox" id="hy-adv-masq-rewrite" style="width:auto" ${activeMasq.proxy?.rewriteHost !== false ? "checked" : ""} />rewriteHost</label>
                <label style="display:flex;align-items:center;gap:5px;cursor:pointer"><input type="checkbox" id="hy-adv-masq-insecure" style="width:auto" ${activeMasq.proxy?.insecure ? "checked" : ""} />insecure</label>
                <label style="display:flex;align-items:center;gap:5px;cursor:pointer"><input type="checkbox" id="hy-adv-masq-xfwd" style="width:auto" ${activeMasq.proxy?.xForwarded ? "checked" : ""} />xForwarded</label>
              </div>
            </div>
            <div class="field" data-hy-masq-pane="file">
              <label for="hy-adv-masq-dir">本地静态目录（masquerade.file.dir）</label>
              <input id="hy-adv-masq-dir" class="input mono" value="${esc(activeMasq.file?.dir || "")}" placeholder="/var/www/html" />
            </div>
            <div class="field field-full" data-hy-masq-pane="string">
              <label>string 状态码 / 响应内容 / Headers（可选，每行 Key: Value）</label>
              <div style="display:flex;gap:8px;margin-bottom:6px">
                <input id="hy-adv-masq-code" type="number" min="100" max="599" class="input mono" style="max-width:120px" value="${esc(String(activeMasq.string?.statusCode || 200))}" />
                <input id="hy-adv-masq-content" class="input mono" value="${esc(activeMasq.string?.content || "")}" placeholder="<h1>It works!</h1>" />
              </div>
              <textarea id="hy-adv-masq-headers" class="input mono" rows="2" placeholder="Content-Type: text/html; charset=utf-8">${esc(formatHeaders(activeMasq.string?.headers))}</textarea>
            </div>
            <div class="field">
              <label>伪装监听端口（listenHTTP / listenHTTPS，选填）</label>
              <div style="display:flex;gap:8px">
                <input id="hy-adv-masq-lhttp" class="input mono" value="${esc(activeMasq.listenHTTP || "")}" placeholder="如 :8080" />
                <input id="hy-adv-masq-lhttps" class="input mono" value="${esc(activeMasq.listenHTTPS || "")}" placeholder="如 :8443" />
              </div>
            </div>
            <div class="field" style="display:flex;align-items:center">
              <label style="display:flex;align-items:center;gap:8px;cursor:pointer;margin-top:14px">
                <input type="checkbox" id="hy-adv-masq-force-https" style="width:auto" ${activeMasq.forceHTTPS ? "checked" : ""} />
                <span>强制跳转 HTTPS（masquerade.forceHTTPS）</span>
              </label>
            </div>

            <div class="field">
              <label for="hy-adv-cong">拥塞算法（congestion.type）</label>
              <select id="hy-adv-cong" class="input">
                <option value="bbr" ${(activeCong.type || "bbr") === "bbr" ? "selected" : ""}>bbr（推荐）</option>
                <option value="reno" ${activeCong.type === "reno" ? "selected" : ""}>reno</option>
              </select>
            </div>
            <div class="field">
              <label for="hy-adv-bbr-profile">BBR 档位（bbrProfile）</label>
              <select id="hy-adv-bbr-profile" class="input">
                <option value="standard" ${(activeCong.bbrProfile || "standard") === "standard" ? "selected" : ""}>standard</option>
                <option value="conservative" ${activeCong.bbrProfile === "conservative" ? "selected" : ""}>conservative</option>
                <option value="aggressive" ${activeCong.bbrProfile === "aggressive" ? "selected" : ""}>aggressive</option>
              </select>
            </div>

            <div class="field">
              <label for="hy-adv-bw-up">Brutal 上行带宽（bandwidth.up）</label>
              <input id="hy-adv-bw-up" class="input mono" value="${esc(activeBW.up || "")}" placeholder="如 100 mbps（留空不启用）" />
            </div>
            <div class="field">
              <label for="hy-adv-bw-down">Brutal 下行带宽（bandwidth.down）</label>
              <input id="hy-adv-bw-down" class="input mono" value="${esc(activeBW.down || "")}" placeholder="如 100 mbps（留空不启用）" />
            </div>
            <div class="field field-full" style="display:flex;flex-wrap:wrap;gap:16px">
              <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                <input type="checkbox" id="hy-adv-ignore-bw" style="width:auto" ${cfg.ignoreClientBandwidth !== false ? "checked" : ""} />
                <span>忽略客户端声明带宽（ignoreClientBandwidth）</span>
              </label>
              <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                <input type="checkbox" id="hy-adv-speedtest" style="width:auto" ${cfg.speedTest ? "checked" : ""} />
                <span>启用测速端点（speedTest）</span>
              </label>
              <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                <input type="checkbox" id="hy-adv-disable-udp" style="width:auto" ${cfg.disableUDP ? "checked" : ""} />
                <span>禁用 UDP 转发（disableUDP）</span>
              </label>
            </div>

            <div class="field">
              <label>QUIC Stream 窗口（init / max，建议 2:5）</label>
              <div style="display:flex;gap:8px">
                <input id="hy-q-is" type="number" class="input mono" value="${esc(String(activeQUIC.initStreamReceiveWindow || ""))}" placeholder="8388608" />
                <input id="hy-q-ms" type="number" class="input mono" value="${esc(String(activeQUIC.maxStreamReceiveWindow || ""))}" placeholder="8388608" />
              </div>
            </div>
            <div class="field">
              <label>QUIC Conn 窗口（init / max）</label>
              <div style="display:flex;gap:8px">
                <input id="hy-q-ic" type="number" class="input mono" value="${esc(String(activeQUIC.initConnReceiveWindow || ""))}" placeholder="20971520" />
                <input id="hy-q-mc" type="number" class="input mono" value="${esc(String(activeQUIC.maxConnReceiveWindow || ""))}" placeholder="20971520" />
              </div>
            </div>
            <div class="field">
              <label>QUIC 空闲超时 / 最大入站流</label>
              <div style="display:flex;gap:8px">
                <input id="hy-q-idle" class="input mono" value="${esc(activeQUIC.maxIdleTimeout || "")}" placeholder="30s" />
                <input id="hy-q-streams" type="number" class="input mono" value="${esc(String(activeQUIC.maxIncomingStreams || ""))}" placeholder="1024" />
              </div>
            </div>
            <div class="field" style="display:flex;flex-direction:column;justify-content:center;gap:6px">
              <label style="display:flex;align-items:center;gap:8px;cursor:pointer">
                <input type="checkbox" id="hy-q-no-pmtud" style="width:auto" ${activeQUIC.disablePathMTUDiscovery ? "checked" : ""} />
                <span>禁用 Path MTU 探测（disablePathMTUDiscovery）</span>
              </label>
              <input id="hy-adv-udp-idle" class="input mono" value="${esc(cfg.udpIdleTimeout || "")}" placeholder="udpIdleTimeout（如 60s）" />
            </div>

            <div class="field field-full" style="padding:10px;border:1px solid var(--border);border-radius:8px;background:var(--bg-inset)">
              <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px">
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer;color:var(--warn);margin:0">
                  <input type="checkbox" id="hy-adv-mimic" style="width:auto" ${activeMimic ? "checked" : ""} />
                  <span>启用 mimic（Fake TCP 伪装）— 与端口跳跃严格互斥，勾选将自动关闭端口跳跃！</span>
                </label>
                <input id="hy-adv-mimic-iface" class="input mono" style="max-width:200px" value="${esc(cfg.mimic?.interface || "")}" placeholder="mimic.interface（选填）" />
              </div>
            </div>

            <div class="field">
              <label for="hy-adv-acl-file">ACL 文件路径（acl.file，选填）</label>
              <input id="hy-adv-acl-file" class="input mono" value="${esc(activeACL.file || "")}" placeholder="/etc/hysteria/acl.txt" />
            </div>
            <div class="field">
              <label>GeoIP / GeoSite 路径（选填）</label>
              <div style="display:flex;gap:8px">
                <input id="hy-adv-acl-geoip" class="input mono" value="${esc(activeACL.geoip || "")}" placeholder="geoip.dat" />
                <input id="hy-adv-acl-geosite" class="input mono" value="${esc(activeACL.geosite || "")}" placeholder="geosite.dat" />
              </div>
            </div>
            <div class="field field-full">
              <label for="hy-adv-acl">ACL 内联规则（官方字段 acl.inline，每行一条）</label>
              <textarea id="hy-adv-acl" class="input mono" rows="3" placeholder="reject(geoip:cn)&#10;direct(all)">${esc(activeACLInline)}</textarea>
            </div>

            <div class="field">
              <label>TrafficStats 统计监听 / 密钥（选填）</label>
              <div style="display:flex;gap:8px">
                <input id="hy-adv-ts-listen" class="input mono" value="${esc(activeTraffic.listen || "")}" placeholder="127.0.0.1:9999" />
                <div class="pwd-wrap" style="flex:1">
                  <input id="hy-adv-ts-secret" class="input mono" type="password" autocomplete="off" value="${esc(activeTraffic.secret || "")}" placeholder="secret" />
                  <button type="button" class="pwd-toggle" data-pwd-toggle="hy-adv-ts-secret" aria-label="显示或隐藏密钥" title="显示或隐藏">${svgIcon("eye")}</button>
                </div>
              </div>
            </div>
            <div class="field">
              <label>流量嗅探（sniff）</label>
              <div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px">
                <label style="display:flex;align-items:center;gap:5px;cursor:pointer;margin:0"><input type="checkbox" id="hy-adv-sniff-enable" style="width:auto" ${activeSniff.enable ? "checked" : ""} />启用</label>
                <label style="display:flex;align-items:center;gap:5px;cursor:pointer;margin:0"><input type="checkbox" id="hy-adv-sniff-rewrite" style="width:auto" ${activeSniff.rewriteDomain ? "checked" : ""} />rewriteDomain</label>
                <input id="hy-adv-sniff-timeout" class="input mono" style="max-width:110px" value="${esc(activeSniff.timeout || "")}" placeholder="2s" />
              </div>
            </div>

            <div class="field field-full">
              <button type="submit" class="btn btn-primary" id="hy-adv-save">保存专业化配置并应用</button>
            </div>
          </form>
        </div>
      </div>

      <div class="adv-panel" id="hy-raw-details" data-adv-panel>
        <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="hy-raw-details-body">
          <span class="adv-panel-arrow" aria-hidden="true">▸</span>
          <span class="adv-panel-label">原始 YAML 高级编辑器（保存前严格校验字段与互斥规则）</span>
          <span class="badge">高级</span>
        </button>
        <div class="adv-panel-body" id="hy-raw-details-body">
          <textarea id="hy-raw-yaml" class="input mono px-raw-editor" rows="12" placeholder="listen: :443&#10;...">${esc(snap.raw_yaml || "")}</textarea>
          <div class="btn-row" style="margin-top:10px">
            <button type="button" class="btn btn-sm" id="hy-raw-validate">仅校验 YAML</button>
            <button type="button" class="btn btn-sm btn-primary" id="hy-raw-save">校验并保存 YAML</button>
          </div>
        </div>
      </div>
    `;

    bindEvents();
  }

  function selectedCert() {
    const sel = container.querySelector("#hy-cert-domain");
    const opt = sel?.options?.[sel.selectedIndex];
    return {
      domain: sel?.value || "",
      certPath: opt?.dataset?.cert || "",
      keyPath: opt?.dataset?.key || "",
    };
  }

  function hopParams() {
    return {
      port_hopping: Boolean(container.querySelector("#hy-hop-enabled")?.checked),
      hop_start: Number(container.querySelector("#hy-hop-start")?.value || 20000),
      hop_end: Number(container.querySelector("#hy-hop-end")?.value || 50000),
      hop_interface: container.querySelector("#hy-hop-iface")?.value.trim() || "",
    };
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

      container.querySelector("#hy-jump-adv")?.addEventListener("click", () => {
        const box = container.querySelector("#hy-adv-details");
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
      console.error("绑定 Hy2 专业配置折叠面板失败：", err);
    }

    container.querySelector("#hy-gen-pw-inline")?.addEventListener("click", generatePassword);
    container.querySelector("#hy-adv-gen-pw")?.addEventListener("click", generatePassword);
    container.querySelector("#hy-goto-certs")?.addEventListener("click", () => {
      if (typeof navigate === "function") navigate("sites/certs");
    });

    // 双向实时同步共享字段（精简表单 <-> 进阶框 <-> 专业表单）
    const bindSync = (selA, selB, evt = "input") => {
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
    bindSync("#hy-listen", "#hy-adv-listen", "input");
    bindSync("#hy-cert-domain", "#hy-adv-cert-domain", "change");
    bindSync("#hy-auth-pw", "#hy-adv-auth-pw", "input");
    bindSync("#hy-obfs-pw", "#hy-adv-obfs-pw", "input");
    bindSync("#hy-masq-url", "#hy-adv-masq-url", "input");
    bindSync("#hy-server-addr", "#hy-adv-server-addr", "input");
    bindSync("#hy-remark", "#hy-adv-remark", "input");

    // 混淆开关与专业模式 obfs.type 双向同步
    const obfsCheck = container.querySelector("#hy-obfs-enabled");
    const obfsTypeSel = container.querySelector("#hy-adv-obfs-type");
    const syncObfsVisibility = () => {
      const t = obfsTypeSel?.value || "none";
      container.querySelector("#hy-adv-obfs-pw-wrap")?.classList.toggle("hidden", t === "none");
      container.querySelector("#hy-adv-gecko-wrap")?.classList.toggle("hidden", t !== "gecko");
    };
    obfsCheck?.addEventListener("change", () => {
      if (!obfsTypeSel) return;
      if (obfsCheck.checked) {
        if (obfsTypeSel.value === "none") obfsTypeSel.value = "salamander";
      } else {
        obfsTypeSel.value = "none";
      }
      syncObfsVisibility();
    });
    obfsTypeSel?.addEventListener("change", () => {
      if (obfsCheck) obfsCheck.checked = obfsTypeSel.value !== "none";
      syncObfsVisibility();
    });
    syncObfsVisibility();

    // auth.type / masquerade.type 动态显隐
    const syncAuthPanes = () => {
      const t = container.querySelector("#hy-adv-auth-type")?.value || "password";
      container.querySelectorAll("[data-hy-auth-pane]").forEach((el) => {
        el.classList.toggle("hidden", el.dataset.hyAuthPane !== t);
      });
    };
    container.querySelector("#hy-adv-auth-type")?.addEventListener("change", syncAuthPanes);
    syncAuthPanes();

    const syncMasqPanes = () => {
      const t = container.querySelector("#hy-adv-masq-type")?.value || "proxy";
      container.querySelectorAll("[data-hy-masq-pane]").forEach((el) => {
        el.classList.toggle("hidden", el.dataset.hyMasqPane !== t);
      });
    };
    container.querySelector("#hy-adv-masq-type")?.addEventListener("change", syncMasqPanes);
    syncMasqPanes();

    container.querySelectorAll("[data-hy-copy]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.hyCopy);
        const item = (snap?.share_links || [])[idx];
        if (item?.link) copyText(item.link, "已复制 Hysteria 2 分享链接");
      });
    });

    container.querySelectorAll("[data-pwd-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const inp = container.querySelector(`#${btn.dataset.pwdToggle}`);
        if (!inp) return;
        inp.type = inp.type === "password" ? "text" : "password";
      });
    });

    // mimic 与端口跳跃前端自动互斥提示
    const mimicBox = container.querySelector("#hy-adv-mimic");
    const hopBox = container.querySelector("#hy-hop-enabled");
    mimicBox?.addEventListener("change", () => {
      if (mimicBox.checked && hopBox?.checked) {
        hopBox.checked = false;
        toast("mimic（Fake TCP）与端口跳跃互斥，已自动关闭端口跳跃开关", "warn", 4500);
      }
    });
    hopBox?.addEventListener("change", () => {
      if (hopBox.checked && mimicBox?.checked) {
        mimicBox.checked = false;
        toast("已开启端口跳跃，并自动取消勾选互斥的 mimic（Fake TCP）", "warn", 4500);
      }
    });

    // 小白模式提交
    container.querySelector("#hy-simple-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const cert = selectedCert();
      const hop = hopParams();
      const btn = container.querySelector("#hy-simple-save");
      if (btn) btn.disabled = true;
      try {
        const res = await apiPost("/api/proxy/hysteria/simple", {
          listen: container.querySelector("#hy-listen")?.value.trim() || ":443",
          cert_domain: cert.domain,
          cert_path: cert.certPath,
          key_path: cert.keyPath,
          auth_password: container.querySelector("#hy-auth-pw")?.value.trim() || "",
          obfs_enabled: Boolean(container.querySelector("#hy-obfs-enabled")?.checked),
          obfs_password: container.querySelector("#hy-obfs-pw")?.value.trim() || "",
          masq_url: container.querySelector("#hy-masq-url")?.value.trim() || "https://news.ycombinator.com/",
          server_address: container.querySelector("#hy-server-addr")?.value.trim() || "",
          remark: container.querySelector("#hy-remark")?.value.trim() || "VPSHub-Hy2",
          ...hop,
        });
        snap = res.data || snap;
        render();
        toast("Hysteria 2 配置已保存并应用", "ok", 4000);
      } catch (err) {
        toast(`保存失败：${err.message}`, "danger", 5500);
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    // 专业模式提交
    container.querySelector("#hy-adv-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const cert = selectedCert();
      const hop = hopParams();
      const authType = container.querySelector("#hy-adv-auth-type")?.value || "password";
      const auth = { type: authType };
      if (authType === "password") {
        auth.password = container.querySelector("#hy-adv-auth-pw")?.value.trim() || container.querySelector("#hy-auth-pw")?.value.trim() || "";
      } else if (authType === "userpass") {
        auth.userpass = parseUserPassText(container.querySelector("#hy-adv-userpass")?.value || "");
      } else if (authType === "http") {
        auth.http = {
          url: container.querySelector("#hy-adv-auth-url")?.value.trim() || "",
          insecure: Boolean(container.querySelector("#hy-adv-auth-insecure")?.checked),
        };
      }

      const masqType = container.querySelector("#hy-adv-masq-type")?.value || "proxy";
      const masq = { type: masqType };
      if (masqType === "proxy") {
        masq.proxy = {
          url: container.querySelector("#hy-adv-masq-url")?.value.trim() || "https://news.ycombinator.com/",
          rewriteHost: Boolean(container.querySelector("#hy-adv-masq-rewrite")?.checked),
          insecure: Boolean(container.querySelector("#hy-adv-masq-insecure")?.checked),
          xForwarded: Boolean(container.querySelector("#hy-adv-masq-xfwd")?.checked),
        };
      } else if (masqType === "file") {
        masq.file = { dir: container.querySelector("#hy-adv-masq-dir")?.value.trim() || "" };
      } else {
        masq.string = {
          content: container.querySelector("#hy-adv-masq-content")?.value || "",
          headers: parseHeadersText(container.querySelector("#hy-adv-masq-headers")?.value || ""),
          statusCode: Number(container.querySelector("#hy-adv-masq-code")?.value || 200),
        };
      }
      const lHttp = container.querySelector("#hy-adv-masq-lhttp")?.value.trim() || "";
      const lHttps = container.querySelector("#hy-adv-masq-lhttps")?.value.trim() || "";
      if (lHttp) masq.listenHTTP = lHttp;
      if (lHttps) masq.listenHTTPS = lHttps;
      if (container.querySelector("#hy-adv-masq-force-https")?.checked) masq.forceHTTPS = true;

      const obfsType = container.querySelector("#hy-adv-obfs-type")?.value || "none";
      const obfsPW = container.querySelector("#hy-adv-obfs-pw")?.value.trim() || container.querySelector("#hy-obfs-pw")?.value.trim() || "";
      let obfs = null;
      if (obfsType === "salamander") {
        obfs = { type: "salamander", salamander: { password: obfsPW } };
      } else if (obfsType === "gecko") {
        const gMin = Number(container.querySelector("#hy-adv-gecko-min")?.value || 0);
        const gMax = Number(container.querySelector("#hy-adv-gecko-max")?.value || 0);
        const geckoObj = { password: obfsPW };
        if (gMin > 0) geckoObj.min = gMin;
        if (gMax > 0) geckoObj.max = gMax;
        obfs = { type: "gecko", gecko: geckoObj };
      }

      const bwUp = container.querySelector("#hy-adv-bw-up")?.value.trim() || "";
      const bwDown = container.querySelector("#hy-adv-bw-down")?.value.trim() || "";
      const quic = {
        initStreamReceiveWindow: Number(container.querySelector("#hy-q-is")?.value || 0),
        maxStreamReceiveWindow: Number(container.querySelector("#hy-q-ms")?.value || 0),
        initConnReceiveWindow: Number(container.querySelector("#hy-q-ic")?.value || 0),
        maxConnReceiveWindow: Number(container.querySelector("#hy-q-mc")?.value || 0),
        maxIdleTimeout: container.querySelector("#hy-q-idle")?.value.trim() || "",
        maxIncomingStreams: Number(container.querySelector("#hy-q-streams")?.value || 0),
        disablePathMTUDiscovery: Boolean(container.querySelector("#hy-q-no-pmtud")?.checked),
      };
      const hasQUIC = Object.values(quic).some((v) => v && v !== 0);

      const aclLines = splitLines(container.querySelector("#hy-adv-acl")?.value || "");
      const aclFile = container.querySelector("#hy-adv-acl-file")?.value.trim() || "";
      const aclGeoIP = container.querySelector("#hy-adv-acl-geoip")?.value.trim() || "";
      const aclGeoSite = container.querySelector("#hy-adv-acl-geosite")?.value.trim() || "";
      const hasACL = aclLines.length > 0 || aclFile || aclGeoIP || aclGeoSite;

      const echPath = container.querySelector("#hy-adv-ech")?.value.trim() || "";
      const mimicEnabled = Boolean(container.querySelector("#hy-adv-mimic")?.checked);
      const mimicIface = container.querySelector("#hy-adv-mimic-iface")?.value.trim() || "";
      const tsListen = container.querySelector("#hy-adv-ts-listen")?.value.trim() || "";
      const tsSecret = container.querySelector("#hy-adv-ts-secret")?.value.trim() || "";
      const udpIdle = container.querySelector("#hy-adv-udp-idle")?.value.trim() || "";
      const sniffEnable = Boolean(container.querySelector("#hy-adv-sniff-enable")?.checked);
      const sniffRewrite = Boolean(container.querySelector("#hy-adv-sniff-rewrite")?.checked);
      const sniffTimeout = container.querySelector("#hy-adv-sniff-timeout")?.value.trim() || "";

      const tlsObj = {
        cert: cert.certPath,
        key: cert.keyPath,
        sniGuard: container.querySelector("#hy-adv-sni-guard")?.value || "strict",
      };
      const tlsMin = container.querySelector("#hy-adv-tls-min")?.value || "";
      const tlsMax = container.querySelector("#hy-adv-tls-max")?.value || "";
      const tlsCA = container.querySelector("#hy-adv-tls-ca")?.value.trim() || "";
      if (tlsMin) tlsObj.minVersion = tlsMin;
      if (tlsMax) tlsObj.maxVersion = tlsMax;
      if (tlsCA) tlsObj.clientCA = tlsCA;

      const cfg = {
        listen: container.querySelector("#hy-adv-listen")?.value.trim() || container.querySelector("#hy-listen")?.value.trim() || ":443",
        tls: tlsObj,
        auth,
        masquerade: masq,
        ignoreClientBandwidth: Boolean(container.querySelector("#hy-adv-ignore-bw")?.checked),
        congestion: {
          type: container.querySelector("#hy-adv-cong")?.value || "bbr",
          bbrProfile: container.querySelector("#hy-adv-bbr-profile")?.value || "standard",
        },
      };
      if (obfs) cfg.obfs = obfs;
      if (bwUp || bwDown) cfg.bandwidth = { up: bwUp, down: bwDown };
      if (hasQUIC) cfg.quic = quic;
      if (echPath) cfg.ech = { keyPath: echPath };
      if (mimicEnabled || mimicIface) cfg.mimic = { enabled: mimicEnabled, interface: mimicIface };
      if (hasACL) {
        cfg.acl = {};
        if (aclFile) cfg.acl.file = aclFile;
        if (aclLines.length) cfg.acl.inline = aclLines;
        if (aclGeoIP) cfg.acl.geoip = aclGeoIP;
        if (aclGeoSite) cfg.acl.geosite = aclGeoSite;
      }
      if (tsListen || tsSecret) cfg.trafficStats = { listen: tsListen, secret: tsSecret };
      if (container.querySelector("#hy-adv-speedtest")?.checked) cfg.speedTest = true;
      if (container.querySelector("#hy-adv-disable-udp")?.checked) cfg.disableUDP = true;
      if (udpIdle) cfg.udpIdleTimeout = udpIdle;
      if (sniffEnable || sniffRewrite || sniffTimeout) {
        cfg.sniff = { enable: sniffEnable, rewriteDomain: sniffRewrite, timeout: sniffTimeout };
      }
      if (snap?.config?.outbounds?.length) cfg.outbounds = snap.config.outbounds;
      if (snap?.config?.resolver) cfg.resolver = snap.config.resolver;

      const btn = container.querySelector("#hy-adv-save");
      if (btn) btn.disabled = true;
      try {
        const res = await apiPost("/api/proxy/hysteria/advanced", {
          config: cfg,
          cert_domain: cert.domain,
          server_address: container.querySelector("#hy-adv-server-addr")?.value.trim() || "",
          remark: container.querySelector("#hy-adv-remark")?.value.trim() || "VPSHub-Hy2",
          ...hop,
        });
        snap = res.data || snap;
        render();
        toast("Hysteria 2 专业化配置已保存并应用", "ok", 4000);
      } catch (err) {
        toast(`保存专业化配置失败：${err.message}`, "danger", 6000);
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    // 原始 YAML 校验与保存
    const rawValBtn = container.querySelector("#hy-raw-validate");
    const rawSaveBtn = container.querySelector("#hy-raw-save");
    const submitRaw = async (validateOnly) => {
      const cert = selectedCert();
      const hop = hopParams();
      if (rawValBtn) rawValBtn.disabled = true;
      if (rawSaveBtn) rawSaveBtn.disabled = true;
      try {
        const res = await apiPost("/api/proxy/hysteria/raw", {
          raw_yaml: container.querySelector("#hy-raw-yaml")?.value || "",
          validate_only: validateOnly,
          cert_domain: cert.domain,
          server_address: container.querySelector("#hy-server-addr")?.value.trim() || "",
          remark: container.querySelector("#hy-remark")?.value.trim() || "VPSHub-Hy2",
          ...hop,
        });
        if (validateOnly) {
          toast("YAML 语法、证书存在性与互斥规则校验全部通过", "ok", 3500);
          return;
        }
        snap = res.data || snap;
        render();
        toast("原始 YAML 已通过校验并保存应用", "ok", 4000);
      } catch (err) {
        toast(`YAML 校验失败：${err.message}`, "danger", 6000);
      } finally {
        if (rawValBtn) rawValBtn.disabled = false;
        if (rawSaveBtn) rawSaveBtn.disabled = false;
      }
    };
    rawValBtn?.addEventListener("click", () => submitRaw(true));
    rawSaveBtn?.addEventListener("click", () => submitRaw(false));
  }

  load(false);

  return () => {
    disposed = true;
  };
}
