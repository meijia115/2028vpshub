import { apiDelete, apiGet, apiPost, apiPut, apiUpload } from "../api.js";
import { bindAdvPanels, copyText, esc, formatBytes, openModal, svgIcon, toast } from "../ui.js";
import { mountCertsSection } from "./certs.js";

function modeBadge(site) {
  if (site.mode === "static") return `<span class="badge">静态站点</span>`;
  if (site.mode === "php") return `<span class="badge accent">PHP 8.3</span>`;
  if (site.mode === "proxy") {
    if (site.is_panel) return `<span class="badge warn">面板后台（反代）</span>`;
    return `<span class="badge ok">反向代理</span>`;
  }
  return `<span class="badge">${esc(site.mode)}</span>`;
}

function parseHeadersText(text) {
  const out = {};
  for (const line of String(text || "").split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf(":");
    if (idx <= 0) continue;
    const k = trimmed.slice(0, idx).trim();
    const v = trimmed.slice(idx + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function headersToText(obj) {
  if (!obj || typeof obj !== "object") return "";
  return Object.entries(obj).map(([k, v]) => `${k}: ${v}`).join("\n");
}

function matchCertDomain(domain, certs) {
  const d = String(domain || "").toLowerCase().trim();
  if (!d) return "";
  const exact = certs.find((c) => c.domain.toLowerCase() === d || (c.alt_domains || []).some((a) => a.toLowerCase() === d));
  if (exact) return exact.domain;
  const dot = d.indexOf(".");
  if (dot > 0) {
    const wc = "*" + d.slice(dot);
    const wcMatch = certs.find((c) => c.domain.toLowerCase() === wc);
    if (wcMatch) return wcMatch.domain;
  }
  return "";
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

function mountSitesListTab(container, { navigate, onSwitchTab, onRegisterActions } = {}) {
  let disposed = false;
  let snap = null;

  container.innerHTML = `
    <div id="site-banners"></div>
    <div id="site-list-root">
      <div class="card"><span class="td-muted">正在加载站点列表与环境状态...</span></div>
    </div>
    <div id="site-drawer-root"></div>
  `;

  if (typeof onRegisterActions === "function") {
    onRegisterActions([
      { label: "查看 Caddyfile", onClick: () => openCaddyfileDrawer() },
      { label: "刷新", icon: "refresh", onClick: () => loadData(true) },
      { label: "+ 新建站点", className: "btn-primary", onClick: () => openSiteModal(null) },
    ]);
  }

  async function loadData(showToast = false) {
    try {
      const res = await apiGet("/api/sites");
      if (disposed) return;
      snap = res.data || {};
      renderAll();
      if (showToast) toast("已刷新网站列表", "ok", 2200);
    } catch (err) {
      if (disposed) return;
      const root = container.querySelector("#site-list-root");
      if (root) root.innerHTML = `<div class="alert danger">加载网站管理失败：${esc(err.message)}</div>`;
    }
  }

  function renderAll() {
    if (!snap) return;
    const banners = [];
    if (!snap.php_installed) {
      banners.push(`
        <div class="alert info m2-banner">
          <div>
            <strong>提示：尚未安装 PHP 8.3 FPM</strong>
            <div class="field-hint" style="margin-top:3px">静态站点与反向代理可直接使用；如需搭建 WordPress / Typecho / Laravel 等 PHP + SQLite 博客，请先前往软件商城安装静态版 PHP 8.3（内置 WebP 转码）。</div>
          </div>
          <button type="button" class="btn btn-sm btn-accent" id="site-goto-php">前往软件商城安装</button>
        </div>
      `);
    }
    if (snap.xray_hint) {
      banners.push(`<div class="alert warn">${esc(snap.xray_hint)}</div>`);
    }
    const certCount = (snap.certificates || []).length;
    if (certCount === 0) {
      banners.push(`
        <div class="alert info m2-banner">
          <div>
            <strong>尚未检测到可用 SSL 证书</strong>
            <div class="field-hint" style="margin-top:3px">新建站点前请先前往「2. 证书管理」为域名签发证书（支持泛域名复用）。</div>
          </div>
          <button type="button" class="btn btn-sm btn-primary" id="site-goto-certs">去申请 SSL 证书</button>
        </div>
      `);
    }
    const bannerEl = container.querySelector("#site-banners");
    if (bannerEl) {
      bannerEl.innerHTML = banners.join("");
      bannerEl.querySelector("#site-goto-php")?.addEventListener("click", () => navigate && navigate("appstore"));
      bannerEl.querySelector("#site-goto-certs")?.addEventListener("click", () => {
        if (typeof onSwitchTab === "function") onSwitchTab("certs");
      });
    }

    const sites = snap.sites || [];
    const enabledCount = sites.filter((s) => s.enabled).length;
    const listRoot = container.querySelector("#site-list-root");
    if (!listRoot) return;

    const listBody = !sites.length
      ? `<div class="empty-box">还没有创建任何站点。先确保已有 SSL 证书，然后点击右上角「+ 新建站点」。</div>`
      : `<div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>域名</th>
                <th>模式 / 模板</th>
                <th>目录 / 上游目标</th>
                <th>绑定证书</th>
                <th>状态</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${sites
                .map((s) => {
                  const target =
                    s.mode === "proxy"
                      ? `<div class="mono" style="font-size:12px">${esc(s.proxy_upstream)}</div>${s.proxy_flush_interval === "-1" ? `<div class="td-muted" style="font-size:11px">flush_interval -1（流式/SSE）</div>` : ""}`
                      : `<div class="mono" style="font-size:12px">${esc(s.root_dir)}</div>${s.rewrite_template && s.rewrite_template !== "none" ? `<div class="td-muted" style="font-size:11px">伪静态：${esc(s.rewrite_template)}</div>` : ""}`;
                  const canUpload = s.mode === "static" || s.mode === "php";
                  return `
                    <tr>
                      <td>
                        <a href="https://${esc(s.domain)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent);font-weight:600;text-decoration:none">${esc(s.domain)}</a>
                        ${s.is_panel ? `<div class="td-muted" style="font-size:11px">已同步面板绑定域名</div>` : ""}
                      </td>
                      <td>
                        ${modeBadge(s)}
                        ${s.mode === "proxy" && s.proxy_template ? `<div class="td-muted" style="font-size:11px;margin-top:2px">模板：${esc(s.proxy_template)}</div>` : ""}
                      </td>
                      <td>${target}</td>
                      <td class="mono" style="font-size:12px">${esc(s.cert_domain)}</td>
                      <td>${s.enabled ? `<span class="badge ok"><i class="dot"></i>已启用</span>` : `<span class="badge">已停用</span>`}</td>
                      <td>
                        <div class="btn-group">
                          ${canUpload ? `<button type="button" class="btn btn-sm btn-accent" data-site-upload="${s.id}">上传解压</button>` : ""}
                          <button type="button" class="btn btn-sm" data-site-edit="${s.id}">编辑</button>
                          <button type="button" class="btn btn-sm btn-danger" data-site-del="${s.id}">删除</button>
                        </div>
                      </td>
                    </tr>
                  `;
                })
                .join("")}
            </tbody>
          </table>
        </div>`;

    listRoot.innerHTML = `
      <div class="grid-2-1">
        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">站点列表（${sites.length}）</h2>
              <p class="card-sub">已启用站点通过 Xray 443 回落并还原真实访客 IP；标记为「面板后台」的站点将被自动屏蔽，禁止作为伪装自偷目标。</p>
            </div>
          </div>
          ${listBody}
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">Caddy 运行摘要</h2>
              <p class="card-sub">每次保存前自动执行 caddy validate，失败秒级回滚。</p>
            </div>
          </div>
          <div class="status-list" style="margin-bottom:12px">
            <div class="status-kv">
              <span class="k">站点总数 / 已启用</span>
              <span class="v">${sites.length} / ${enabledCount}</span>
            </div>
            <div class="status-kv">
              <span class="k">可用 SSL 证书</span>
              <span class="v">${certCount} 张</span>
            </div>
            <div class="status-kv">
              <span class="k">PHP 8.3 FPM</span>
              <span class="v">${snap.php_installed ? `<span class="badge ok"><i class="dot"></i>已安装</span>` : `<span class="badge">未安装</span>`}</span>
            </div>
            <div class="status-kv">
              <span class="k">回落监听地址</span>
              <span class="v">127.0.0.1:8443</span>
            </div>
          </div>
          <div class="btn-row" style="margin-bottom:12px">
            <button type="button" class="btn btn-sm" id="site-side-cf">预览 Caddyfile</button>
            <button type="button" class="btn btn-sm btn-accent" id="site-side-proxy">去代理配置自偷 →</button>
          </div>
          <div class="adv-panel is-compact" data-adv-panel>
            <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
              <span class="adv-panel-arrow" aria-hidden="true">▸</span>
              <span class="adv-panel-label">端口权责与静态目录规则</span>
            </button>
            <div class="adv-panel-body">
              <p class="field-hint" style="margin:0 0 8px">• 静态与 PHP 站点根目录统一锁定为 <code class="mono">/var/www/&lt;域名&gt;</code>。</p>
              <p class="field-hint" style="margin:0 0 8px">• TCP 80 仅归 Caddy（HTTP 308 跳转 HTTPS + ACME 验证目录），TCP 8443 仅监听本机回环并原生解析 Proxy Protocol。</p>
              <p class="field-hint" style="margin:0 0 8px">• 新建站点绝不强制改写 Xray 443 配置，如需伪装自偷请手动前往「代理与分流」切换。</p>
            </div>
          </div>
        </div>
      </div>
    `;

    bindAdvPanels(listRoot);
    listRoot.querySelector("#site-side-cf")?.addEventListener("click", () => openCaddyfileDrawer());
    listRoot.querySelector("#site-side-proxy")?.addEventListener("click", () => navigate && navigate("proxy/reality"));

    listRoot.querySelectorAll("[data-site-upload]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const s = (snap.sites || []).find((x) => String(x.id) === String(btn.dataset.siteUpload));
        if (s) openUploadModal(s);
      });
    });
    listRoot.querySelectorAll("[data-site-edit]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const s = (snap.sites || []).find((x) => String(x.id) === String(btn.dataset.siteEdit));
        if (s) openSiteModal(s);
      });
    });
    listRoot.querySelectorAll("[data-site-del]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const s = (snap.sites || []).find((x) => String(x.id) === String(btn.dataset.siteDel));
        if (!s) return;
        openDeleteModal(s);
      });
    });
  }

  function openDeleteModal(site) {
    const canDelFiles = site.mode === "static" || site.mode === "php";
    const box = openModal({
      title: `删除站点：${site.domain}`,
      size: "sm",
      closeOnBackdrop: false,
      bodyHTML: `
        <p style="margin:0 0 12px">系统将从 Caddyfile 中移除该站点并校验后原子重载，其他站点不受影响。</p>
        ${
          canDelFiles
            ? `<label class="as-checkbox-row">
                <input type="checkbox" id="sd-rm-files" />
                <span>同时删除站点根目录文件（<code class="mono">${esc(site.root_dir)}</code>）—— 默认不勾选以防误删数据</span>
              </label>`
            : ""
        }
      `,
      footerButtons: [
        { label: "取消", onClick: (close) => close() },
        {
          label: "确认删除",
          className: "btn-danger",
          onClick: async (close, delBtn, btnRefs) => {
            const rm = Boolean(box.querySelector("#sd-rm-files")?.checked);
            delBtn.disabled = true;
            if (btnRefs?.[0]) btnRefs[0].disabled = true;
            try {
              await apiDelete(`/api/sites/${site.id}?remove_files=${rm ? "true" : "false"}`);
              toast(`已删除站点 ${site.domain}`, "ok");
              close();
              await loadData(false);
            } catch (err) {
              toast(`删除失败：${err.message}`, "danger", 5000);
              delBtn.disabled = false;
              if (btnRefs?.[0]) btnRefs[0].disabled = false;
            }
          },
        },
      ],
    });
  }

  function openUploadModal(site) {
    const box = openModal({
      title: `上传网站压缩包解压 — ${site.domain}`,
      size: "md",
      closeOnBackdrop: false,
      bodyHTML: `
        <div class="alert info" style="margin-bottom:12px">
          支持 <strong>.zip</strong>、<strong>.tar.gz</strong>、<strong>.tar.xz</strong>（上限 200 MB）。后台会自动：
          <ul style="margin:6px 0 0 18px;padding:0">
            <li>智能剥离单层套娃文件夹（如 <code class="mono">wordpress/</code>）直接落盘到 <code class="mono">${esc(site.root_dir)}</code></li>
            <li>严防 <code class="mono">../</code> 路径穿越与恶意符号/硬链接</li>
          </ul>
        </div>
        <div class="field">
          <label for="su-file">选择压缩包文件</label>
          <input id="su-file" type="file" accept=".zip,.tar.gz,.tgz,.tar.xz,.txz" />
        </div>
        <div id="su-status" class="field-hint"></div>
      `,
      footerButtons: [
        { label: "取消", onClick: (close) => close() },
        {
          label: "开始上传并安全解压",
          className: "btn-primary",
          onClick: async (close, btn, btnRefs) => {
            const inp = box.querySelector("#su-file");
            const file = inp?.files?.[0];
            if (!file) {
              toast("请先选择一个网站压缩包文件", "warn");
              return;
            }
            const status = box.querySelector("#su-status");
            if (status) status.textContent = `正在上传 ${file.name}（${formatBytes(file.size)}）并执行安全校验解压...`;
            const fd = new FormData();
            fd.append("file", file);
            btn.disabled = true;
            if (btnRefs?.[0]) btnRefs[0].disabled = true;
            try {
              const res = await apiUpload(`/api/sites/${site.id}/upload`, fd);
              const r = res.result || {};
              const stripped = r.stripped_prefix ? `，已自动剥离顶层目录「${r.stripped_prefix}」` : "";
              toast(`解压完成：${r.files_extracted || 0} 个文件（${formatBytes(r.bytes_extracted || 0)}）${stripped}`, "ok", 5000);
              close();
            } catch (err) {
              toast(`上传解压被拦截或失败：${err.message}`, "danger", 6000);
              if (status) status.innerHTML = `<span style="color:var(--danger)">${esc(err.message)}</span>`;
              btn.disabled = false;
              if (btnRefs?.[0]) btnRefs[0].disabled = false;
            }
          },
        },
      ],
    });
  }

  function openSiteModal(existing) {
    const certs = (snap && snap.certificates) || [];
    const rewrites = (snap && snap.rewrite_templates) || [];
    const proxyTpls = (snap && snap.proxy_templates) || [];
    let mode = existing ? existing.mode : "static";
    const hasCustomRewrite = Boolean(existing && existing.rewrite_template && existing.rewrite_template !== "none");
    const hasAdvProxy = Boolean(existing?.proxy_flush_interval || (existing?.proxy_headers && Object.keys(existing.proxy_headers).length));

    const box = openModal({
      title: existing ? `编辑站点：${existing.domain}` : "新建网站 / 绑定内部服务反代",
      size: "lg",
      closeOnBackdrop: false,
      bodyHTML: `
        <div class="field">
          <label for="sm-domain">站点域名</label>
          <input id="sm-domain" type="text" placeholder="例如 blog.example.com" value="${esc(existing ? existing.domain : "")}" ${existing ? "readonly" : ""} />
          <div class="field-hint">静态/PHP 站点根目录将自动锁定为 <code class="mono">/var/www/&lt;域名&gt;</code>。</div>
        </div>

        <div class="field">
          <label for="sm-cert">关联 SSL 证书（含泛域名）</label>
          <select id="sm-cert">
            <option value="">自动匹配（精确或 *.根域名）</option>
            ${certs.map((c) => `<option value="${esc(c.domain)}" ${existing && existing.cert_domain === c.domain ? "selected" : ""}>${esc(c.domain)}（${esc(c.method === "dns" ? "DNS API" : "webroot")}）</option>`).join("")}
          </select>
        </div>

        <div class="field">
          <label>建站模式</label>
          <div class="m2-radio-row cols-3">
            <label class="m2-radio-card ${mode === "static" ? "active" : ""}" data-mode="static">
              <input type="radio" name="sm-mode" value="static" ${mode === "static" ? "checked" : ""} />
              <div><strong>静态站点</strong><div class="field-hint">HTML / 静态博客</div></div>
            </label>
            <label class="m2-radio-card ${mode === "php" ? "active" : ""} ${!snap?.php_installed && mode !== "php" ? "is-disabled" : ""}" data-mode="php">
              <input type="radio" name="sm-mode" value="php" ${mode === "php" ? "checked" : ""} ${!snap?.php_installed && mode !== "php" ? "disabled" : ""} />
              <div><strong>PHP 8.3</strong><div class="field-hint">${snap?.php_installed ? "含 WebP / SQLite" : "需先商城安装"}</div></div>
            </label>
            <label class="m2-radio-card ${mode === "proxy" ? "active" : ""}" data-mode="proxy">
              <input type="radio" name="sm-mode" value="proxy" ${mode === "proxy" ? "checked" : ""} />
              <div><strong>反向代理</strong><div class="field-hint">内置 4 大模板</div></div>
            </label>
          </div>
        </div>

        <div id="sm-web-section">
          <div class="adv-panel is-compact ${hasCustomRewrite ? "is-open" : ""}" data-adv-panel>
            <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="${hasCustomRewrite ? "true" : "false"}">
              <span class="adv-panel-arrow" aria-hidden="true">${hasCustomRewrite ? "▾" : "▸"}</span>
              <span class="adv-panel-label">伪静态规则设置（WordPress / Typecho / Laravel / 自定义）</span>
            </button>
            <div class="adv-panel-body">
              <div class="field">
                <label for="sm-rewrite">伪静态规则模板</label>
                <select id="sm-rewrite">
                  ${rewrites.map((r) => `<option value="${esc(r.id)}" ${existing && existing.rewrite_template === r.id ? "selected" : ""}>${esc(r.label)} — ${esc(r.description)}</option>`).join("")}
                </select>
              </div>
              <div class="field hidden" id="sm-rewrite-custom-wrap">
                <label for="sm-rewrite-custom">自定义 Caddy 伪静态指令</label>
                <textarea id="sm-rewrite-custom" rows="3" class="mono" placeholder="try_files {path} /index.php?{query}">${esc(existing ? existing.rewrite_custom : "")}</textarea>
              </div>
            </div>
          </div>
        </div>

        <div id="sm-php-section" class="hidden">
          <div class="form-row">
            <div class="field">
              <label for="sm-php-upload">上传大小限制（MB）</label>
              <input id="sm-php-upload" type="number" min="1" max="1024" value="${esc(existing?.php_upload_mb || 32)}" />
              <div class="field-hint">写入站点独立 .user.ini，不改动全局 1C1G 默认值</div>
            </div>
            <div class="field">
              <label for="sm-php-timeout">执行超时时间（秒）</label>
              <input id="sm-php-timeout" type="number" min="10" max="600" value="${esc(existing?.php_timeout_sec || 60)}" />
              <div class="field-hint">高清照片上传直转 WebP 建议保留 ≥ 60 秒</div>
            </div>
          </div>
        </div>

        <div id="sm-proxy-section" class="hidden">
          <div class="field">
            <label for="sm-proxy-tpl">内部服务反代模板</label>
            <select id="sm-proxy-tpl">
              ${proxyTpls.map((t) => `<option value="${esc(t.id)}" ${(existing?.proxy_template || "custom") === t.id ? "selected" : ""}>${esc(t.label)}（${esc(t.default_upstream)}）</option>`).join("")}
            </select>
            <div class="field-hint" id="sm-proxy-tpl-desc"></div>
          </div>
          <div class="field">
            <label for="sm-proxy-upstream">上游服务地址</label>
            <input id="sm-proxy-upstream" class="mono" type="text" placeholder="http://127.0.0.1:8080" value="${esc(existing?.proxy_upstream || "")}" />
          </div>

          <div class="adv-panel is-compact ${hasAdvProxy ? "is-open" : ""}" data-adv-panel>
            <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="${hasAdvProxy ? "true" : "false"}">
              <span class="adv-panel-arrow" aria-hidden="true">${hasAdvProxy ? "▾" : "▸"}</span>
              <span class="adv-panel-label">高级反代参数（流式超时 / 上传大小 / 自定义请求头）</span>
            </button>
            <div class="adv-panel-body">
              <div class="form-row">
                <div class="field">
                  <label for="sm-p-read">流式读取超时（秒）</label>
                  <input id="sm-p-read" type="number" min="10" max="7200" value="${esc(existing?.proxy_read_timeout_sec || 60)}" />
                </div>
                <div class="field">
                  <label for="sm-p-write">流式写入超时（秒）</label>
                  <input id="sm-p-write" type="number" min="10" max="7200" value="${esc(existing?.proxy_write_timeout_sec || 60)}" />
                </div>
              </div>
              <div class="form-row">
                <div class="field">
                  <label for="sm-p-body">最大上传大小（MB，0=不限）</label>
                  <input id="sm-p-body" type="number" min="0" max="102400" value="${esc(existing?.proxy_max_body_mb ?? 0)}" />
                </div>
                <div class="field">
                  <label for="sm-p-flush">flush_interval（流式缓冲控制）</label>
                  <input id="sm-p-flush" class="mono" type="text" placeholder="留空默认；Teldrive 推荐 -1" value="${esc(existing?.proxy_flush_interval || "")}" />
                </div>
              </div>
              <label class="as-checkbox-row" style="margin-bottom:10px">
                <input type="checkbox" id="sm-p-skip-tls" ${existing?.proxy_insecure_skip_verify ? "checked" : ""} />
                <span>跳过上游 HTTPS 自签证书校验（绑定本机 VPS Hub 面板时自动开启）</span>
              </label>
              <div class="field">
                <label for="sm-p-headers">自定义请求头（每行一条，格式 Key: Value）</label>
                <textarea id="sm-p-headers" rows="3" class="mono" placeholder="X-Custom-Header: value">${esc(headersToText(existing?.proxy_headers))}</textarea>
              </div>
            </div>
          </div>
        </div>

        <label class="as-checkbox-row" style="margin-top:8px">
          <input type="checkbox" id="sm-enabled" ${!existing || existing.enabled ? "checked" : ""} />
          <span>立即启用该站点（写入 Caddyfile 并平滑重载）</span>
        </label>
      `,
      footerButtons: [
        { label: "取消", onClick: (close) => close() },
        {
          label: existing ? "保存并校验重载" : "创建并校验重载",
          className: "btn-primary",
          onClick: async (close, btn, btnRefs) => {
            const payload = {
              domain: box.querySelector("#sm-domain").value.trim(),
              mode,
              enabled: Boolean(box.querySelector("#sm-enabled")?.checked),
              cert_domain: box.querySelector("#sm-cert").value,
              rewrite_template: box.querySelector("#sm-rewrite")?.value || "none",
              rewrite_custom: box.querySelector("#sm-rewrite-custom")?.value || "",
              php_upload_mb: Number(box.querySelector("#sm-php-upload")?.value || 32),
              php_timeout_sec: Number(box.querySelector("#sm-php-timeout")?.value || 60),
              proxy_template: box.querySelector("#sm-proxy-tpl")?.value || "custom",
              proxy_upstream: box.querySelector("#sm-proxy-upstream")?.value.trim() || "",
              proxy_read_timeout_sec: Number(box.querySelector("#sm-p-read")?.value || 60),
              proxy_write_timeout_sec: Number(box.querySelector("#sm-p-write")?.value || 60),
              proxy_max_body_mb: Number(box.querySelector("#sm-p-body")?.value || 0),
              proxy_flush_interval: box.querySelector("#sm-p-flush")?.value.trim() || "",
              proxy_insecure_skip_verify: Boolean(box.querySelector("#sm-p-skip-tls")?.checked),
              proxy_headers: parseHeadersText(box.querySelector("#sm-p-headers")?.value || ""),
            };
            btn.disabled = true;
            btn.textContent = "正在校验并重载...";
            if (btnRefs?.[0]) btnRefs[0].disabled = true;
            try {
              const res = existing
                ? await apiPut(`/api/sites/${existing.id}`, payload)
                : await apiPost("/api/sites", payload);
              toast(existing ? "站点配置已保存并生效" : `站点 ${res.site?.domain} 创建成功！`, "ok", 4000);
              if (res.xray_hint) {
                toast(res.xray_hint, "warn", 6500);
              }
              close();
              await loadData(false);
            } catch (err) {
              toast(`保存失败（未破坏线上配置）：${err.message}`, "danger", 6000);
              btn.disabled = false;
              btn.textContent = existing ? "保存并校验重载" : "创建并校验重载";
              if (btnRefs?.[0]) btnRefs[0].disabled = false;
            }
          },
        },
      ],
    });

    const syncMode = () => {
      box.querySelector("#sm-web-section")?.classList.toggle("hidden", mode === "proxy");
      box.querySelector("#sm-php-section")?.classList.toggle("hidden", mode !== "php");
      box.querySelector("#sm-proxy-section")?.classList.toggle("hidden", mode !== "proxy");
      box.querySelectorAll(".m2-radio-card").forEach((card) => {
        const active = card.dataset.mode === mode;
        card.classList.toggle("active", active);
        const r = card.querySelector("input[type=radio]");
        if (r && !r.disabled) r.checked = active;
      });
    };

    bindAdvPanels(box);
    const syncRewrite = () => {
      const val = box.querySelector("#sm-rewrite")?.value;
      box.querySelector("#sm-rewrite-custom-wrap")?.classList.toggle("hidden", val !== "custom");
    };

    const applyProxyTemplate = (tplId, forceDefaults) => {
      const tpl = proxyTpls.find((t) => t.id === tplId);
      if (!tpl) return;
      const descEl = box.querySelector("#sm-proxy-tpl-desc");
      if (descEl) descEl.textContent = tpl.description;
      if (forceDefaults) {
        box.querySelector("#sm-proxy-upstream").value = tpl.default_upstream;
        box.querySelector("#sm-p-read").value = tpl.read_timeout_sec;
        box.querySelector("#sm-p-write").value = tpl.write_timeout_sec;
        box.querySelector("#sm-p-body").value = tpl.max_body_mb;
        box.querySelector("#sm-p-flush").value = tpl.flush_interval || "";
        box.querySelector("#sm-p-skip-tls").checked = Boolean(tpl.insecure_skip_verify);
      }
    };

    box.querySelectorAll(".m2-radio-card").forEach((card) => {
      card.addEventListener("click", () => {
        if (card.classList.contains("is-disabled")) {
          toast("请先前往「软件商城」安装 PHP 8.3 FPM", "warn");
          return;
        }
        mode = card.dataset.mode;
        syncMode();
      });
    });

    box.querySelector("#sm-rewrite")?.addEventListener("change", syncRewrite);
    box.querySelector("#sm-proxy-tpl")?.addEventListener("change", (e) => applyProxyTemplate(e.target.value, true));
    box.querySelector("#sm-domain")?.addEventListener("input", (e) => {
      if (existing) return;
      const sel = box.querySelector("#sm-cert");
      const matched = matchCertDomain(e.target.value, certs);
      if (sel && matched) sel.value = matched;
    });

    syncMode();
    syncRewrite();
    applyProxyTemplate(box.querySelector("#sm-proxy-tpl")?.value || "custom", !existing);
  }

  async function openCaddyfileDrawer() {
    const drawerRoot = container.querySelector("#site-drawer-root");
    if (!drawerRoot) return;
    drawerRoot.innerHTML = `
      <div class="as-drawer-backdrop" id="cf-dr-bg"></div>
      <div class="as-drawer">
        <div class="as-drawer-head">
          <h3>当前 Caddyfile 配置预览</h3>
          <div class="btn-group">
            <button type="button" class="btn btn-sm" id="cf-dr-copy">复制配置</button>
            <button type="button" class="btn btn-sm" id="cf-dr-close">关闭</button>
          </div>
        </div>
        <pre class="as-log-pre" id="cf-dr-pre">正在生成预览...</pre>
      </div>
    `;
    const close = () => { drawerRoot.innerHTML = ""; };
    drawerRoot.querySelector("#cf-dr-bg")?.addEventListener("click", close);
    drawerRoot.querySelector("#cf-dr-close")?.addEventListener("click", close);
    try {
      const res = await apiGet("/api/sites/caddyfile");
      const text = res.caddyfile || "";
      const pre = drawerRoot.querySelector("#cf-dr-pre");
      if (pre) pre.textContent = text;
      drawerRoot.querySelector("#cf-dr-copy")?.addEventListener("click", () => copyText(text, "已复制 Caddyfile 预览"));
    } catch (err) {
      const pre = drawerRoot.querySelector("#cf-dr-pre");
      if (pre) pre.textContent = `获取预览失败：${err.message}`;
    }
  }

  loadData(false);

  return () => {
    disposed = true;
  };
}

export function renderSitesPage(container, { navigate, initialTab = "dns", onTabChange } = {}) {
  const validTabs = ["dns", "certs", "list"];
  let activeTab = validTabs.includes(initialTab) ? initialTab : "dns";
  let cleanupInner = null;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>网站与证书</h1>
        <p class="page-desc">按顺序完成：DNS API 凭证归档 → acme.sh 签发证书 → Caddy 建站与反向代理（自动还原真实访客 IP）。</p>
      </div>
      <div class="header-actions" id="sites-header-actions"></div>
    </div>

    <div class="pill-tabs" role="tablist" aria-label="网站与证书流程">
      <button type="button" class="pill-tab ${activeTab === "dns" ? "active" : ""}" role="tab" data-sites-tab="dns" aria-selected="${activeTab === "dns"}">
        <span class="step-num">1</span>DNS 配置
      </button>
      <button type="button" class="pill-tab ${activeTab === "certs" ? "active" : ""}" role="tab" data-sites-tab="certs" aria-selected="${activeTab === "certs"}">
        <span class="step-num">2</span>证书管理
      </button>
      <button type="button" class="pill-tab ${activeTab === "list" ? "active" : ""}" role="tab" data-sites-tab="list" aria-selected="${activeTab === "list"}">
        <span class="step-num">3</span>网站管理
      </button>
    </div>

    <div id="sites-tab-slot"></div>
  `;

  const actionsEl = container.querySelector("#sites-header-actions");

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

  function switchTab(tab) {
    activeTab = validTabs.includes(tab) ? tab : "dns";
    container.querySelectorAll("[data-sites-tab]").forEach((btn) => {
      const isAct = btn.dataset.sitesTab === activeTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
    });
    if (typeof onTabChange === "function") onTabChange(activeTab);

    teardownInner();
    const slot = container.querySelector("#sites-tab-slot");
    if (!slot) return;
    slot.innerHTML = "";
    renderHeaderActions(actionsEl, []);

    const onRegisterActions = (actions) => renderHeaderActions(actionsEl, actions);

    if (activeTab === "dns" || activeTab === "certs") {
      cleanupInner = mountCertsSection(slot, {
        navigate,
        mode: activeTab,
        onSwitchTab: switchTab,
        onRegisterActions,
      });
    } else {
      cleanupInner = mountSitesListTab(slot, {
        navigate,
        onSwitchTab: switchTab,
        onRegisterActions,
      });
    }
  }

  container.querySelectorAll("[data-sites-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.sitesTab));
  });

  switchTab(activeTab);

  return () => {
    teardownInner();
  };
}
