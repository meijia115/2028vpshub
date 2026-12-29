import { apiGet, apiPost } from "../api.js";
import { bindAdvPanels, confirmDialog, copyText, esc, openModal, svgIcon, toast } from "../ui.js";

function randomAlnumPassword(len = 24) {
  const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  const arr = new Uint8Array(len);
  if (window.crypto && window.crypto.getRandomValues) {
    window.crypto.getRandomValues(arr);
  } else {
    for (let i = 0; i < len; i++) arr[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(arr, (v) => chars[v % chars.length]).join("");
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

export function renderDrivePage(container, { navigate, initialTab = "", onTabChange } = {}) {
  const validSteps = ["teldrive", "rclone", "openlist", "aria2"];
  let disposed = false;
  let snap = null;
  let activeStep = validSteps.includes(initialTab) ? initialTab : "teldrive";
  let lastDbTest = null;
  let lastRcTest = null;
  let lastAria2Test = null;
  let revealCache = null; // 仅二次确认查看后暂存在内存，刷新即清
  let aria2SecretCache = null; // 仅二次确认查看后暂存在内存，刷新即清
  let showWebdavPass = false;
  let showOlDavPass = false;

  if (!validSteps.includes(initialTab)) {
    try {
      const saved = window.sessionStorage.getItem("vpshub_drive_step") || "";
      if (validSteps.includes(saved)) {
        activeStep = saved;
      }
    } catch {
      // ignore storage errors
    }
  }

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>网盘与离线下载向导</h1>
        <p class="page-desc">四步打通 Telegram 网盘与离线下载闭环：Teldrive → 专版 Rclone + WebDAV 桥接 → OpenList 聚合 → Aria2 离线下载。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="drv-refresh">${svgIcon("refresh")} 刷新状态</button>
      </div>
    </div>

    <div class="pill-tabs" role="tablist" aria-label="网盘四步向导">
      <button type="button" class="pill-tab ${activeStep === "teldrive" ? "active" : ""}" role="tab" data-drv-step="teldrive" aria-selected="${activeStep === "teldrive"}">
        <span class="step-num">1</span>Teldrive
      </button>
      <button type="button" class="pill-tab ${activeStep === "rclone" ? "active" : ""}" role="tab" data-drv-step="rclone" aria-selected="${activeStep === "rclone"}">
        <span class="step-num">2</span>Rclone 与 WebDAV
      </button>
      <button type="button" class="pill-tab ${activeStep === "openlist" ? "active" : ""}" role="tab" data-drv-step="openlist" aria-selected="${activeStep === "openlist"}">
        <span class="step-num">3</span>OpenList 聚合
      </button>
      <button type="button" class="pill-tab ${activeStep === "aria2" ? "active" : ""}" role="tab" data-drv-step="aria2" aria-selected="${activeStep === "aria2"}">
        <span class="step-num">4</span>Aria2 离线下载
      </button>
    </div>

    <div id="drv-root">
      <div class="card"><span class="td-muted">正在检测网盘组件与宿主机内存状态...</span></div>
    </div>
  `;

  function setStep(step) {
    activeStep = validSteps.includes(step) ? step : "teldrive";
    try {
      window.sessionStorage.setItem("vpshub_drive_step", activeStep);
    } catch {
      // ignore
    }
    if (typeof onTabChange === "function") onTabChange(activeStep);
    container.querySelectorAll("[data-drv-step]").forEach((btn) => {
      const act = btn.dataset.drvStep === activeStep;
      btn.classList.toggle("active", act);
      btn.setAttribute("aria-selected", String(act));
    });
    renderStep();
  }

  container.querySelectorAll("[data-drv-step]").forEach((btn) => {
    btn.addEventListener("click", () => setStep(btn.dataset.drvStep));
  });
  document.getElementById("drv-refresh")?.addEventListener("click", () => loadStatus(true));

  async function loadStatus(showToast = false) {
    try {
      const res = await apiGet("/api/drive/status");
      if (disposed) return;
      snap = res.data || {};
      renderStep();
      if (showToast) toast("已刷新网盘与桥接状态", "ok", 2000);
    } catch (err) {
      if (disposed) return;
      const root = document.getElementById("drv-root");
      if (root) {
        root.innerHTML = `<div class="alert danger">加载网盘状态失败：${esc(err.message)}</div>`;
      }
    }
  }

  function renderStep() {
    const root = document.getElementById("drv-root");
    if (!root) return;
    if (!snap) {
      root.innerHTML = `<div class="card"><span class="td-muted">正在加载...</span></div>`;
      return;
    }
    if (activeStep === "teldrive") {
      renderTeldriveStep(root);
    } else if (activeStep === "rclone") {
      renderRcloneStep(root);
    } else if (activeStep === "openlist") {
      renderOpenListStep(root);
    } else {
      renderAria2Step(root);
    }
  }

  function sourceLabel(src) {
    return src === "github" ? "GitHub 源" : "Alwaysdata 主源";
  }

  function renderTeldriveStep(root) {
    const td = snap.teldrive || {};
    const pgPre = td.pg_precheck || {};
    const host = snap.host || {};
    const pgPreWarn = pgPre.status === "warn" || pgPre.status === "block";
    const allowedText = Array.isArray(td.allowed_users) ? td.allowed_users.join(", ") : "";
    const proxiesText = Array.isArray(td.trusted_proxies) ? td.trusted_proxies.join(", ") : "127.0.0.1/32";
    const tgHashMasked = Boolean(!td.using_default_tg && String(td.tg_app_hash || "").includes("****"));

    root.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">
              第一步：Teldrive 服务配置
              <span class="badge ${td.installed ? "ok" : "warn"}">${td.installed ? "已安装" : "未安装"}</span>
              <span class="badge ${td.service_active ? "ok" : ""}">${td.service_active ? "运行中" : esc(td.service_status || "未运行")}</span>
              ${td.healthy ? `<span class="badge ok">健康</span>` : ""}
              ${td.config_perm ? `<span class="badge ${td.config_perm === "0600" ? "ok" : "warn"}">${esc(td.config_perm)}</span>` : ""}
            </h2>
            <p class="card-sub">${td.installed && td.health_message ? `${esc(td.health_message)}` : "兼容 Teldrive 2.x 标准配置文件结构，自动管理数据库与安全密钥。"}</p>
          </div>
          <div class="btn-group">
            ${!td.installed
              ? `<button type="button" class="btn btn-sm btn-primary" id="td-goto-store">前往软件商城安装</button>`
              : `<button type="button" class="btn btn-sm" id="td-svc-start">启动</button>
                 <button type="button" class="btn btn-sm" id="td-svc-restart">重启</button>
                 <button type="button" class="btn btn-sm" id="td-svc-stop">停止</button>`}
          </div>
        </div>

        <!-- 数据库方案二选一 -->
        <h3 style="margin:6px 0 10px;font-size:14.5px">1. 选择 PostgreSQL 数据库方案（二选一）</h3>
        <div class="drv-radio-grid">
          <label class="drv-radio-card ${td.db_mode !== "local" ? "selected" : ""}">
            <input type="radio" name="td-db-mode" value="external" ${td.db_mode !== "local" ? "checked" : ""}>
            <div>
              <div style="font-weight:600">外部免费云 PostgreSQL <span class="badge ok" style="margin-left:4px">默认推荐</span></div>
              <div class="field-hint">粘贴 Supabase / Neon 连接串；不占本机内存，换机不怕丢文件索引。</div>
            </div>
          </label>
          <label class="drv-radio-card ${td.db_mode === "local" ? "selected" : ""}">
            <input type="radio" name="td-db-mode" value="local" ${td.db_mode === "local" ? "checked" : ""}>
            <div>
              <div style="font-weight:600">本机轻量 PostgreSQL <span class="badge ${pgPreWarn ? "warn" : "ok"}" style="margin-left:4px">${pgPreWarn ? "低配慎选" : "内存充足"}</span></div>
              <div class="field-hint">当前内存 ${esc(String(host.mem_total_mb || 0))} MB / Swap ${esc(String(host.swap_total_mb || 0))} MB。${esc(pgPre.summary || "")}</div>
            </div>
          </label>
        </div>

        <div id="td-local-pg-box" class="drv-subbox ${td.db_mode === "local" ? "" : "hidden"}">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
            <div>
              <strong>本机 PostgreSQL 状态：</strong>
              <span class="badge ${td.pg_installed ? "ok" : "warn"}">${td.pg_installed ? "已安装" : "未安装"}</span>
              ${td.pg_installed ? `<span class="badge ${td.pg_service_active ? "ok" : "muted"}" style="margin-left:4px">${esc(td.pg_service_status || "未运行")}</span>` : ""}
              <div class="field-hint" style="margin-top:4px">${esc(pgPre.summary || "安装后可一键创建 teldrive 专用角色、数据库与 schema 并自动填入连接串。")}</div>
            </div>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              ${!td.pg_installed ? `<button type="button" class="btn btn-sm btn-primary" id="td-install-pg">一键安装本机 PostgreSQL</button>` : ""}
              ${td.pg_installed ? `<button type="button" class="btn btn-sm btn-accent" id="td-init-pg">一键初始化并填入连接串</button>` : ""}
              ${pgPre.action_target === "dashboard" ? `<button type="button" class="btn btn-sm" id="td-goto-swap">去首页开 Swap</button>` : ""}
            </div>
          </div>
        </div>

        <div class="grid-2" style="margin-top:12px">
          <div class="field">
            <label for="td-db-url">PostgreSQL 连接串（<span class="mono">[database] url</span>）</label>
            <input type="text" id="td-db-url" class="mono" placeholder="${td.has_db_url ? esc("已保存：" + td.masked_db_url + "（留空保持不变）") : "postgres://user:pass@host:6543/postgres?sslmode=require"}" value="">
            <div class="field-hint">已采用 SimpleProtocol 模式，兼容 Supabase（6543 Transaction Pooler）与 Neon 云库。${td.has_db_url ? "留空保存会继续沿用现有连接串。" : ""}</div>
          </div>
          <div class="field">
            <label for="td-db-schema">Schema 名称（默认 <span class="mono">teldrive</span>）</label>
            <div style="display:flex;gap:8px;align-items:center">
              <input type="text" id="td-db-schema" class="mono" value="${esc(td.db_schema || "teldrive")}">
              <button type="button" class="btn btn-sm" id="td-test-db" style="white-space:nowrap">测试数据库连接</button>
            </div>
            <div id="td-db-test-out" class="field-hint"></div>
          </div>
        </div>

        <!-- Telegram 凭证 -->
        <h3 style="margin:18px 0 10px;font-size:14.5px">2. Telegram 应用凭证（<span class="mono">[telegram]</span>）</h3>
        <div class="alert warn" style="margin-bottom:10px">
          <strong>新手提示：</strong>当前已默认填入 Teldrive 官方通用体验凭证（<span class="mono">app-id = 2496</span>），新手上手体验完全够用；<strong>若长期重度存储重要大文件，建议点击下方展开更换为自己申请的专属凭证（my.telegram.org），降低风控限速风险。</strong>
        </div>

        <div class="adv-panel is-compact" id="td-tg-panel" data-adv-panel>
          <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="td-tg-panel-body">
            <span class="adv-panel-arrow" aria-hidden="true">▸</span>
            <span class="adv-panel-label">展开查看/更换 Telegram 凭证与速率高级参数</span>
            ${td.using_default_tg ? '<span class="badge">当前使用通用默认</span>' : '<span class="badge ok">已使用专属凭证</span>'}
          </button>
          <div class="adv-panel-body" id="td-tg-panel-body">
          <div class="grid-2" style="margin-top:4px">
            <div class="field">
              <label for="td-tg-id">app-id</label>
              <input type="number" id="td-tg-id" value="${esc(String(td.tg_app_id || 2496))}">
            </div>
            <div class="field">
              <label for="td-tg-hash">app-hash</label>
              <input type="${tgHashMasked ? "password" : "text"}" id="td-tg-hash" class="mono" autocomplete="off" value="${tgHashMasked ? "" : esc(td.tg_app_hash || "8da85b0d5bfe62527e5b244c209159c3")}" placeholder="${tgHashMasked ? esc(`已保存专属凭证（${td.tg_app_hash}），留空保留原值`) : "粘贴 Telegram app_hash"}">
            </div>
            <div class="field">
              <label for="td-upload-threads">上传线程数（<span class="mono">upload-threads</span>）</label>
              <input type="number" id="td-upload-threads" min="1" max="16" value="${esc(String(td.tg_upload_threads || 8))}">
            </div>
            <div class="field">
              <label for="td-rate-interval">速率间隔（<span class="mono">rate-interval</span>）</label>
              <input type="text" id="td-rate-interval" class="mono" value="${esc(td.tg_rate_interval || "50ms")}">
            </div>
            <div class="field">
              <label for="td-rate-burst">突发令牌（<span class="mono">rate-burst</span>）</label>
              <input type="number" id="td-rate-burst" min="1" max="100" value="${esc(String(td.tg_rate_burst || 10))}">
            </div>
            <div class="field">
              <label for="td-max-conn">数据库连接池上限（<span class="mono">max-connections</span>）</label>
              <input type="number" id="td-max-conn" min="2" max="100" value="${esc(String(td.db_max_connections || 10))}">
            </div>
            <div class="field">
              <label for="td-dl-bots">下载辅助机器人数量（<span class="mono">download-bots</span>）</label>
              <input type="number" id="td-dl-bots" min="0" max="20" value="${esc(String(td.tg_download_bots || 0))}">
            </div>
            <div class="field">
              <label for="td-ch-prefix">自动建频道前缀（<span class="mono">channel-name-prefix</span>）</label>
              <input type="text" id="td-ch-prefix" class="mono" value="${esc(td.tg_channel_name_prefix || "teldrive")}">
            </div>
          </div>
          <div style="display:flex;gap:16px;flex-wrap:wrap;margin-top:8px;font-size:13px">
            <label><input type="checkbox" id="td-rate-limit" ${td.tg_rate_limit !== false ? "checked" : ""}> 启用 API 限速保护（推荐）</label>
            <label><input type="checkbox" id="td-rand-parts" ${td.tg_randomize_part_names !== false ? "checked" : ""}> 随机分片文件名</label>
            <label><input type="checkbox" id="td-auto-ch" ${td.tg_auto_channel_create !== false ? "checked" : ""}> 自动创建存储频道</label>
            <label><input type="checkbox" id="td-auto-mig" ${td.auto_migrate_legacy !== false ? "checked" : ""}> 自动迁移旧表</label>
          </div>
          </div>
        </div>

        <!-- 服务监听与允许用户 -->
        <h3 style="margin:18px 0 10px;font-size:14.5px">3. 本机监听与登录限制</h3>
        <div class="grid-3">
          <div class="field">
            <label for="td-http-addr">监听地址（<span class="mono">[http] address</span>）</label>
            <input type="text" id="td-http-addr" class="mono" value="${esc(td.http_address || "127.0.0.1:8080")}">
            <div class="field-hint">默认锁定本机回环，通过 Caddy 反代对外提供 HTTPS。</div>
          </div>
          <div class="field">
            <label for="td-proxies">信任反代（<span class="mono">trusted-proxies</span>）</label>
            <input type="text" id="td-proxies" class="mono" value="${esc(proxiesText)}">
            <div class="field-hint">逗号分隔，默认 <span class="mono">127.0.0.1/32</span>。</div>
          </div>
          <div class="field">
            <label for="td-allowed-users">允许登录的 TG 用户名（可留空）</label>
            <input type="text" id="td-allowed-users" placeholder="留空不限制，多个用逗号分隔" value="${esc(allowedText)}">
            <div class="field-hint">保存时自动去掉前导 <span class="mono">@</span> 与多余空格，留空输出 <span class="mono">[]</span>。</div>
          </div>
        </div>

        <!-- [security] 密钥折叠 -->
        <div class="adv-panel is-compact" id="td-sec-panel" data-adv-panel style="margin-top:12px">
          <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="td-sec-panel-body">
            <span class="adv-panel-arrow" aria-hidden="true">▸</span>
            <span class="adv-panel-label">安全密钥（<span class="mono">[security] signing-key / data-key</span>，保存默认保留不覆盖）</span>
          </button>
          <div class="adv-panel-body" id="td-sec-panel-body">
          <div class="alert danger" style="margin-top:2px">
            <strong>重要提醒：</strong><span class="mono">data-key</span> 用于加密数据库中的 Telegram 登录态。<strong>首次新装留空自动生成；若对接已有 Supabase/Neon 云端数据库，请填入原有密钥以解密 Telegram 登录态。一旦丢失或强行更换，原数据库中已保存的 Telegram 会话将无法解密！</strong>后续修改表单留空保存时系统会自动保留原有密钥。
          </div>
          <div class="grid-2" style="margin-top:10px">
            <div class="field">
              <label for="td-signing-key">signing-key（≥ 32 位，可选手动导入）</label>
              <div class="mono" style="padding:7px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);margin-bottom:6px">${esc(revealCache?.signing_key || (td.has_signing_key ? td.masked_signing_key : "保存时自动生成 64 位强随机密钥"))}</div>
              <input type="password" id="td-signing-key" class="mono" autocomplete="new-password" placeholder="首次新装留空自动生成；对接旧库请粘贴原 signing-key（≥32 位）">
            </div>
            <div class="field">
              <label for="td-data-key">data-key（解码后 32 字节的 44 位 Base64 密钥）</label>
              <div class="mono" style="padding:7px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);margin-bottom:6px">${esc(revealCache?.data_key || (td.has_data_key ? td.masked_data_key : "留空自动生成，或填写解码后 32 字节的 44 位 Base64 密钥"))}</div>
              <input type="password" id="td-data-key" class="mono" autocomplete="new-password" placeholder="留空自动生成，或填写解码后 32 字节的 44 位 Base64 密钥">
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;align-items:center">
            <button type="button" class="btn btn-sm" id="td-reveal-keys" ${td.has_signing_key ? "" : "disabled"}>查看完整密钥（供备份抄录）</button>
            ${revealCache ? `<button type="button" class="btn btn-sm" id="td-copy-keys">复制密钥与连接串</button>` : ""}
            <label style="font-size:12.5px;color:var(--danger, #f85149);margin-left:auto"><input type="checkbox" id="td-rotate-keys"> 强制轮换密钥（慎勾！）</label>
          </div>
          </div>
        </div>

        <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;align-items:center">
          <button type="button" class="btn btn-primary" id="td-save-btn">保存 Teldrive 配置并重启检测</button>
          <button type="button" class="btn btn-accent" id="td-bind-domain-btn">一键绑定域名（反代模板）</button>
          ${td.bound_domain ? `<a class="btn btn-sm" href="https://${esc(td.bound_domain)}" target="_blank" rel="noopener noreferrer">打开 https://${esc(td.bound_domain)} ↗</a>` : ""}
          <button type="button" class="btn btn-sm" id="td-next-step" style="margin-left:auto">下一步：配置专版 Rclone →</button>
        </div>
      </div>

      ${td.bound_domain ? `
        <div class="card">
          <h3 style="margin:0 0 8px;font-size:14.5px">已绑定域名：<span class="mono">${esc(td.bound_domain)}</span>（已默认开启 <span class="mono">flush_interval -1</span>）</h3>
          <ol style="margin:0;padding-left:20px;color:var(--text-muted);font-size:13px;line-height:1.8">
            <li>点击上方按钮打开 Teldrive 网页，使用你的 Telegram 手机号或扫码登录。</li>
            <li>进入控制台设置，生成一条 <strong>API Key</strong>（建议备注 <span class="mono">rclone-vpshub</span>），并按需配置存储频道与上传机器人。</li>
            <li>复制该 API Key，点击「下一步：配置专版 Rclone」粘贴进去。</li>
          </ol>
        </div>
      ` : ""}
    `;

    // 恢复上次 DB 测试结果提示
    bindAdvPanels(root);
    if (lastDbTest) showDbTestOut(lastDbTest);

    document.getElementById("td-goto-store")?.addEventListener("click", () => navigate && navigate("appstore"));
    document.getElementById("td-goto-swap")?.addEventListener("click", () => navigate && navigate("dashboard"));
    document.getElementById("td-next-step")?.addEventListener("click", () => setStep("rclone"));

    // 切换数据库方案
    root.querySelectorAll('input[name="td-db-mode"]').forEach((radio) => {
      radio.addEventListener("change", () => {
        const mode = root.querySelector('input[name="td-db-mode"]:checked')?.value || "external";
        root.querySelectorAll(".drv-radio-card").forEach((c) => {
          const checked = c.querySelector("input")?.checked;
          c.classList.toggle("selected", Boolean(checked));
        });
        document.getElementById("td-local-pg-box")?.classList.toggle("hidden", mode !== "local");
      });
    });

    // 服务控制
    for (const act of ["start", "restart", "stop"]) {
      document.getElementById(`td-svc-${act}`)?.addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        try {
          await apiPost("/api/drive/teldrive/service", { action: act });
          toast(`已对 Teldrive 执行 ${act}`, "ok");
          loadStatus(false);
        } catch (err) {
          toast(err.message, "danger");
          btn.disabled = false;
        }
      });
    }

    // 安装本机 PG
    document.getElementById("td-install-pg")?.addEventListener("click", async () => {
      let confirmRisk = false;
      if (pgPre.needs_confirm) {
        confirmRisk = await confirmDialog({
          title: "低内存安装确认",
          message: `${pgPre.summary || "当前主机内存偏低。"} 是否仍确认在本机安装 PostgreSQL？（推荐优先用外部免费云库）`,
          confirmLabel: "我已知晓风险，继续安装",
          danger: true,
        });
        if (!confirmRisk) return;
      }
      const btn = document.getElementById("td-install-pg");
      btn.disabled = true;
      btn.textContent = "正在通过 APT 安装...";
      try {
        await apiPost("/api/drive/teldrive/install-pg", { confirm_risk: confirmRisk });
        toast("本机 PostgreSQL 安装完成！请继续点击「一键初始化并填入连接串」", "ok", 5000);
        await loadStatus(false);
      } catch (err) {
        toast(err.message, "danger", 5500);
        btn.disabled = false;
        btn.textContent = "一键安装本机 PostgreSQL";
      }
    });

    // 初始化本机 PG
    document.getElementById("td-init-pg")?.addEventListener("click", async () => {
      const schema = document.getElementById("td-db-schema")?.value.trim() || "teldrive";
      const btn = document.getElementById("td-init-pg");
      btn.disabled = true;
      btn.textContent = "正在初始化...";
      try {
        const res = await apiPost("/api/drive/teldrive/init-local-pg", { db_schema: schema });
        toast(res.message || "本机 PostgreSQL 初始化成功", "ok", 4500);
        if (res.test_result) lastDbTest = res.test_result;
        await loadStatus(false);
        const urlInput = document.getElementById("td-db-url");
        if (urlInput && res.db_url) urlInput.value = res.db_url;
      } catch (err) {
        toast(err.message, "danger", 5500);
        btn.disabled = false;
        btn.textContent = "一键初始化并填入连接串";
      }
    });

    // 测试数据库连接
    document.getElementById("td-test-db")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const dsn = document.getElementById("td-db-url")?.value.trim() || "";
      const schema = document.getElementById("td-db-schema")?.value.trim() || "teldrive";
      const outEl = document.getElementById("td-db-test-out");
      if (outEl) outEl.innerHTML = `<span class="td-muted">正在连接测试（超时 10s）...</span>`;
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/teldrive/test-db", { db_url: dsn, db_schema: schema });
        lastDbTest = res.result || { ok: res.ok, message: res.ok ? "连接成功" : "连接失败" };
        showDbTestOut(lastDbTest);
      } catch (err) {
        lastDbTest = { ok: false, message: err.message };
        showDbTestOut(lastDbTest);
      } finally {
        btn.disabled = false;
      }
    });

    // 查看完整密钥
    document.getElementById("td-reveal-keys")?.addEventListener("click", async () => {
      const ok = await confirmDialog({
        title: "查看敏感安全密钥",
        message: "即将显示 signing-key、data-key 与完整数据库连接串（将写入审计日志）。请妥善离线备份，切勿截图外传。",
        confirmLabel: "确认查看",
      });
      if (!ok) return;
      try {
        const res = await apiPost("/api/drive/teldrive/reveal-keys", { confirm: true });
        revealCache = res.secrets || null;
        renderTeldriveStep(root);
      } catch (err) {
        toast(err.message, "danger");
      }
    });

    document.getElementById("td-copy-keys")?.addEventListener("click", () => {
      if (!revealCache) return;
      copyText(
        `signing-key=${revealCache.signing_key || ""}\ndata-key=${revealCache.data_key || ""}\ndb_url=${revealCache.db_url || ""}`,
        "已复制 Teldrive 密钥与连接串"
      );
    });

    // 保存配置
    document.getElementById("td-save-btn")?.addEventListener("click", async () => {
      const rotate = Boolean(document.getElementById("td-rotate-keys")?.checked);
      let confirmRotate = false;
      if (rotate) {
        confirmRotate = await confirmDialog({
          title: "高危操作：确认强制轮换密钥？",
          message: "更换 data-key 后，原数据库中已加密保存的 Telegram 登录态将彻底无法解密！确定继续？",
          confirmLabel: "确认轮换",
          danger: true,
        });
        if (!confirmRotate) return;
      }

      const mode = root.querySelector('input[name="td-db-mode"]:checked')?.value || "external";
      const proxies = (document.getElementById("td-proxies")?.value || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const allowedRaw = document.getElementById("td-allowed-users")?.value || "";
      const allowed = allowedRaw
        .split(/[\s,;]+/)
        .map((s) => s.replace(/^@+/, "").trim())
        .filter(Boolean);

      const payload = {
        db_mode: mode,
        db_url: document.getElementById("td-db-url")?.value.trim() || "",
        db_schema: document.getElementById("td-db-schema")?.value.trim() || "teldrive",
        db_max_connections: Number(document.getElementById("td-max-conn")?.value) || 10,
        auto_migrate_legacy: Boolean(document.getElementById("td-auto-mig")?.checked),
        http_address: document.getElementById("td-http-addr")?.value.trim() || "127.0.0.1:8080",
        trusted_proxies: proxies.length ? proxies : ["127.0.0.1/32"],
        tg_app_id: Number(document.getElementById("td-tg-id")?.value) || 2496,
        tg_app_hash: document.getElementById("td-tg-hash")?.value.trim() || "",
        tg_rate_limit: Boolean(document.getElementById("td-rate-limit")?.checked),
        tg_rate_interval: document.getElementById("td-rate-interval")?.value.trim() || "50ms",
        tg_rate_burst: Number(document.getElementById("td-rate-burst")?.value) || 10,
        tg_upload_threads: Number(document.getElementById("td-upload-threads")?.value) || 8,
        tg_download_bots: Number(document.getElementById("td-dl-bots")?.value) || 0,
        tg_randomize_part_names: Boolean(document.getElementById("td-rand-parts")?.checked),
        tg_auto_channel_create: Boolean(document.getElementById("td-auto-ch")?.checked),
        tg_channel_name_prefix: document.getElementById("td-ch-prefix")?.value.trim() || "teldrive",
        allowed_users: allowed,
        signing_key: document.getElementById("td-signing-key")?.value.trim() || "",
        data_key: document.getElementById("td-data-key")?.value.trim() || "",
        rotate_keys: rotate,
        confirm_rotate_keys: confirmRotate,
      };

      const btn = document.getElementById("td-save-btn");
      btn.disabled = true;
      btn.textContent = "正在保存并检测...";
      try {
        const res = await apiPost("/api/drive/teldrive/save", payload);
        toast(res.message || "Teldrive 配置已保存", "ok", 4000);
        revealCache = null;
        await loadStatus(false);
      } catch (err) {
        toast(err.message, "danger", 5500);
        btn.disabled = false;
        btn.textContent = "保存 Teldrive 配置并重启检测";
      }
    });

    // 一键绑定域名
    document.getElementById("td-bind-domain-btn")?.addEventListener("click", () => openBindDomainModal(td));
  }

  function showDbTestOut(res) {
    const outEl = document.getElementById("td-db-test-out");
    if (!outEl || !res) return;
    outEl.innerHTML = res.ok
      ? `<span style="color:var(--ok, #3fb950)">✓ ${esc(res.message || "连接成功")}${res.server_version ? `（${esc(res.server_version)}）` : ""}</span>`
      : `<span style="color:var(--danger, #f85149)">✗ ${esc(res.message || "连接失败")}</span>`;
  }

  function openBindDomainModal(td) {
    const certsList = Array.isArray(snap.certificates) ? snap.certificates : [];
    const certOpts = certsList
      .map((c) => `<option value="${esc(c.domain)}">${esc(c.domain)}</option>`)
      .join("");

    openModal({
      title: "一键绑定 Teldrive 域名",
      bodyHTML: `
        <p style="margin-top:0;font-size:13px;color:var(--text-muted)">
          将直接复用「网站管理」内置的 <strong>Teldrive 2.0 反代模板</strong>（上游 <span class="mono">http://${esc(td.http_address || "127.0.0.1:8080")}</span>，默认开启 <span class="mono">flush_interval -1</span> 防大文件与 SSE 缓冲），不会自动改动 Xray 443 配置。
        </p>
        ${certsList.length === 0 ? `
          <div class="alert warn">当前尚无已签发的 SSL 证书，请先前往「SSL 证书」模块为域名签发证书后再回来绑定。</div>
        ` : `
          <div class="field">
            <label for="td-bind-domain">Teldrive 访问域名（例如 td.example.com）</label>
            <input type="text" id="td-bind-domain" placeholder="td.example.com" value="${esc(td.bound_domain || "")}">
          </div>
          <div class="field">
            <label for="td-bind-cert">关联 SSL 证书（留空按域名自动匹配）</label>
            <select id="td-bind-cert">
              <option value="">自动匹配证书</option>
              ${certOpts}
            </select>
            <div class="field-hint">支持泛域名证书自动匹配（如 <span class="mono">*.example.com</span>）。</div>
          </div>
        `}
      `,
      footerButtons: certsList.length === 0
        ? [
            { label: "关闭" },
            { label: "前往 SSL 证书签发", className: "btn-primary", onClick: (close) => { close(); navigate && navigate("sites/certs"); } },
          ]
        : [
            { label: "取消" },
            {
              label: "确认绑定",
              className: "btn-primary",
              onClick: async (close) => {
                const domain = document.getElementById("td-bind-domain")?.value.trim() || "";
                let certDomain = document.getElementById("td-bind-cert")?.value || "";
                const matched = matchCertDomain(domain, certsList);
                if (matched && !certDomain) certDomain = matched;
                if (!domain) {
                  toast("请输入要绑定的域名", "warn");
                  return;
                }
                try {
                  const res = await apiPost("/api/drive/teldrive/bind-domain", { domain, cert_domain: certDomain });
                  close();
                  toast(res.message || "绑定成功", "ok", 4500);
                  if (res.xray_hint) toast(res.xray_hint, "info", 6000);
                  await loadStatus(false);
                } catch (err) {
                  toast(err.message, "danger", 5500);
                }
              },
            },
          ],
    });
  }

  function renderRcloneStep(root) {
    const rc = snap.rclone || {};
    const wd = snap.webdav || {};
    const wdPassMasked = Boolean(wd.has_password || String(wd.password || "").includes("****"));
    const chunkOpts = Array.isArray(rc.chunk_size_options) ? rc.chunk_size_options : ["64Mi", "128Mi"];
    const concOpts = Array.isArray(rc.concurrency_options) ? rc.concurrency_options : [1, 2];

    root.innerHTML = `
      <!-- 卡片 1：专版 Rclone -->
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">
              第二步（A）：专版 Rclone 配置
              <span class="badge ${rc.installed ? "ok" : "warn"}">${rc.installed ? "已安装" : "未安装"}</span>
              ${rc.config_perm ? `<span class="badge ${rc.config_perm === "0600" ? "ok" : "warn"}">${esc(rc.config_perm)}</span>` : ""}
            </h2>
            <p class="card-sub">适配新版 <span class="mono">api_key</span> 鉴权字段${rc.memory_tip ? ` · ${esc(rc.memory_tip)}` : ""}。</p>
          </div>
          ${!rc.installed ? `<button type="button" class="btn btn-sm btn-primary" id="rc-goto-store">前往软件商城安装</button>` : ""}
        </div>

        <div class="grid-2">
          <div>
            <div class="field">
              <label for="rc-api-host">Teldrive 服务地址（<span class="mono">api_host</span>）</label>
              <input type="text" id="rc-api-host" class="mono" value="${esc(rc.api_host || "http://127.0.0.1:8080")}">
              <div class="field-hint">同机运行推荐直接填写本机地址 <span class="mono">http://127.0.0.1:8080</span>，最快且不走外网流量。</div>
            </div>
            <div class="field">
              <label for="rc-api-key">Teldrive API 密钥（<span class="mono">api_key</span>）</label>
              <input type="password" id="rc-api-key" class="mono" placeholder="${rc.has_api_key ? esc("已保存：" + rc.masked_api_key + "（留空保持不变）") : "粘贴从 Teldrive 2.0 控制台复制的 API Key"}" value="">
              <div class="field-hint">${rc.has_api_key ? "已加密脱敏回显，留空保存会继续保留原密钥。" : "注意：新版 Rclone 必须填 api_key，非旧版 access_token。"}</div>
            </div>
          </div>
          <div class="drv-subbox">
            <div style="font-weight:600;margin-bottom:6px">获取 Teldrive API Key 指引</div>
            <ol style="margin:0;padding-left:18px;font-size:13px;color:var(--text-muted);line-height:1.75">
              <li>打开第一步绑定的 Teldrive 网页并用 Telegram 登录。</li>
              <li>点击左侧/右上角进入「设置 / API Keys」，新增一个密钥并复制完整内容。</li>
              <li>回到本页粘贴到左侧「API 密钥」输入框并保存即可。</li>
            </ol>
          </div>
        </div>

        <div class="grid-2" style="margin-top:8px">
          <div class="field">
            <label for="rc-chunk-size">上传分片大小（<span class="mono">chunk_size</span>）</label>
            <select id="rc-chunk-size">
              ${chunkOpts.map((opt) => `<option value="${esc(opt)}" ${opt === rc.chunk_size ? "selected" : ""}>${esc(opt)}${opt === rc.recommended_chunk_size ? "（本机推荐）" : ""}</option>`).join("")}
            </select>
          </div>
          <div class="field">
            <label for="rc-conc">同时上传线程数（<span class="mono">upload_concurrency</span>）</label>
            <select id="rc-conc">
              ${concOpts.map((opt) => `<option value="${esc(String(opt))}" ${opt === rc.upload_concurrency ? "selected" : ""}>${esc(String(opt))}${opt === rc.recommended_upload_concurrency ? "（本机推荐）" : ""}</option>`).join("")}
            </select>
          </div>
        </div>

        <div class="adv-panel is-compact" id="rc-adv-panel" data-adv-panel style="margin-top:8px">
          <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="rc-adv-panel-body">
            <span class="adv-panel-arrow" aria-hidden="true">▸</span>
            <span class="adv-panel-label">展开高级选项（<span class="mono">hash_enabled / encrypt_files / channel_id / page_size</span>）</span>
          </button>
          <div class="adv-panel-body" id="rc-adv-panel-body">
          <div class="grid-2" style="margin-top:4px">
            <div class="field">
              <label for="rc-channel-id">存储频道 ID（<span class="mono">channel_id</span>，填 0 用默认频道）</label>
              <input type="number" id="rc-channel-id" min="0" value="${esc(String(rc.channel_id || 0))}">
            </div>
            <div class="field">
              <label for="rc-page-size">分页大小（<span class="mono">page_size</span>）</label>
              <input type="number" id="rc-page-size" min="10" max="1000" value="${esc(String(rc.page_size || 200))}">
            </div>
          </div>
          <div style="display:flex;gap:18px;flex-wrap:wrap;font-size:13px">
            <label><input type="checkbox" id="rc-hash-enabled" ${rc.hash_enabled !== false ? "checked" : ""}> 开启文件完整性校验（hash_enabled，默认推荐）</label>
            <label><input type="checkbox" id="rc-encrypt-files" ${rc.encrypt_files ? "checked" : ""}> 开启分片加密（encrypt_files，按需开启）</label>
          </div>
          </div>
        </div>

        <div style="margin-top:14px;display:flex;gap:10px;flex-wrap:wrap;align-items:center">
          <button type="button" class="btn btn-primary" id="rc-save-btn">保存 Rclone 配置（0600）</button>
          <button type="button" class="btn btn-accent" id="rc-test-btn">测试网盘连通性</button>
          <span id="rc-test-out" style="font-size:13px"></span>
        </div>
      </div>

      <!-- 卡片 2：透明化本机 WebDAV 桥接 -->
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">第二步（B）：透明化本机 WebDAV 桥接（对接后续 OpenList）</h2>
            <p class="card-sub">通过本机 WebDAV 服务中转对接 OpenList，避免直接驱动兼容性问题、连接更稳定。</p>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
            <span class="badge ${wd.service_active ? "ok" : "muted"}">${wd.service_active ? "桥接运行中" : esc(wd.service_status || "未运行")}</span>
            ${wd.env_perm ? `<span class="badge ${wd.env_perm === "0600" ? "ok" : "warn"}">凭据 ${esc(wd.env_perm)}</span>` : ""}
          </div>
        </div>

        <div class="alert info" style="margin-bottom:12px">
          <strong>凭据隔离与低内存保护：</strong>账号密码独立写入 <span class="mono">${esc(wd.env_path || "/etc/rclone/webdav.env")}</span>（权限 <span class="mono">0600</span>），并已自动限制读写缓存大小，避免小内存机型发生内存溢出或占满磁盘。
        </div>

        <div class="grid-3">
          <div class="field">
            <label for="wd-addr">本机监听地址（仅限回环）</label>
            <input type="text" id="wd-addr" class="mono" value="${esc(wd.addr || "127.0.0.1:5245")}">
            <div class="field-hint">默认 <span class="mono">127.0.0.1:5245</span>，严禁暴露公网。</div>
          </div>
          <div class="field">
            <label for="wd-user">WebDAV 内部用户名</label>
            <input type="text" id="wd-user" class="mono" value="${esc(wd.username || "openlist_dav")}">
          </div>
          <div class="field">
            <label for="wd-pass">WebDAV 内部密码</label>
            <div style="display:flex;gap:6px">
              <input type="${showWebdavPass ? "text" : "password"}" id="wd-pass" class="mono" autocomplete="new-password" value="${wdPassMasked ? "" : esc(wd.password || "")}" placeholder="${wdPassMasked ? esc(`已保存（${wd.password || "****"}），留空保持不变`) : "留空保存时自动生成"}">
              <button type="button" class="btn btn-sm" id="wd-toggle-pass" title="显示或隐藏新输入密码">${showWebdavPass ? "隐藏" : "查看"}</button>
              <button type="button" class="btn btn-sm" id="wd-gen-pass" title="生成纯字母数字强密码">随机</button>
            </div>
          </div>
        </div>

        <div class="drv-subbox" style="margin-top:8px">
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:4px">实际 systemd 启动命令预览（请核对后点击保存启动）：</div>
          <div class="mono" style="font-size:12px;word-break:break-all">${esc(wd.exec_preview || "")}</div>
        </div>

        <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <button type="button" class="btn btn-primary" id="wd-save-start">核对无误，保存并启动桥接</button>
          <button type="button" class="btn btn-sm" id="wd-svc-restart">重启</button>
          <button type="button" class="btn btn-sm" id="wd-svc-stop">停止</button>
          <button type="button" class="btn btn-sm" id="wd-copy-summary">复制接入摘要（供第 3 步 OpenList）</button>
          <button type="button" class="btn btn-sm" id="wd-next-step" style="margin-left:auto">下一步：配置 OpenList →</button>
        </div>
      </div>
    `;

    bindAdvPanels(root);
    if (lastRcTest) showRcTestOut(lastRcTest);

    document.getElementById("rc-goto-store")?.addEventListener("click", () => navigate && navigate("appstore"));

    document.getElementById("rc-save-btn")?.addEventListener("click", async () => {
      const payload = {
        api_host: document.getElementById("rc-api-host")?.value.trim() || "http://127.0.0.1:8080",
        api_key: document.getElementById("rc-api-key")?.value.trim() || "",
        chunk_size: document.getElementById("rc-chunk-size")?.value || "64Mi",
        upload_concurrency: Number(document.getElementById("rc-conc")?.value) || 1,
        channel_id: Number(document.getElementById("rc-channel-id")?.value) || 0,
        page_size: Number(document.getElementById("rc-page-size")?.value) || 200,
        hash_enabled: Boolean(document.getElementById("rc-hash-enabled")?.checked),
        encrypt_files: Boolean(document.getElementById("rc-encrypt-files")?.checked),
      };
      const btn = document.getElementById("rc-save-btn");
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/rclone/save", payload);
        toast(res.message || "Rclone 配置已保存", "ok");
        await loadStatus(false);
      } catch (err) {
        toast(err.message, "danger", 5000);
        btn.disabled = false;
      }
    });

    document.getElementById("rc-test-btn")?.addEventListener("click", async () => {
      const out = document.getElementById("rc-test-out");
      if (out) out.innerHTML = `<span class="td-muted">正在执行 rclone lsd teldrive:...</span>`;
      try {
        const res = await apiPost("/api/drive/rclone/test", {});
        lastRcTest = res.result || { ok: res.ok, message: res.ok ? "连接成功" : "测试失败" };
        showRcTestOut(lastRcTest);
      } catch (err) {
        lastRcTest = { ok: false, message: err.message };
        showRcTestOut(lastRcTest);
      }
    });

    document.getElementById("wd-toggle-pass")?.addEventListener("click", () => {
      showWebdavPass = !showWebdavPass;
      const inp = document.getElementById("wd-pass");
      const btn = document.getElementById("wd-toggle-pass");
      if (inp) inp.type = showWebdavPass ? "text" : "password";
      if (btn) btn.textContent = showWebdavPass ? "隐藏" : "查看";
    });

    document.getElementById("wd-gen-pass")?.addEventListener("click", () => {
      const inp = document.getElementById("wd-pass");
      if (inp) {
        inp.value = randomAlnumPassword(24);
        inp.type = "text";
        showWebdavPass = true;
        const btn = document.getElementById("wd-toggle-pass");
        if (btn) btn.textContent = "隐藏";
        toast("已生成纯字母数字随机强密码，请记得点击保存并启动", "info", 3000);
      }
    });

    document.getElementById("wd-save-start")?.addEventListener("click", async () => {
      const payload = {
        addr: document.getElementById("wd-addr")?.value.trim() || "127.0.0.1:5245",
        username: document.getElementById("wd-user")?.value.trim() || "openlist_dav",
        password: document.getElementById("wd-pass")?.value.trim() || "",
        start: true,
      };
      const btn = document.getElementById("wd-save-start");
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/webdav/save", payload);
        toast(res.message || "WebDAV 桥接已启动", "ok", 4500);
        await loadStatus(false);
      } catch (err) {
        toast(err.message, "danger", 5500);
        btn.disabled = false;
      }
    });

    for (const act of ["restart", "stop"]) {
      document.getElementById(`wd-svc-${act}`)?.addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        try {
          await apiPost("/api/drive/webdav/service", { action: act });
          toast(`已对 WebDAV 桥接执行 ${act}`, "ok");
          loadStatus(false);
        } catch (err) {
          toast(err.message, "danger");
          btn.disabled = false;
        }
      });
    }

    document.getElementById("wd-copy-summary")?.addEventListener("click", () => {
      const addr = document.getElementById("wd-addr")?.value.trim() || wd.addr || "127.0.0.1:5245";
      const user = document.getElementById("wd-user")?.value.trim() || wd.username || "";
      const pass = document.getElementById("wd-pass")?.value.trim() || "";
      if (!pass && wdPassMasked) {
        copyText(`WebDAV 地址: http://${addr}\n用户名: ${user}`, "已复制地址与用户名（安全起见未回显旧密码，下一步挂载留空即可自动复用）");
        return;
      }
      copyText(`WebDAV 地址: http://${addr}\n用户名: ${user}\n密码: ${pass}`, "已复制 WebDAV 接入摘要");
    });
    document.getElementById("wd-next-step")?.addEventListener("click", () => setStep("openlist"));
  }

  function renderOpenListStep(root) {
    const ol = snap.openlist || {};
    const mp = ol.mount_preview || {};
    const mpPassMasked = Boolean(!mp.password || String(mp.password).includes("****"));
    const certs = snap.certificates || [];

    root.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">
              第三步：OpenList 服务配置
              <span class="badge ${ol.installed ? "ok" : "warn"}">${ol.installed ? "已安装" : "未安装"}</span>
              <span class="badge ${ol.service_active ? "ok" : ""}">${ol.service_active ? "运行中" : esc(ol.service_status || "未运行")}</span>
              <span class="badge ${ol.locked_local ? "ok" : "warn"}">${ol.locked_local ? "仅本机回环" : "未锁本机"}</span>
              ${ol.config_perm ? `<span class="badge ${ol.config_perm === "0600" ? "ok" : "warn"}">${esc(ol.config_perm)}</span>` : ""}
            </h2>
            <p class="card-sub">监听 <span class="mono">${esc(ol.listen_address || "127.0.0.1:5244")}</span> · 配置文件 <span class="mono">${esc(ol.config_path || "/opt/openlist/data/config.json")}</span></p>
          </div>
          <div class="btn-group">
            ${!ol.installed
              ? `<button type="button" class="btn btn-sm btn-primary" id="ol-goto-store">前往软件商城安装</button>`
              : `<button type="button" class="btn btn-sm btn-accent" id="ol-lock-cfg">锁定 127.0.0.1:5244</button>
                 <button type="button" class="btn btn-sm" id="ol-svc-start">启动</button>
                 <button type="button" class="btn btn-sm" id="ol-svc-restart">重启</button>
                 <button type="button" class="btn btn-sm" id="ol-svc-stop">停止</button>`}
          </div>
        </div>

        <div class="alert danger" style="margin-bottom:12px">
          <strong>重要提醒（切勿误存）：</strong>${esc(ol.temp_dir_warning || "OpenList 的 data/temp 目录每次重启都会被自动清空，严禁存放永久文件！")}
        </div>

        <div class="drv-subbox">
          <h3 style="margin:0 0 8px;font-size:14.5px">1. 一键绑定域名并首次打开网页自助初始化</h3>
          <p class="field-hint" style="margin-bottom:10px">
            复用网站管理 <strong>OpenList 反代模板</strong>（默认 <span class="mono">flush_interval -1</span> 支持大文件流式传输）。<strong>安全顺序：</strong>先绑定域名，再首次打开域名网页自助设置管理员用户名和密码（防止裸端口被他人抢先初始化）。
          </p>
          <div class="grid-3">
            <div class="field">
              <label for="ol-bind-domain">绑定域名</label>
              <input type="text" id="ol-bind-domain" placeholder="pan.example.com" value="${esc(ol.bound_domain || "")}">
            </div>
            <div class="field">
              <label for="ol-bind-cert">关联 SSL 证书（留空自动匹配）</label>
              <select id="ol-bind-cert">
                <option value="">自动匹配证书</option>
                ${certs.map((c) => `<option value="${esc(c.domain)}">${esc(c.domain)}</option>`).join("")}
              </select>
            </div>
            <div class="field" style="display:flex;align-items:flex-end;gap:8px;flex-wrap:wrap">
              <button type="button" class="btn btn-primary" id="ol-bind-btn">一键绑定域名</button>
              ${ol.bound_domain ? `<a class="btn btn-sm" href="https://${esc(ol.bound_domain)}" target="_blank" rel="noopener noreferrer">打开网页初始化 ↗</a>` : ""}
            </div>
          </div>
          ${ol.bound_domain ? `<div class="field-hint" style="margin-top:6px">当前已绑定域名：<span class="mono">https://${esc(ol.bound_domain)}</span></div>` : ""}
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">2. 透明化 WebDAV 挂载对照表单（对接第 2 步 Teldrive 2.0）</h2>
            <p class="card-sub">OpenList 内置旧版 teldrive 驱动与 Teldrive 2.x 鉴权不兼容，通过第 2 步本机 WebDAV（<span class="mono">127.0.0.1:5245</span>）对接更稳妥。</p>
          </div>
          ${ol.last_mount_path ? `<span class="badge ok">已挂载 ${esc(ol.last_mount_path)}</span>` : `<span class="badge muted">待挂载</span>`}
        </div>

        <div class="alert info" style="margin-bottom:12px">
          <strong>防踩坑已自动开启：</strong>本机 WebDAV 挂载默认勾选 <strong>Web 代理（<span class="mono">web_proxy: true</span>）</strong> 与 <strong>本地代理（<span class="mono">webdav_policy: native_proxy</span>）</strong>。否则浏览器点击下载文件时会被 302 跳转到 <span class="mono">127.0.0.1:5245</span> 导致打不开！
        </div>

        <div class="grid-2">
          <div class="field">
            <label for="ol-mount-driver">驱动类型（<span class="mono">driver</span>）</label>
            <input type="text" id="ol-mount-driver" class="mono" value="WebDav" readonly>
          </div>
          <div class="field">
            <label for="ol-mount-path">挂载路径（<span class="mono">mount_path</span>）</label>
            <div style="display:flex;gap:6px">
              <input type="text" id="ol-mount-path" class="mono" value="${esc(mp.mount_path || "/Teldrive")}">
              <button type="button" class="btn btn-sm" data-ol-copy="ol-mount-path" data-ol-label="挂载路径">复制</button>
            </div>
          </div>
          <div class="field">
            <label for="ol-mount-addr">WebDAV 地址（<span class="mono">addition.address</span>）</label>
            <div style="display:flex;gap:6px">
              <input type="text" id="ol-mount-addr" class="mono" value="${esc(mp.address || "http://127.0.0.1:5245")}">
              <button type="button" class="btn btn-sm" data-ol-copy="ol-mount-addr" data-ol-label="WebDAV 地址">复制</button>
            </div>
          </div>
          <div class="field">
            <label for="ol-mount-vendor">厂商（<span class="mono">addition.vendor</span>）</label>
            <input type="text" id="ol-mount-vendor" class="mono" value="other" readonly>
          </div>
          <div class="field">
            <label for="ol-mount-user">WebDAV 用户名（自动带入第 2 步）</label>
            <div style="display:flex;gap:6px">
              <input type="text" id="ol-mount-user" class="mono" value="${esc(mp.username || "")}">
              <button type="button" class="btn btn-sm" data-ol-copy="ol-mount-user" data-ol-label="WebDAV 用户名">复制</button>
            </div>
          </div>
          <div class="field">
            <label for="ol-mount-pass">WebDAV 密码（留空自动沿用第 2 步密码）</label>
            <div style="display:flex;gap:6px">
              <input type="${showOlDavPass ? "text" : "password"}" id="ol-mount-pass" class="mono" autocomplete="new-password" value="${mpPassMasked ? "" : esc(mp.password || "")}" placeholder="${mpPassMasked ? esc(`已自动脱敏（${mp.password || "****"}），留空自动复用第 2 步密码`) : "输入 WebDAV 密码"}">
              <button type="button" class="btn btn-sm" id="ol-toggle-dav-pass">${showOlDavPass ? "隐藏" : "查看"}</button>
              <button type="button" class="btn btn-sm" data-ol-copy="ol-mount-pass" data-ol-label="WebDAV 密码">复制</button>
            </div>
          </div>
          <div class="field">
            <label for="ol-mount-root">根文件夹路径（<span class="mono">root_folder_path</span>）</label>
            <div style="display:flex;gap:6px">
              <input type="text" id="ol-mount-root" class="mono" value="${esc(mp.root_folder_path || "/")}">
              <button type="button" class="btn btn-sm" data-ol-copy="ol-mount-root" data-ol-label="根文件夹路径">复制</button>
            </div>
          </div>
          <div class="field">
            <label for="ol-mount-policy">WebDAV 策略（<span class="mono">webdav_policy</span>）</label>
            <select id="ol-mount-policy">
              <option value="native_proxy" selected>native_proxy（本地代理，推荐）</option>
              <option value="use_proxy_url">use_proxy_url（代理地址）</option>
              <option value="302_redirect">302_redirect（仅公网 WebDAV 可用，勿选）</option>
            </select>
            <div class="field-hint">${esc(mp.webdav_policy_explain || "")}</div>
          </div>
          <div class="field">
            <label for="ol-mount-remark">备注说明（<span class="mono">remark</span>）</label>
            <input type="text" id="ol-mount-remark" value="${esc(mp.remark || "Teldrive 2.0 (Rclone WebDAV)")}">
          </div>
          <div class="field" style="display:flex;flex-direction:column;justify-content:center;gap:6px">
            <label><input type="checkbox" id="ol-mount-web-proxy" checked> 开启 Web 代理（<span class="mono">web_proxy: true</span>，必开）</label>
            <div class="field-hint">${esc(mp.web_proxy_explain || "")}</div>
          </div>
        </div>

        <div class="drv-subbox" style="margin-top:12px">
          <h3 style="margin:0 0 8px;font-size:14px">一键提交挂载到 OpenList（管理员账密仅本次内存使用，绝不保存）</h3>
          <div class="grid-3">
            <div class="field">
              <label for="ol-admin-user">OpenList 管理员用户名</label>
              <input type="text" id="ol-admin-user" autocomplete="off" placeholder="你在网页端设置的用户名">
            </div>
            <div class="field">
              <label for="ol-admin-pass">OpenList 管理员密码</label>
              <input type="password" id="ol-admin-pass" autocomplete="off" placeholder="仅本次调用 API，绝不落盘">
            </div>
            <div class="field" style="display:flex;align-items:flex-end">
              <label style="font-size:13px"><input type="checkbox" id="ol-mount-overwrite"> 覆盖更新同名挂载路径</label>
            </div>
          </div>
          <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
            <button type="button" class="btn btn-primary" id="ol-mount-btn">确认无误，一键挂载到 OpenList</button>
            <button type="button" class="btn btn-sm" id="ol-copy-all">复制全部挂载参数</button>
            <button type="button" class="btn btn-sm" id="ol-prev-step">← 返回第 2 步</button>
            <button type="button" class="btn btn-sm" id="ol-next-step" style="margin-left:auto">下一步：Aria2 离线下载 →</button>
          </div>
          <div id="ol-mount-out" class="field-hint" style="margin-top:8px"></div>
        </div>
      </div>
    `;

    document.getElementById("ol-goto-store")?.addEventListener("click", () => navigate && navigate("appstore"));
    document.getElementById("ol-prev-step")?.addEventListener("click", () => setStep("rclone"));
    document.getElementById("ol-next-step")?.addEventListener("click", () => setStep("aria2"));

    document.getElementById("ol-lock-cfg")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/openlist/lock-config", {});
        toast(res.message || "已锁定本机监听 127.0.0.1:5244", "ok");
        await loadStatus(false);
      } catch (err) {
        toast(err.message, "danger", 5000);
        btn.disabled = false;
      }
    });

    for (const act of ["start", "restart", "stop"]) {
      document.getElementById(`ol-svc-${act}`)?.addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        try {
          await apiPost("/api/drive/openlist/service", { action: act });
          toast(`已对 openlist.service 执行 ${act}`, "ok");
          loadStatus(false);
        } catch (err) {
          toast(err.message, "danger");
          btn.disabled = false;
        }
      });
    }

    document.getElementById("ol-bind-btn")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const domain = document.getElementById("ol-bind-domain")?.value.trim() || "";
      let certDomain = document.getElementById("ol-bind-cert")?.value || "";
      if (!domain) {
        toast("请填写要绑定的域名（如 pan.example.com）", "warn");
        return;
      }
      if (!certDomain) certDomain = matchCertDomain(domain, certs);
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/openlist/bind-domain", { domain, cert_domain: certDomain });
        toast(res.message || "OpenList 域名绑定成功", "ok", 5000);
        if (res.xray_hint) toast(res.xray_hint, "info", 6000);
        await loadStatus(false);
      } catch (err) {
        toast(err.message, "danger", 5500);
        btn.disabled = false;
      }
    });

    document.getElementById("ol-toggle-dav-pass")?.addEventListener("click", () => {
      showOlDavPass = !showOlDavPass;
      const inp = document.getElementById("ol-mount-pass");
      const btn = document.getElementById("ol-toggle-dav-pass");
      if (inp) inp.type = showOlDavPass ? "text" : "password";
      if (btn) btn.textContent = showOlDavPass ? "隐藏" : "查看";
    });

    container.querySelectorAll("[data-ol-copy]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.olCopy;
        const label = btn.dataset.olLabel || "参数";
        const val = document.getElementById(id)?.value ?? "";
        copyText(val, `已复制${label}`);
      });
    });

    document.getElementById("ol-copy-all")?.addEventListener("click", () => {
      const passInputVal = document.getElementById("ol-mount-pass")?.value || "";
      const passDisplay = passInputVal || (mpPassMasked ? "<留空即可自动沿用第 2 步已保存密码>" : "");
      const lines = [
        `驱动: WebDav`,
        `挂载路径: ${document.getElementById("ol-mount-path")?.value.trim() || "/Teldrive"}`,
        `Web 代理: ${document.getElementById("ol-mount-web-proxy")?.checked ? "开启 (true)" : "关闭 (false)"}`,
        `WebDAV 策略: ${document.getElementById("ol-mount-policy")?.value || "native_proxy"}`,
        `厂商: other`,
        `地址: ${document.getElementById("ol-mount-addr")?.value.trim() || "http://127.0.0.1:5245"}`,
        `用户名: ${document.getElementById("ol-mount-user")?.value.trim() || ""}`,
        `密码: ${passDisplay}`,
        `根文件夹路径: ${document.getElementById("ol-mount-root")?.value.trim() || "/"}`,
      ];
      copyText(lines.join("\n"), "已复制全部 OpenList WebDAV 挂载参数");
    });

    document.getElementById("ol-mount-btn")?.addEventListener("click", async () => {
      const payload = {
        admin_username: document.getElementById("ol-admin-user")?.value.trim() || "",
        admin_password: document.getElementById("ol-admin-pass")?.value || "",
        mount_path: document.getElementById("ol-mount-path")?.value.trim() || "/Teldrive",
        remark: document.getElementById("ol-mount-remark")?.value.trim() || "",
        address: document.getElementById("ol-mount-addr")?.value.trim() || "",
        username: document.getElementById("ol-mount-user")?.value.trim() || "",
        password: document.getElementById("ol-mount-pass")?.value || "",
        root_folder_path: document.getElementById("ol-mount-root")?.value.trim() || "/",
        web_proxy: Boolean(document.getElementById("ol-mount-web-proxy")?.checked),
        webdav_policy: document.getElementById("ol-mount-policy")?.value || "native_proxy",
        overwrite: Boolean(document.getElementById("ol-mount-overwrite")?.checked),
      };
      const btn = document.getElementById("ol-mount-btn");
      const out = document.getElementById("ol-mount-out");
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/openlist/mount-webdav", payload);
        if (out) out.innerHTML = `<span style="color:var(--ok, #3fb950)">✓ ${esc(res.message || "挂载成功")}</span>`;
        toast(res.message || "WebDAV 挂载成功", "ok", 5000);
        // 清空内存中的管理员密码输入
        const pwInp = document.getElementById("ol-admin-pass");
        if (pwInp) pwInp.value = "";
        await loadStatus(false);
      } catch (err) {
        if (out) out.innerHTML = `<span style="color:var(--danger, #f85149)">✗ ${esc(err.message)}</span>`;
        toast(err.message, "danger", 5500);
        btn.disabled = false;
      }
    });
  }

  function renderAria2Step(root) {
    const ar = snap.aria2 || {};
    const disk = ar.disk || {};
    const diskLow = Boolean(disk.disk_low);

    root.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">
              第四步：Aria2 离线下载
              <span class="badge ${ar.installed ? "ok" : "warn"}">${ar.installed ? "已安装" : "未安装"}</span>
              <span class="badge ${ar.service_active ? "ok" : ""}">${ar.service_active ? "运行中" : esc(ar.service_status || "未运行")}</span>
              <span class="badge ${ar.session_exists ? "ok" : "warn"}">${ar.session_exists ? "session 就绪" : "待建 session"}</span>
              ${ar.config_perm ? `<span class="badge ${ar.config_perm === "0600" ? "ok" : "warn"}">${esc(ar.config_perm)}</span>` : ""}
            </h2>
            <p class="card-sub">RPC：<span class="mono">${esc(ar.rpc_uri || "http://127.0.0.1:6800/jsonrpc")}</span> · 低配防卡盘参数已默认套用。</p>
          </div>
          <div class="btn-group">
            ${!ar.installed
              ? `<button type="button" class="btn btn-sm btn-primary" id="ar-goto-store">前往软件商城安装</button>`
              : `<button type="button" class="btn btn-sm" id="ar-svc-start">启动</button>
                 <button type="button" class="btn btn-sm" id="ar-svc-restart">重启</button>
                 <button type="button" class="btn btn-sm" id="ar-svc-stop">停止</button>`}
          </div>
        </div>

        <div class="alert ${diskLow ? "danger" : "ok"}" style="margin-bottom:14px">
          <strong>硬盘防爆预检：</strong>${esc(disk.message || "正在读取分区空间...")}
          ${diskLow ? `<div style="margin-top:4px;font-size:12.5px">面板已拦截「同步到 OpenList」离线下载操作；「测试 RPC 连通性」仍允许用于排障。请清理缓存或调大空间后再继续。</div>` : ""}
        </div>

        <h3 style="margin:6px 0 10px;font-size:14.5px">1. 低配机基础配置（修改密钥/目录绝不丢失已保存的 BT Tracker）</h3>
        <div class="grid-2">
          <div class="field">
            <label for="ar-dl-dir">离线下载缓存目录（<span class="mono">dir</span>）</label>
            <input type="text" id="ar-dl-dir" class="mono" value="${esc(ar.download_dir || "/opt/openlist/data/temp/aria2")}">
            <div class="field-hint">切勿将永久文件存入 <span class="mono">data/temp</span>（OpenList 重启会清空）。</div>
          </div>
          <div class="field">
            <label for="ar-min-free-gb">硬盘防爆安全阈值（GB）</label>
            <input type="number" id="ar-min-free-gb" min="1" max="100" value="${esc(String(ar.min_free_gb || 3))}">
            <div class="field-hint">默认 3 GB；可用空间低于此值时标红告警并拦截同步离线下载。</div>
          </div>
          <div class="field">
            <label for="ar-rpc-port">本机 RPC 端口（<span class="mono">rpc-listen-port</span>）</label>
            <input type="number" id="ar-rpc-port" min="1" max="65535" value="${esc(String(ar.rpc_port || 6800))}">
          </div>
          <div class="field">
            <label for="ar-rpc-secret">RPC 密钥（<span class="mono">rpc-secret</span>）</label>
            <input type="password" id="ar-rpc-secret" class="mono" placeholder="${ar.has_rpc_secret ? esc("已保存：" + ar.masked_rpc_secret + "（留空保持不变）") : "留空则自动生成 28 位强随机密钥"}" value="">
            <label style="font-size:12.5px;margin-top:4px;display:inline-flex;gap:6px;align-items:center">
              <input type="checkbox" id="ar-regen-secret"> 重新生成随机强密钥（同时保留 BT Tracker）
            </label>
          </div>
        </div>

        <div class="adv-panel is-compact" id="ar-adv-panel" data-adv-panel style="margin-top:8px">
          <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false" aria-controls="ar-adv-panel-body">
            <span class="adv-panel-arrow" aria-hidden="true">▸</span>
            <span class="adv-panel-label">展开查看/微调低内存参数（默认已针对 1C1G 优化）</span>
          </button>
          <div class="adv-panel-body" id="ar-adv-panel-body">
          <div class="grid-2" style="margin-top:2px">
            <div class="field">
              <label for="ar-disk-cache">磁盘缓存（<span class="mono">disk-cache</span>）</label>
              <select id="ar-disk-cache">
                ${["8M", "16M", "32M", "64M"].map((v) => `<option value="${v}" ${(ar.disk_cache || "16M") === v ? "selected" : ""}>${v}${(v === "16M") ? "（低配推荐）" : ""}</option>`).join("")}
              </select>
            </div>
            <div class="field">
              <label for="ar-max-conc">最大并发任务数（<span class="mono">max-concurrent-downloads</span>）</label>
              <select id="ar-max-conc">
                ${[1, 2, 3, 4].map((v) => `<option value="${v}" ${(Number(ar.max_concurrent_downloads) || 2) === v ? "selected" : ""}>${v}${(v === 2) ? "（推荐）" : ""}</option>`).join("")}
              </select>
            </div>
          </div>
          <div class="field-hint">已硬锁定安全参数：<span class="mono">rpc-listen-all=false</span>、<span class="mono">rpc-allow-origin-all=false</span>、<span class="mono">file-allocation=none</span>、<span class="mono">seed-ratio=0.1</span>、<span class="mono">seed-time=0</span>（防无限做种挂起）。</div>
          </div>
        </div>

        <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <button type="button" class="btn btn-primary" id="ar-save-btn">保存并应用 Aria2 配置（0600）</button>
          <button type="button" class="btn btn-sm" id="ar-test-rpc-btn">测试 Aria2 RPC 连通性</button>
        </div>
        <div id="ar-rpc-out" class="field-hint" style="margin-top:8px"></div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <div class="card-head">
          <div>
            <h2 class="card-title">2. 同步到 OpenList 离线下载（设置 → 其他 → 离线下载 Aria2）</h2>
            <p class="card-sub">切勿与 OpenList 前台右下角的“浏览器端 Aria2”设置混淆。</p>
          </div>
          ${ar.openlist_synced_at ? `<span class="badge ok">已同步</span>` : `<span class="badge muted">待同步</span>`}
        </div>

        <div class="alert info" style="margin-bottom:12px">
          ${esc(ar.relay_policy_tip || "离线文件成功上传 Teldrive 后自动清理本地缓存；上传失败保留本地文件待手动重试。")}
        </div>

        <div style="margin-bottom:12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center">
          <span class="mono" style="font-size:13px">URI: ${esc(ar.rpc_uri || "http://127.0.0.1:6800/jsonrpc")}</span>
          <button type="button" class="btn btn-sm" id="ar-copy-uri">复制 URI</button>
          <button type="button" class="btn btn-sm" id="ar-reveal-secret">查看并复制 RPC 密钥</button>
        </div>
        ${aria2SecretCache ? `
          <div class="drv-subbox" style="margin-bottom:12px">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
              <span class="mono" style="font-size:12.5px;word-break:break-all">rpc-secret: ${esc(aria2SecretCache.rpc_secret)}</span>
              <button type="button" class="btn btn-sm" id="ar-copy-secret-now">复制密钥</button>
            </div>
          </div>
        ` : ""}

        <div class="grid-3">
          <div class="field">
            <label for="ar-ol-user">OpenList 管理员用户名</label>
            <input type="text" id="ar-ol-user" autocomplete="off" placeholder="网页端设置的用户名">
          </div>
          <div class="field">
            <label for="ar-ol-pass">OpenList 管理员密码</label>
            <input type="password" id="ar-ol-pass" autocomplete="off" placeholder="仅本次调用 API，绝不落盘">
          </div>
          <div class="field" style="display:flex;align-items:flex-end">
            <button type="button" class="btn btn-primary btn-block" id="ar-sync-ol-btn" ${diskLow ? "disabled title='磁盘空间低于安全阈值，已拦截'" : ""}>${diskLow ? "空间不足已拦截" : "一键同步到 OpenList"}</button>
          </div>
        </div>
        ${ar.openlist_synced_at ? `<div class="field-hint" style="margin-top:6px">上次同步时间：<span class="mono">${esc(ar.openlist_synced_at)}</span></div>` : ""}
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">3. 一键更新 BT Tracker（校验 SHA-256 + 绝不静默切源 + 自动回滚）</h2>
            <p class="card-sub">按全局首选下载源拉取 <span class="mono">aria2-trackers.md</span> 与 <span class="mono">lists-sha256.txt</span>，失败会弹窗征求同意后才临时切源重试。</p>
          </div>
          <span class="badge ${ar.tracker_count > 0 ? "ok" : "muted"}">当前 ${esc(String(ar.tracker_count || 0))} 条</span>
        </div>

        <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px">
          <button type="button" class="btn btn-primary" id="ar-update-trackers-btn">立即更新 BT Tracker</button>
          ${ar.tracker_source ? `<span class="field-hint">上次源：<span class="mono">${esc(ar.tracker_source)}</span> ｜ 更新于：<span class="mono">${esc(ar.tracker_updated_at || "")}</span> ｜ SHA-256: <span class="mono">${esc((ar.tracker_sha256 || "").slice(0, 12))}...</span></span>` : `<span class="field-hint">尚未拉取过 Tracker 列表</span>`}
        </div>

        ${ar.tracker_preview ? `
          <div class="drv-subbox">
            <pre class="mono" style="margin:0;font-size:12px;white-space:pre-wrap;word-break:break-all">${esc(ar.tracker_preview)}</pre>
          </div>
        ` : ""}

        <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn btn-sm" id="ar-prev-step">← 返回第 3 步</button>
        </div>
      </div>
    `;

    bindAdvPanels(root);
    if (lastAria2Test) showAria2TestOut(lastAria2Test);

    document.getElementById("ar-goto-store")?.addEventListener("click", () => navigate && navigate("appstore"));
    document.getElementById("ar-prev-step")?.addEventListener("click", () => setStep("openlist"));

    for (const act of ["start", "restart", "stop"]) {
      document.getElementById(`ar-svc-${act}`)?.addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        try {
          await apiPost("/api/drive/aria2/service", { action: act });
          toast(`已对 aria2.service 执行 ${act}`, "ok");
          loadStatus(false);
        } catch (err) {
          toast(err.message, "danger");
          btn.disabled = false;
        }
      });
    }

    document.getElementById("ar-save-btn")?.addEventListener("click", async () => {
      const payload = {
        download_dir: document.getElementById("ar-dl-dir")?.value.trim() || "/opt/openlist/data/temp/aria2",
        min_free_gb: Number(document.getElementById("ar-min-free-gb")?.value) || 3,
        rpc_port: Number(document.getElementById("ar-rpc-port")?.value) || 6800,
        rpc_secret: document.getElementById("ar-rpc-secret")?.value.trim() || "",
        regenerate_secret: Boolean(document.getElementById("ar-regen-secret")?.checked),
        disk_cache: document.getElementById("ar-disk-cache")?.value || "16M",
        max_concurrent_downloads: Number(document.getElementById("ar-max-conc")?.value) || 2,
        start_service: true,
      };
      const btn = document.getElementById("ar-save-btn");
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/aria2/save", payload);
        aria2SecretCache = null;
        toast(res.message || "Aria2 配置已保存", "ok", 4500);
        await loadStatus(false);
      } catch (err) {
        toast(err.message, "danger", 5500);
        btn.disabled = false;
      }
    });

    document.getElementById("ar-test-rpc-btn")?.addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const out = document.getElementById("ar-rpc-out");
      if (out) out.innerHTML = `<span class="td-muted">正在调用 aria2.getVersion...</span>`;
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/aria2/test-rpc", {});
        lastAria2Test = res.result || { ok: res.ok, message: res.ok ? "连通正常" : "检测失败" };
        showAria2TestOut(lastAria2Test);
      } catch (err) {
        lastAria2Test = { ok: false, message: err.message };
        showAria2TestOut(lastAria2Test);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("ar-copy-uri")?.addEventListener("click", () => {
      copyText(ar.rpc_uri || "http://127.0.0.1:6800/jsonrpc", "已复制 Aria2 RPC URI");
    });

    document.getElementById("ar-reveal-secret")?.addEventListener("click", async () => {
      const ok = await confirmDialog({
        title: "查看 Aria2 RPC 密钥",
        message: "确认临时显示本机 Aria2 RPC 密钥吗？仅用于核对或手动复制到 OpenList 后台。",
        confirmLabel: "确认显示",
      });
      if (!ok) return;
      try {
        const res = await apiPost("/api/drive/aria2/reveal-secret", { confirm: true });
        aria2SecretCache = res.secret || null;
        renderStep();
      } catch (err) {
        toast(err.message, "danger");
      }
    });

    document.getElementById("ar-copy-secret-now")?.addEventListener("click", () => {
      if (aria2SecretCache?.rpc_secret) copyText(aria2SecretCache.rpc_secret, "已复制 Aria2 RPC 密钥");
    });

    document.getElementById("ar-sync-ol-btn")?.addEventListener("click", async () => {
      const payload = {
        admin_username: document.getElementById("ar-ol-user")?.value.trim() || "",
        admin_password: document.getElementById("ar-ol-pass")?.value || "",
      };
      const btn = document.getElementById("ar-sync-ol-btn");
      btn.disabled = true;
      try {
        const res = await apiPost("/api/drive/aria2/sync-openlist", payload);
        toast(res.message || "已同步至 OpenList", "ok", 5000);
        const pwInp = document.getElementById("ar-ol-pass");
        if (pwInp) pwInp.value = "";
        await loadStatus(false);
      } catch (err) {
        toast(err.message, "danger", 5500);
        btn.disabled = false;
      }
    });

    document.getElementById("ar-update-trackers-btn")?.addEventListener("click", () => updateAria2Trackers(""));
  }

  async function updateAria2Trackers(sourceOverride) {
    const btn = document.getElementById("ar-update-trackers-btn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "正在拉取校验...";
    }
    try {
      const payload = sourceOverride ? { source: sourceOverride } : {};
      const res = await apiPost("/api/drive/aria2/update-trackers", payload);
      toast(res.message || "BT Tracker 更新成功", "ok", 5000);
      await loadStatus(false);
    } catch (err) {
      const d = err.data || {};
      if (d.code === "SOURCE_UNREACHABLE" && d.suggested_fallback) {
        const fallback = d.suggested_fallback;
        const confirmed = await confirmDialog({
          title: "首选下载源请求失败",
          message: `从【${sourceLabel(d.failed_source)}】拉取失败：${err.message}\n\n面板不会静默切源。是否临时改用【${sourceLabel(fallback)}】重试本次 Tracker 更新？（不会修改全局首选源设置）`,
          confirmLabel: `临时改用 ${sourceLabel(fallback)} 重试`,
        });
        if (confirmed && !disposed) {
          await updateAria2Trackers(fallback);
          return;
        }
      } else {
        toast(`更新 BT Tracker 失败：${err.message}`, "danger", 5500);
      }
      if (btn && !disposed) {
        btn.disabled = false;
        btn.textContent = "立即更新 BT Tracker";
      }
    }
  }

  function showAria2TestOut(res) {
    const out = document.getElementById("ar-rpc-out");
    if (!out || !res) return;
    let html = res.ok
      ? `<span style="color:var(--ok, #3fb950)">✓ ${esc(res.message || "RPC 连通正常")}</span>`
      : `<span style="color:var(--danger, #f85149)">✗ ${esc(res.message || "检测失败")}</span>`;
    if (res.disk_low && res.disk_warning) {
      html += `<div style="color:var(--danger, #f85149);margin-top:4px;font-weight:600">[磁盘告警] ${esc(res.disk_warning)}</div>`;
    }
    out.innerHTML = html;
  }

  function showRcTestOut(res) {
    const out = document.getElementById("rc-test-out");
    if (!out || !res) return;
    out.innerHTML = res.ok
      ? `<span style="color:var(--ok, #3fb950)">✓ ${esc(res.message || "连接成功")}</span>`
      : `<span style="color:var(--danger, #f85149)">✗ ${esc(res.message || "连接失败")}</span>`;
  }

  loadStatus(false);

  return () => {
    disposed = true;
  };
}
