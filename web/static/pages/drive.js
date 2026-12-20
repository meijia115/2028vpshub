import { apiGet, apiPost } from "../api.js";
import { confirmDialog, copyText, esc, openModal, toast } from "../ui.js";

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

export function renderDrivePage(container, { navigate } = {}) {
  let disposed = false;
  let snap = null;
  let activeStep = "teldrive";
  let lastDbTest = null;
  let lastRcTest = null;
  let revealCache = null; // 仅二次确认查看后暂存在内存，刷新即清
  let showWebdavPass = false;

  try {
    const saved = window.sessionStorage.getItem("vpshub_drive_step") || "";
    if (["teldrive", "rclone", "openlist", "aria2"].includes(saved)) {
      activeStep = saved;
    }
  } catch {
    // ignore storage errors
  }

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>网盘与离线下载向导</h1>
        <p class="page-desc">四步打通 Telegram 无限网盘底座：第 1 步 Teldrive 2.0.17 与第 2 步 专版 Rclone v1.76.1 + 透明 WebDAV 桥接已开放；第 3–4 步将于 M4.2 开放。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="drv-refresh">↻ 刷新状态</button>
      </div>
    </div>

    <div class="px-tabs drv-tabs" role="tablist" aria-label="网盘四步向导">
      <button type="button" class="px-tab ${activeStep === "teldrive" ? "active" : ""}" role="tab" data-drv-step="teldrive">
        <span class="drv-step-num">1</span> Teldrive 2.0
      </button>
      <button type="button" class="px-tab ${activeStep === "rclone" ? "active" : ""}" role="tab" data-drv-step="rclone">
        <span class="drv-step-num">2</span> 专版 Rclone 与 WebDAV
      </button>
      <button type="button" class="px-tab drv-tab-pending ${activeStep === "openlist" ? "active" : ""}" role="tab" data-drv-step="openlist">
        <span class="drv-step-num">3</span> OpenList 聚合 <span class="badge warn" style="margin-left:4px">M4.2</span>
      </button>
      <button type="button" class="px-tab drv-tab-pending ${activeStep === "aria2" ? "active" : ""}" role="tab" data-drv-step="aria2">
        <span class="drv-step-num">4</span> Aria2 离线下载 <span class="badge warn" style="margin-left:4px">M4.2</span>
      </button>
    </div>

    <div id="drv-root">
      <div class="card"><span class="td-muted">正在检测 Teldrive 2.0.17、专版 Rclone v1.76.1 与宿主机内存状态...</span></div>
    </div>
  `;

  function setStep(step) {
    activeStep = step;
    try {
      window.sessionStorage.setItem("vpshub_drive_step", step);
    } catch {
      // ignore
    }
    container.querySelectorAll("[data-drv-step]").forEach((btn) => {
      const act = btn.dataset.drvStep === step;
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
      renderPendingStep(root, "第三步：OpenList 统一聚合入口（v4.2.10 musl 静态版）", "待 M4.2 阶段开放。届时将提供一键安装/绑定域名、首次网页自助初始化引导，以及透明化的 WebDAV 存储挂载对照表单（直接对接本向导第 2 步的 127.0.0.1:5245 桥接地址）。");
    } else {
      renderPendingStep(root, "第四步：Aria2 离线下载与硬盘防爆闭环（1.37.0 静态版）", "待 M4.2 阶段开放。届时将支持预建 aria2.session、生成随机 RPC 密钥、1C1G 低内存参数、剩余磁盘安全阈值保护以及按首选源一键更新 BT Tracker。");
    }
  }

  function renderPendingStep(root, title, desc) {
    root.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">${esc(title)}</h2>
            <p class="card-sub">${esc(desc)}</p>
          </div>
          <span class="badge warn">待 M4.2 开放</span>
        </div>
        <div class="alert info">
          为确保每一步都经过真机测试且零假按钮，本步骤功能将在下一个里程碑（<strong>M4.2</strong>）开放。你现在可以先完成 <strong>第 1 步 Teldrive 2.0</strong> 与 <strong>第 2 步 专版 Rclone 与 WebDAV</strong>。
        </div>
        <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="btn btn-sm" id="drv-back-step2">返回第 2 步</button>
          <button type="button" class="btn btn-sm" id="drv-goto-store">去软件商城查看已安装组件</button>
        </div>
      </div>
    `;
    document.getElementById("drv-back-step2")?.addEventListener("click", () => setStep("rclone"));
    document.getElementById("drv-goto-store")?.addEventListener("click", () => navigate && navigate("appstore"));
  }

  function renderTeldriveStep(root) {
    const td = snap.teldrive || {};
    const pgPre = td.pg_precheck || {};
    const host = snap.host || {};
    const pgPreWarn = pgPre.status === "warn" || pgPre.status === "block";
    const allowedText = Array.isArray(td.allowed_users) ? td.allowed_users.join(", ") : "";
    const proxiesText = Array.isArray(td.trusted_proxies) ? td.trusted_proxies.join(", ") : "127.0.0.1/32";

    root.innerHTML = `
      <div class="card" style="margin-bottom:16px">
        <div class="card-head">
          <div>
            <h2 class="card-title">第一步：配置 Teldrive 2.0（固定 2.0.17）</h2>
            <p class="card-sub">严格对齐 2.0.17 官方 <span class="mono">config.toml</span> 结构（<span class="mono">[http]/[database]/[telegram]/[encryption]/[security]/[uploads]/[cache.memory]/[logging]</span>），绝不写入废弃的 1.x 旧段。</p>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
            <span class="badge ${td.installed ? "ok" : "warn"}">${td.installed ? "已安装" : "未安装"}</span>
            <span class="badge ${td.service_active ? "ok" : "muted"}">${td.service_active ? "运行中" : esc(td.service_status || "未运行")}</span>
            ${td.healthy ? `<span class="badge ok">健康</span>` : ""}
            ${td.config_perm ? `<span class="badge ${td.config_perm === "0600" ? "ok" : "warn"}">权限 ${esc(td.config_perm)}</span>` : ""}
          </div>
        </div>

        ${!td.installed ? `
          <div class="alert warn" style="margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
            <span>尚未检测到 <span class="mono">${esc(td.binary_path || "/usr/local/bin/teldrive")}</span>，请先前往软件商城安装固定版 <strong>Teldrive 2.0（2.0.17）</strong>。</span>
            <button type="button" class="btn btn-sm btn-primary" id="td-goto-store">前往软件商城安装</button>
          </div>
        ` : `
          <div class="alert ${td.healthy ? "ok" : td.service_active ? "warn" : "info"}" style="margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
            <span><strong>运行诊断：</strong>${esc(td.health_message || "尚未启动")}</span>
            <div style="display:flex;gap:6px;flex-wrap:wrap">
              <button type="button" class="btn btn-sm" id="td-svc-start">启动</button>
              <button type="button" class="btn btn-sm" id="td-svc-restart">重启</button>
              <button type="button" class="btn btn-sm" id="td-svc-stop">停止</button>
            </div>
          </div>
        `}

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

        <details class="drv-details" ${td.using_default_tg ? "" : "open"}>
          <summary>展开查看/更换 Telegram 凭证与速率高级参数 ${td.using_default_tg ? '<span class="badge">当前使用通用默认</span>' : '<span class="badge ok">已使用专属凭证</span>'}</summary>
          <div class="grid-2" style="margin-top:12px">
            <div class="field">
              <label for="td-tg-id">app-id</label>
              <input type="number" id="td-tg-id" value="${esc(String(td.tg_app_id || 2496))}">
            </div>
            <div class="field">
              <label for="td-tg-hash">app-hash</label>
              <input type="text" id="td-tg-hash" class="mono" value="${esc(td.tg_app_hash || "8da85b0d5bfe62527e5b244c209159c3")}">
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
        </details>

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
        <details class="drv-details" style="margin-top:12px">
          <summary>安全密钥（<span class="mono">[security] signing-key / data-key</span>，保存默认保留不覆盖）</summary>
          <div class="alert danger" style="margin-top:10px">
            <strong>重要提醒：</strong><span class="mono">data-key</span> 用于加密数据库中的 Telegram 登录态。<strong>一旦丢失或强行更换，原数据库中已保存的 Telegram 会话将无法解密！</strong>后续修改表单保存时系统会自动保留原有密钥。
          </div>
          <div class="grid-2" style="margin-top:10px">
            <div class="field">
              <label>signing-key（≥ 32 位）</label>
              <div class="mono" style="padding:7px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg)">${esc(revealCache?.signing_key || (td.has_signing_key ? td.masked_signing_key : "保存时自动生成 64 位强随机密钥"))}</div>
            </div>
            <div class="field">
              <label>data-key（数据加密主密钥）</label>
              <div class="mono" style="padding:7px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg)">${esc(revealCache?.data_key || (td.has_data_key ? td.masked_data_key : "保存时自动生成 64 位强随机密钥"))}</div>
            </div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px;align-items:center">
            <button type="button" class="btn btn-sm" id="td-reveal-keys" ${td.has_signing_key ? "" : "disabled"}>查看完整密钥（供备份抄录）</button>
            ${revealCache ? `<button type="button" class="btn btn-sm" id="td-copy-keys">复制密钥与连接串</button>` : ""}
            <label style="font-size:12.5px;color:var(--danger, #f85149);margin-left:auto"><input type="checkbox" id="td-rotate-keys"> 强制轮换密钥（慎勾！）</label>
          </div>
        </details>

        <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;align-items:center">
          <button type="button" class="btn btn-primary" id="td-save-btn">保存 Teldrive 配置并重启检测</button>
          <button type="button" class="btn btn-accent" id="td-bind-domain-btn">一键绑定域名（反代模板）</button>
          ${td.bound_domain ? `<a class="btn btn-sm" href="https://${esc(td.bound_domain)}" target="_blank" rel="noopener">打开 https://${esc(td.bound_domain)} ↗</a>` : ""}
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
      document.getElementById(`td-svc-${act}`)?.addEventListener("click", async () => {
        try {
          await apiPost("/api/drive/teldrive/service", { action: act });
          toast(`已对 Teldrive 执行 ${act}`, "ok");
          loadStatus(false);
        } catch (err) {
          toast(err.message, "danger");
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
    document.getElementById("td-test-db")?.addEventListener("click", async () => {
      const dsn = document.getElementById("td-db-url")?.value.trim() || "";
      const schema = document.getElementById("td-db-schema")?.value.trim() || "teldrive";
      const outEl = document.getElementById("td-db-test-out");
      if (outEl) outEl.innerHTML = `<span class="td-muted">正在连接测试（超时 10s）...</span>`;
      try {
        const res = await apiPost("/api/drive/teldrive/test-db", { db_url: dsn, db_schema: schema });
        lastDbTest = res.result || { ok: res.ok, message: res.ok ? "连接成功" : "连接失败" };
        showDbTestOut(lastDbTest);
      } catch (err) {
        lastDbTest = { ok: false, message: err.message };
        showDbTestOut(lastDbTest);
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
            <label for="td-bind-cert">关联 SSL 证书</label>
            <select id="td-bind-cert">${certOpts}</select>
            <div class="field-hint">支持泛域名证书自动匹配（如 <span class="mono">*.example.com</span>）。</div>
          </div>
        `}
      `,
      footerButtons: certsList.length === 0
        ? [
            { label: "关闭" },
            { label: "前往 SSL 证书签发", className: "btn-primary", onClick: (close) => { close(); navigate && navigate("certs"); } },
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
    const chunkOpts = Array.isArray(rc.chunk_size_options) ? rc.chunk_size_options : ["64Mi", "128Mi"];
    const concOpts = Array.isArray(rc.concurrency_options) ? rc.concurrency_options : [1, 2];

    root.innerHTML = `
      <!-- 卡片 1：专版 Rclone v1.76.1 -->
      <div class="card" style="margin-bottom:16px">
        <div class="card-head">
          <div>
            <h2 class="card-title">第二步（A）：配置专版 Rclone（固定 v1.76.1）</h2>
            <p class="card-sub">严格使用 <span class="mono">tgdrive/rclone v1.76.1</span> 新版 <span class="mono">api_key</span> 字段（绝不使用已废弃的 <span class="mono">access_token</span>）。</p>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
            <span class="badge ${rc.installed ? "ok" : "warn"}">${rc.installed ? "已安装" : "未安装"}</span>
            ${rc.config_perm ? `<span class="badge ${rc.config_perm === "0600" ? "ok" : "warn"}">权限 ${esc(rc.config_perm)}</span>` : ""}
          </div>
        </div>

        ${!rc.installed ? `
          <div class="alert warn" style="margin-bottom:14px;display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
            <span>尚未检测到 <span class="mono">${esc(rc.binary_path || "/usr/local/bin/rclone")}</span>，请先前往软件商城安装固定版 <strong>专版 Rclone v1.76.1</strong>。</span>
            <button type="button" class="btn btn-sm btn-primary" id="rc-goto-store">前往软件商城安装</button>
          </div>
        ` : ""}

        <div class="alert ${rc.is_low_mem ? "warn" : "info"}" style="margin-bottom:14px">
          <strong>内存保护建议：</strong>${esc(rc.memory_tip || "")}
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
              <div class="field-hint">${rc.has_api_key ? "已加密脱敏回显，留空保存会继续保留原密钥。" : "注意：新版 v1.76.1 必须填 api_key，非旧版 access_token。"}</div>
            </div>
          </div>
          <div class="drv-subbox">
            <div style="font-weight:600;margin-bottom:6px">3 步复制 API Key（大白话指引）</div>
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

        <details class="drv-details" style="margin-top:8px">
          <summary>展开高级选项（<span class="mono">hash_enabled / encrypt_files / channel_id / page_size</span>）</summary>
          <div class="grid-2" style="margin-top:12px">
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
        </details>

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
            <p class="card-sub">OpenList v4.2.10 自带的旧版 Teldrive 驱动与 Teldrive 2.0 鉴权不兼容，通过本机 WebDAV 服务中转最稳妥、不掉线。</p>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
            <span class="badge ${wd.service_active ? "ok" : "muted"}">${wd.service_active ? "桥接运行中" : esc(wd.service_status || "未运行")}</span>
            ${wd.env_perm ? `<span class="badge ${wd.env_perm === "0600" ? "ok" : "warn"}">凭据 ${esc(wd.env_perm)}</span>` : ""}
          </div>
        </div>

        <div class="alert info" style="margin-bottom:12px">
          <strong>凭据隔离与 1C1G 保护：</strong>账号密码独立写入 <span class="mono">${esc(wd.env_path || "/etc/rclone/webdav.env")}</span>（权限 <span class="mono">0600</span>），自动密码仅含字母与数字；启动参数固定附带 <span class="mono">--buffer-size 16M</span>（不启用 <span class="mono">--vfs-cache-mode full</span>），设置 <span class="mono">OOMScoreAdjust=${esc(String(wd.oom_score ?? -200))}</span>，避免小内存机爆内存或占满磁盘。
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
            <label for="wd-pass">WebDAV 内部密码（可核对/修改）</label>
            <div style="display:flex;gap:6px">
              <input type="${showWebdavPass ? "text" : "password"}" id="wd-pass" class="mono" value="${esc(wd.password || "")}">
              <button type="button" class="btn btn-sm" id="wd-toggle-pass" title="显示或隐藏">${showWebdavPass ? "隐藏" : "查看"}</button>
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
          <button type="button" class="btn btn-sm" id="wd-copy-summary">复制接入摘要（供 M4.2 OpenList）</button>
        </div>
      </div>
    `;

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
      document.getElementById(`wd-svc-${act}`)?.addEventListener("click", async () => {
        try {
          await apiPost("/api/drive/webdav/service", { action: act });
          toast(`已对 WebDAV 桥接执行 ${act}`, "ok");
          loadStatus(false);
        } catch (err) {
          toast(err.message, "danger");
        }
      });
    }

    document.getElementById("wd-copy-summary")?.addEventListener("click", () => {
      const addr = document.getElementById("wd-addr")?.value.trim() || wd.addr || "127.0.0.1:5245";
      const user = document.getElementById("wd-user")?.value.trim() || wd.username || "";
      const pass = document.getElementById("wd-pass")?.value.trim() || wd.password || "";
      copyText(`WebDAV 地址: http://${addr}\n用户名: ${user}\n密码: ${pass}`, "已复制 WebDAV 接入摘要");
    });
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
