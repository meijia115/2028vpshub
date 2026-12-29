import { apiDelete, apiGet, apiPost, apiPut } from "../api.js";
import { bindAdvPanels, closeModal, confirmDialog, copyText, esc, formatBytes, formatTime, openModal, svgIcon, toast } from "../ui.js";

const WEEKDAYS = [
  { v: 1, label: "周一" },
  { v: 2, label: "周二" },
  { v: 3, label: "周三" },
  { v: 4, label: "周四" },
  { v: 5, label: "周五" },
  { v: 6, label: "周六" },
  { v: 0, label: "周日" },
];

const ACTION_OPTIONS = [
  { value: "goto", label: "goto（打开网页）" },
  { value: "wait", label: "wait（等待元素/文本）" },
  { value: "fill", label: "fill（填写输入框）" },
  { value: "click", label: "click（点击按钮/链接）" },
  { value: "solve_captcha", label: "solve_captcha（求解验证码）" },
  { value: "assert", label: "assert（断言结果）" },
  { value: "scroll", label: "scroll（轻度浏览滚动）" },
  { value: "sleep", label: "sleep（短暂停留）" },
];

const PLATFORM_INFO = {
  alwaysdata: {
    label: "Alwaysdata 配置",
    defaultName: "Alwaysdata 免费主机保活",
    defaultMode: "interval_days",
    defaultInterval: 15,
    tipTitle: "Alwaysdata 官方保活周期提醒",
    tipBody: "Alwaysdata 免费账号需定期登录后台控制台以保持活跃（官方通常要求 1–3 个月内至少登录一次）。建议设置「每 15–30 天」执行一次，登录后随机停留 60–600 秒模拟真人浏览。",
    loginHint: "默认检测 admin.alwaysdata.com 登录态，仅在过期时填密登录（省额度、降低风控）。",
  },
  x10hosting: {
    label: "x10hosting 配置",
    defaultName: "x10hosting 免费主机保活",
    defaultMode: "interval_days",
    defaultInterval: 7,
    tipTitle: "x10hosting 官方保活周期提醒",
    tipBody: "x10hosting 免费空间要求每 30 天登录一次控制面板，否则账号可能被暂停或回收。建议设置「每 7–15 天」执行一次；如遇到 Turnstile / reCAPTCHA 可在右上角配置 2Captcha。",
    loginHint: "默认检测 x10hosting.com/panel 登录态，并校验不含 /login 且存在控制台特征元素。",
  },
};

const PLUGIN_EXAMPLE = JSON.stringify(
  {
    id: "myhost",
    name: "示例免费主机",
    description: "热插拔声明式模板示例（严禁任何脚本命令）",
    check_url: "https://example.com/dashboard",
    start_url: "https://example.com/login",
    recommended_locale: "en-US",
    recommended_timezone: "UTC",
    fields: [
      { key: "username", label: "登录邮箱", placeholder: "you@example.com", required: true },
      { key: "password", label: "登录密码", secret: true, required: true },
    ],
    logged_in_assert: { action: "assert", url_contains: "/dashboard", not_text: "Sign in" },
    browse_steps: [
      { action: "scroll", note: "模拟轻度浏览" },
      { action: "sleep", seconds: 3, note: "短暂停留" },
    ],
    login_steps: [
      { action: "goto", url: "https://example.com/login" },
      { action: "fill", selector: "input[type='email']", value: "{{username}}" },
      { action: "fill", selector: "input[type='password']", value: "{{password}}" },
      { action: "solve_captcha", captcha_type: "turnstile", optional: true },
      { action: "click", selector: "button[type='submit']" },
      { action: "wait", url_contains: "/dashboard", timeout_sec: 20 },
    ],
  },
  null,
  2
);

function runStatusLabel(status) {
  if (status === "ok") return "成功";
  if (status === "failed") return "失败";
  if (status === "skipped") return "顺延/跳过";
  return status || "未知";
}

function dwellRange(t) {
  const min = Number(t?.dwell_min_sec || 60);
  const max = Number(t?.dwell_max_sec || 600);
  return {
    min: min >= 60 && min <= 600 ? min : 60,
    max: max >= 60 && max <= 600 ? max : 600,
  };
}

function formatScheduleText(t) {
  if (t.schedule_mode === "weekly") {
    return `每周（${(t.schedule_days || []).map((d) => WEEKDAYS.find((w) => w.v === d)?.label || d).join("/")}）${t.window_start}–${t.window_end}`;
  }
  if (t.schedule_mode === "interval_days") {
    return `每 ${t.interval_days || 7} 天 ${t.window_start}–${t.window_end}`;
  }
  if (t.schedule_mode === "monthly") {
    return `每月 ${t.day_of_month || 1} 日 ${t.window_start}–${t.window_end}`;
  }
  return `每天 ${t.window_start}–${t.window_end}`;
}

export function renderKeepalivePage(container, { navigate, initialTab = "status", onTabChange } = {}) {
  const validTabs = ["status", "alwaysdata", "x10hosting", "custom"];
  let disposed = false;
  let snap = null;
  let pollTimer = null;
  let activeTab = validTabs.includes(initialTab) ? initialTab : "status";
  let showCustomTabForced = initialTab === "custom";

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>网站自动保活</h1>
        <p class="page-desc">一任务一独立隔离区与固定设备身份，优先复用有效登录态；登录后支持 60–600 秒随机停留与轻度滚动，失败自动附带网页截图告警。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="ka-btn-captcha">2Captcha 设置</button>
        <button type="button" class="btn btn-sm" id="ka-btn-refresh">${svgIcon("refresh")} 刷新</button>
        <button type="button" class="btn btn-sm btn-primary" id="ka-btn-add">+ 添加自定义站点</button>
      </div>
    </div>
    <div class="pill-tabs" id="ka-pill-tabs" role="tablist" aria-label="保活功能切换"></div>
    <div id="ka-root">
      <div class="card"><span class="td-muted">正在加载网站自动保活状态...</span></div>
    </div>
  `;

  container.querySelector("#ka-btn-refresh")?.addEventListener("click", () => load(true));
  container.querySelector("#ka-btn-captcha")?.addEventListener("click", () => openCaptchaModal());
  container.querySelector("#ka-btn-add")?.addEventListener("click", () => {
    showCustomTabForced = true;
    openTaskModal(null, "custom");
  });

  function hasCustomOrPlugin() {
    const tasks = snap?.tasks || [];
    const tpls = snap?.templates || [];
    const hasCustomTask = tasks.some((t) => t.template_id !== "alwaysdata" && t.template_id !== "x10hosting");
    const hasPluginTpl = tpls.some((tpl) => tpl.source === "plugin");
    return showCustomTabForced || hasCustomTask || hasPluginTpl;
  }

  function renderTabs() {
    const tabsEl = container.querySelector("#ka-pill-tabs");
    if (!tabsEl) return;
    const showCustom = hasCustomOrPlugin();
    if (activeTab === "custom" && !showCustom) {
      activeTab = "status";
    }
    const items = [
      { id: "status", label: "保活状态", count: (snap?.tasks || []).length },
      { id: "alwaysdata", label: "Alwaysdata 配置" },
      { id: "x10hosting", label: "x10hosting 配置" },
    ];
    if (showCustom) {
      const cCount = (snap?.tasks || []).filter((t) => t.template_id !== "alwaysdata" && t.template_id !== "x10hosting").length;
      items.push({ id: "custom", label: "自定义配置", count: cCount });
    }
    tabsEl.innerHTML = items
      .map(
        (it) =>
          `<button type="button" class="pill-tab ${activeTab === it.id ? "active" : ""}" role="tab" aria-selected="${activeTab === it.id}" data-ka-tab="${esc(it.id)}">${esc(it.label)}${typeof it.count === "number" ? ` <span class="pill-tab-badge">${it.count}</span>` : ""}</button>`
      )
      .join("");
    tabsEl.querySelectorAll("[data-ka-tab]").forEach((btn) => {
      btn.addEventListener("click", () => setTab(btn.dataset.kaTab));
    });
  }

  function setTab(tab) {
    activeTab = validTabs.includes(tab) ? tab : "status";
    if (activeTab === "custom") showCustomTabForced = true;
    if (typeof onTabChange === "function") onTabChange(activeTab);
    render();
  }

  async function load(showToast = false) {
    try {
      const res = await apiGet("/api/keepalive/status");
      if (disposed) return;
      snap = res.data || {};
      render();
      syncPolling();
      if (showToast) toast("已刷新保活状态", "ok", 1800);
    } catch (err) {
      if (disposed) return;
      const root = container.querySelector("#ka-root");
      if (root) root.innerHTML = `<div class="alert danger">加载保活状态失败：${esc(err.message)}</div>`;
    }
  }

  function syncPolling() {
    const busy = Boolean(snap?.running_task || (snap?.queue_length || 0) > 0 || snap?.heavy_lock?.busy);
    if (busy && !pollTimer) {
      pollTimer = window.setInterval(() => {
        if (!disposed) load(false);
      }, 3500);
    } else if (!busy && pollTimer) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function handleActionTarget(target) {
    if (typeof navigate === "function" && target) navigate(target);
  }

  function render() {
    renderTabs();
    const root = container.querySelector("#ka-root");
    if (!root || !snap) return;

    if (activeTab === "alwaysdata" || activeTab === "x10hosting") {
      renderPlatformTab(root, activeTab);
    } else if (activeTab === "custom") {
      renderCustomTab(root);
    } else {
      renderStatusTab(root);
    }
  }

  function renderEnvBanner() {
    const env = snap?.environment || {};
    const bannerClass = env.status === "block" ? "danger" : env.status === "warn" ? "warn" : "ok";
    return `
      <div class="alert ${bannerClass} m2-banner" style="margin-bottom:14px">
        <div>
          <strong>${env.status === "block" ? "环境硬拦截" : env.status === "warn" ? "运行前置提示" : "资源自检通过"}：</strong>
          <span>${esc(env.summary || "")}</span>
        </div>
        ${
          env.action_label && env.action_target
            ? `<button type="button" class="btn btn-sm ${env.status === "block" ? "btn-danger" : "btn-primary"}" id="ka-env-action">${esc(env.action_label)}</button>`
            : ""
        }
      </div>
    `;
  }

  function renderPluginSpecBox() {
    const tpls = snap?.templates || [];
    const pluginErrs = snap?.plugin_errors || [];
    const pluginErrHTML =
      pluginErrs.length > 0
        ? `<div class="alert warn" style="margin-top:10px">
             <strong>部分插件模板加载失败（不影响面板和其他模板）：</strong>
             <ul style="margin:6px 0 0 18px;padding:0;font-size:12.5px">
               ${pluginErrs.map((e) => `<li><code>${esc(e.file)}</code>：${esc(e.error)}</li>`).join("")}
             </ul>
           </div>`
        : "";
    return `
      <div class="adv-panel" data-adv-panel style="margin-top:16px">
        <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
          <span class="adv-panel-arrow" aria-hidden="true">▸</span>
          <span class="adv-panel-label">模板清单与热插拔插件规范（当前共 ${tpls.length} 个模板）</span>
          <span class="badge">插件规范</span>
        </button>
        <div class="adv-panel-body">
          <p class="td-muted" style="margin:0 0 8px;font-size:13px">
            将符合声明式规范的 JSON 文件放入 <code>${esc(snap?.plugins_dir || "/etc/vpshub/keepalive-templates")}</code> 即可热插拔扩展新主机模板（单文件上限 256 KB，禁止覆盖内置模板 <code>id</code>，严禁包含任意脚本）。
          </p>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
            ${tpls
              .map(
                (tpl) =>
                  `<span class="badge ${tpl.source === "builtin" ? "accent" : tpl.source === "plugin" ? "ok" : ""}">${esc(tpl.name)}（${esc(tpl.source)}）</span>`
              )
              .join("")}
          </div>
          ${pluginErrHTML}
          <div style="display:flex;align-items:center;justify-content:space-between;margin:10px 0 6px">
            <span class="td-muted" style="font-size:12.5px">最小插件 JSON 示例：</span>
            <button type="button" class="btn btn-sm" id="ka-copy-plugin">复制示例 JSON</button>
          </div>
          <pre class="as-log-pre" style="max-height:240px">${esc(PLUGIN_EXAMPLE)}</pre>
        </div>
      </div>
    `;
  }

  function renderStatusTab(root) {
    const env = snap.environment || {};
    const lock = snap.heavy_lock || {};
    const cfg = snap.settings || {};
    const tasks = snap.tasks || [];

    const lockBadge = lock.busy
      ? `<span class="badge warn">占用中</span>`
      : `<span class="badge ok">空闲</span>`;
    const lockSub = lock.busy
      ? `${esc(lock.owner)}（${esc(lock.description || "重任务")} · 已运行 ${esc(String(lock.duration_sec || 0))}s）`
      : "保活 / Aria2 下载 / 备份共享错峰互斥锁，避免 1C1G 内存尖峰";

    const capBadge = cfg.has_api_key ? `<span class="badge ok">已配置</span>` : `<span class="badge warn">未配置</span>`;
    const capVal = cfg.last_balance ? `$${esc(cfg.last_balance)}` : cfg.has_api_key ? "待测试余额" : "未启用";

    const summaryCards = `
      <div class="grid-3">
        <div class="metric-card ${env.status === "block" ? "is-danger" : env.status === "warn" ? "is-warn" : ""}">
          <div class="metric-label"><span>内存 / Swap / 磁盘</span><span class="badge ${env.chromium_installed ? "ok" : "warn"}">${env.chromium_installed ? "Chromium 已装" : "未装 Chromium"}</span></div>
          <div class="metric-val">${esc(String(env.mem_total_mb || 0))} MB</div>
          <div class="metric-sub">Swap ${esc(String(env.swap_total_mb || 0))} MB · 可用磁盘 ${esc(String(env.disk_free_mb || 0))} MB</div>
        </div>
        <div class="metric-card ${lock.busy ? "is-warn" : ""}">
          <div class="metric-label"><span>重任务错峰互斥锁</span>${lockBadge}</div>
          <div class="metric-val">${lock.busy ? "忙碌顺延" : "可立即执行"}</div>
          <div class="metric-sub">${lockSub}</div>
        </div>
        <div class="metric-card">
          <div class="metric-label"><span>2Captcha 验证码求解</span>${capBadge}</div>
          <div class="metric-val">${capVal}</div>
          <div class="metric-sub">支持图片 / reCAPTCHA / Turnstile（优先复用登录态省额度）</div>
        </div>
      </div>
    `;

    const taskCardsHTML =
      tasks.length === 0
        ? `<div class="card" style="text-align:center;padding:28px 16px">
             <p class="td-muted" style="margin:0 0 12px">还没有任何保活任务。你可以直接切换到「Alwaysdata 配置」或「x10hosting 配置」，或点击右上角「+ 添加自定义站点」。</p>
             <div class="btn-row" style="justify-content:center">
               <button type="button" class="btn btn-sm btn-accent" id="ka-go-ad">去配置 Alwaysdata</button>
               <button type="button" class="btn btn-sm" id="ka-go-x10">去配置 x10hosting</button>
               <button type="button" class="btn btn-sm btn-primary" id="ka-empty-add">+ 添加自定义站点</button>
             </div>
           </div>`
        : `<div style="display:grid;gap:12px">
             ${tasks.map((t) => renderTaskCard(t)).join("")}
           </div>`;

    root.innerHTML = renderEnvBanner() + summaryCards + taskCardsHTML + renderPluginSpecBox();
    bindAdvPanels(root);

    root.querySelector("#ka-env-action")?.addEventListener("click", () => handleActionTarget(env.action_target));
    root.querySelector("#ka-go-ad")?.addEventListener("click", () => setTab("alwaysdata"));
    root.querySelector("#ka-go-x10")?.addEventListener("click", () => setTab("x10hosting"));
    root.querySelector("#ka-empty-add")?.addEventListener("click", () => {
      showCustomTabForced = true;
      openTaskModal(null, "custom");
    });
    root.querySelector("#ka-copy-plugin")?.addEventListener("click", () => copyText(PLUGIN_EXAMPLE, "已复制模板插件示例 JSON"));
    bindTaskCardActions(root, tasks);
  }

  function renderCustomTab(root) {
    const tasks = (snap.tasks || []).filter((t) => t.template_id !== "alwaysdata" && t.template_id !== "x10hosting");
    root.innerHTML = `
      ${renderEnvBanner()}
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">自定义站点与插件任务</h2>
            <p class="card-sub">管理任意自定义步骤保活任务与热插拔 JSON 插件模板任务。</p>
          </div>
          <button type="button" class="btn btn-sm btn-primary" id="ka-custom-new">+ 添加自定义站点</button>
        </div>
        ${
          tasks.length === 0
            ? `<div class="empty-box">暂无自定义或插件保活任务。点击右上角「+ 添加自定义站点」创建任务，或参考下方插件规范放置 JSON 模板。</div>`
            : `<div style="display:grid;gap:12px">${tasks.map((t) => renderTaskCard(t)).join("")}</div>`
        }
      </div>
      ${renderPluginSpecBox()}
    `;

    bindAdvPanels(root);
    root.querySelector("#ka-env-action")?.addEventListener("click", () => handleActionTarget(snap.environment?.action_target));
    root.querySelector("#ka-custom-new")?.addEventListener("click", () => openTaskModal(null, "custom"));
    root.querySelector("#ka-copy-plugin")?.addEventListener("click", () => copyText(PLUGIN_EXAMPLE, "已复制模板插件示例 JSON"));
    bindTaskCardActions(root, tasks);
  }

  function renderPlatformTab(root, tplId) {
    const info = PLATFORM_INFO[tplId];
    const matching = (snap.tasks || []).filter((t) => t.template_id === tplId);
    const existing = matching[0] || null;
    const tpl = (snap.templates || []).find((x) => x.id === tplId) || {};
    const dwell = dwellRange(existing);
    const initMode = existing?.schedule_mode || info.defaultMode;
    const initDays = new Set(existing?.schedule_days || [1, 3, 5]);
    const initInterval = existing?.interval_days || info.defaultInterval;
    let steps = Array.isArray(existing?.steps_override) ? existing.steps_override.map((s) => ({ ...s })) : [];

    let statusBadge = `<span class="badge">尚未配置</span>`;
    if (existing) {
      if (existing.running) statusBadge = `<span class="badge accent">运行中</span>`;
      else if (existing.queued) statusBadge = `<span class="badge warn">排队中</span>`;
      else if (existing.last_status === "ok") statusBadge = `<span class="badge ok">上次成功${existing.last_reused_session ? " · 复用登录态" : ""}</span>`;
      else if (existing.last_status === "failed") statusBadge = `<span class="badge danger">上次失败</span>`;
      else if (existing.last_status === "skipped") statusBadge = `<span class="badge warn">已顺延/跳过</span>`;
      else statusBadge = `<span class="badge">待首次运行</span>`;
    }

    const shotVer = encodeURIComponent(existing?.last_run_at || "");
    const shotURL = existing ? `./api/keepalive/tasks/${encodeURIComponent(existing.id)}/screenshot${shotVer ? `?v=${shotVer}` : ""}` : "";
    const screenshotHTML =
      existing && existing.has_screenshot
        ? `<div style="border:1px solid var(--border);border-radius:8px;padding:10px;background:var(--bg-inset);margin-top:12px">
             <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px">
               <strong style="font-size:12.5px">最近一次运行凭证截图</strong>
               <a class="btn btn-sm" href="${shotURL}" target="_blank" rel="noopener noreferrer">原图 ↗</a>
             </div>
             <img src="${shotURL}" alt="${esc(existing.name)} 凭证截图" style="display:block;width:100%;max-height:240px;object-fit:contain;border:1px solid var(--border);border-radius:6px;background:#000" />
           </div>`
        : `<div class="empty-box" style="margin-top:12px;padding:16px">暂无凭证截图（首次运行完成后自动留存最近 1 张）。</div>`;

    const multiHint =
      matching.length > 1
        ? `<div class="alert info" style="margin-bottom:12px">检测到 ${matching.length} 个 ${esc(tplId)} 任务，此处快捷编辑第一个任务；其他任务可在「保活状态」列表中管理。</div>`
        : "";

    root.innerHTML = `
      ${renderEnvBanner()}
      ${multiHint}
      <div class="grid-2-1">
        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">${esc(info.label)}</h2>
              <p class="card-sub">${esc(info.loginHint)}</p>
            </div>
            ${existing ? `<span class="badge ${existing.enabled ? "ok" : ""}">${existing.enabled ? "已启用" : "已暂停"}</span>` : `<span class="badge">新建</span>`}
          </div>

          <form id="ka-p-form">
            <div class="form-2">
              <div class="field">
                <label for="ka-p-user">登录邮箱</label>
                <input id="ka-p-user" class="input mono" placeholder="you@example.com" value="${esc(existing?.username || "")}" autocomplete="off" />
              </div>
              <div class="field">
                <label for="ka-p-pass">登录密码 ${existing?.has_password ? `<span class="badge ok">已保存</span>` : ""}</label>
                <input id="ka-p-pass" type="password" class="input mono" placeholder="${existing?.has_password ? "留空保持原密码不变" : "请输入登录密码"}" autocomplete="new-password" />
              </div>
              <div class="field">
                <label>登录后停留时间（60–600 秒随机区间）</label>
                <div style="display:flex;gap:8px;align-items:center">
                  <input id="ka-p-dmin" type="number" min="60" max="600" class="input mono" value="${esc(String(dwell.min))}" title="最短秒数" />
                  <span class="td-muted">至</span>
                  <input id="ka-p-dmax" type="number" min="60" max="600" class="input mono" value="${esc(String(dwell.max))}" title="最长秒数" />
                  <span class="td-muted" style="white-space:nowrap">秒</span>
                </div>
                <span class="field-hint">登录确认后随机抽取停留秒数并穿插轻度滚动。</span>
              </div>
              <div class="field">
                <label for="ka-p-mode">执行频率</label>
                <select id="ka-p-mode" class="input">
                  <option value="interval_days" ${initMode === "interval_days" ? "selected" : ""}>按间隔天数（每 N 天，推荐）</option>
                  <option value="monthly" ${initMode === "monthly" ? "selected" : ""}>每月指定日期（1–28 日）</option>
                  <option value="weekly" ${initMode === "weekly" ? "selected" : ""}>按周（勾选指定星期）</option>
                  <option value="daily" ${initMode === "daily" ? "selected" : ""}>每天（时间窗口内随机）</option>
                </select>
              </div>
            </div>

            <div id="ka-p-interval-wrap" class="${initMode === "interval_days" ? "" : "hidden"}" style="margin-bottom:12px">
              <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                <span class="td-muted" style="font-size:12.5px">间隔天数：</span>
                <input id="ka-p-interval" type="number" min="1" max="90" class="input mono" style="max-width:96px" value="${esc(String(initInterval))}" />
                <button type="button" class="btn btn-sm" data-kp-days="7">每 7 天</button>
                <button type="button" class="btn btn-sm" data-kp-days="15">每 15 天</button>
                <button type="button" class="btn btn-sm" data-kp-days="25">每 25 天</button>
              </div>
            </div>

            <div id="ka-p-monthly-wrap" class="${initMode === "monthly" ? "" : "hidden"}" style="margin-bottom:12px">
              <div style="display:flex;gap:8px;align-items:center">
                <span class="td-muted" style="font-size:12.5px">每月几日执行（1–28）：</span>
                <input id="ka-p-dom" type="number" min="1" max="28" class="input mono" style="max-width:96px" value="${esc(String(existing?.day_of_month || 1))}" />
              </div>
            </div>

            <div id="ka-p-days-wrap" class="${initMode === "weekly" ? "" : "hidden"}" style="margin-bottom:12px">
              <div style="display:flex;gap:10px;flex-wrap:wrap">
                ${WEEKDAYS.map(
                  (w) =>
                    `<label style="display:inline-flex;align-items:center;gap:4px;font-size:13px;cursor:pointer">
                       <input type="checkbox" class="ka-p-day" value="${w.v}" style="width:auto" ${initDays.has(w.v) ? "checked" : ""} />${w.label}
                     </label>`
                ).join("")}
              </div>
            </div>

            <div class="adv-panel is-compact" data-adv-panel style="margin-top:8px">
              <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
                <span class="adv-panel-arrow" aria-hidden="true">▸</span>
                <span class="adv-panel-label">专业设置（任务名称 / 随机时间窗口 / 检测页覆盖 / 步骤编辑器）</span>
              </button>
              <div class="adv-panel-body">
                <div class="form-2">
                  <div class="field">
                    <label for="ka-p-name">任务名称</label>
                    <input id="ka-p-name" class="input" value="${esc(existing?.name || info.defaultName)}" />
                  </div>
                  <div class="field">
                    <label>随机时间窗口（起 / 止）</label>
                    <div style="display:flex;gap:8px;align-items:center">
                      <input id="ka-p-wstart" type="time" class="input mono" value="${esc(existing?.window_start || "08:00")}" />
                      <span class="td-muted">至</span>
                      <input id="ka-p-wend" type="time" class="input mono" value="${esc(existing?.window_end || "22:00")}" />
                    </div>
                  </div>
                </div>
                <div class="field">
                  <label for="ka-p-checkurl">登录态检测页覆盖（可选，留空用模板默认）</label>
                  <input id="ka-p-checkurl" class="input mono" placeholder="${esc(tpl.check_url || "")}" value="${esc(existing?.check_url_override || "")}" />
                </div>
                <div style="margin-top:8px;margin-bottom:8px">
                  <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px">
                    <span style="font-weight:600;font-size:12.5px">可视化自定义保活步骤（留空则直接套用内置模板流程）</span>
                    <div class="btn-group">
                      <button type="button" class="btn btn-sm" id="ka-p-load-steps">载入模板步骤</button>
                      <button type="button" class="btn btn-sm" id="ka-p-add-step">+ 添加步骤</button>
                    </div>
                  </div>
                  <div id="ka-p-steps-list" style="display:grid;gap:8px"></div>
                </div>
              </div>
            </div>

            <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:13px;margin:10px 0 12px">
              <input type="checkbox" id="ka-p-enabled" style="width:auto" ${existing ? (existing.enabled ? "checked" : "") : snap?.environment?.can_enable ? "checked" : ""} />
              <span>启用定时自动保活（≤1GB 内存且 Swap &lt; 2GB 时硬拦截）</span>
            </label>

            <div class="btn-row">
              <button type="submit" class="btn btn-primary" id="ka-p-save">${existing ? "保存配置" : `保存并创建 ${esc(tplId)} 保活`}</button>
              ${existing ? `<button type="button" class="btn btn-sm" id="ka-p-run" ${existing.running || existing.queued ? "disabled" : ""}>立即运行一次</button>` : ""}
            </div>
          </form>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">平台保活与运行状态</h2>
              <p class="card-sub">${esc(info.tipTitle)}</p>
            </div>
            ${statusBadge}
          </div>
          <div class="alert info" style="font-size:12.5px;margin-bottom:12px">${esc(info.tipBody)}</div>
          ${
            existing
              ? `<div class="status-list" style="margin-bottom:12px">
                   <div class="status-kv"><span class="k">执行频率</span><span class="v" style="font-size:11.5px">${esc(formatScheduleText(existing))}</span></div>
                   <div class="status-kv"><span class="k">随机停留</span><span class="v">${dwell.min}–${dwell.max} 秒</span></div>
                   <div class="status-kv"><span class="k">上次运行</span><span class="v" style="font-size:11.5px">${existing.last_run_at ? esc(formatTime(existing.last_run_at)) : "尚未运行"}</span></div>
                   <div class="status-kv"><span class="k">下次预计</span><span class="v" style="font-size:11.5px">${existing.next_run_at ? esc(formatTime(existing.next_run_at)) : "—"}</span></div>
                 </div>
                 ${existing.last_message ? `<div class="td-muted" style="font-size:12px;margin-bottom:10px">最近摘要：${esc(existing.last_message)}</div>` : ""}
                 <div class="btn-group">
                   <button type="button" class="btn btn-sm" id="ka-p-logs">查看日志</button>
                   <button type="button" class="btn btn-sm" id="ka-p-reset" ${existing.running ? "disabled" : ""}>重置隔离区</button>
                   <button type="button" class="btn btn-sm btn-danger" id="ka-p-del" ${existing.running ? "disabled" : ""}>删除任务</button>
                 </div>`
              : `<div class="td-muted" style="font-size:12.5px">尚未创建 ${esc(tplId)} 保活任务。在左侧填入邮箱、密码后点击保存即可自动建立独立隔离区。</div>`
          }
          ${screenshotHTML}
        </div>
      </div>
    `;

    bindAdvPanels(root);
    root.querySelector("#ka-env-action")?.addEventListener("click", () => handleActionTarget(snap.environment?.action_target));

    const modeSel = root.querySelector("#ka-p-mode");
    const syncMode = () => {
      const m = modeSel?.value || "interval_days";
      root.querySelector("#ka-p-interval-wrap")?.classList.toggle("hidden", m !== "interval_days");
      root.querySelector("#ka-p-monthly-wrap")?.classList.toggle("hidden", m !== "monthly");
      root.querySelector("#ka-p-days-wrap")?.classList.toggle("hidden", m !== "weekly");
    };
    modeSel?.addEventListener("change", syncMode);
    root.querySelectorAll("[data-kp-days]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const inp = root.querySelector("#ka-p-interval");
        if (inp) inp.value = btn.dataset.kpDays || "15";
      });
    });

    const stepsEditor = createStepsEditor(root.querySelector("#ka-p-steps-list"), () => steps, (next) => { steps = next; });
    stepsEditor.render();
    root.querySelector("#ka-p-add-step")?.addEventListener("click", () => {
      steps.push({ action: "goto", url: tpl.start_url || "https://example.com" });
      stepsEditor.render();
    });
    root.querySelector("#ka-p-load-steps")?.addEventListener("click", () => {
      if (Array.isArray(tpl.login_steps)) {
        steps = tpl.login_steps.map((s) => ({ ...s }));
        stepsEditor.render();
        toast("已载入模板步骤，可自由微调", "info", 2000);
      }
    });

    root.querySelector("#ka-p-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const dmin = Number(root.querySelector("#ka-p-dmin")?.value);
      const dmax = Number(root.querySelector("#ka-p-dmax")?.value);
      if (!Number.isFinite(dmin) || !Number.isFinite(dmax) || dmin < 60 || dmax > 600 || dmin > dmax) {
        toast("停留时间范围必须在 60–600 秒之间且最短不能大于最长", "warn", 4500);
        return;
      }
      const payload = {
        name: root.querySelector("#ka-p-name")?.value?.trim() || info.defaultName,
        template_id: tplId,
        enabled: Boolean(root.querySelector("#ka-p-enabled")?.checked),
        schedule_mode: root.querySelector("#ka-p-mode")?.value || info.defaultMode,
        schedule_days: Array.from(root.querySelectorAll(".ka-p-day:checked")).map((el) => Number(el.value)),
        interval_days: Number(root.querySelector("#ka-p-interval")?.value) || 0,
        day_of_month: Number(root.querySelector("#ka-p-dom")?.value) || 1,
        dwell_min_sec: dmin,
        dwell_max_sec: dmax,
        window_start: root.querySelector("#ka-p-wstart")?.value || "08:00",
        window_end: root.querySelector("#ka-p-wend")?.value || "22:00",
        username: root.querySelector("#ka-p-user")?.value?.trim() || "",
        password: root.querySelector("#ka-p-pass")?.value || "",
        check_url_override: root.querySelector("#ka-p-checkurl")?.value?.trim() || "",
        steps_override: collectCleanSteps(steps),
      };
      const btn = root.querySelector("#ka-p-save");
      if (btn) btn.disabled = true;
      try {
        if (existing) {
          await apiPut(`/api/keepalive/tasks/${encodeURIComponent(existing.id)}`, payload);
          toast(`已保存 ${info.label}`, "ok");
        } else {
          await apiPost("/api/keepalive/tasks", payload);
          toast(`已创建 ${info.label} 与独立隔离区`, "ok");
        }
        await load(false);
      } catch (err) {
        toast(err.message, "danger", 5500);
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    if (existing) {
      root.querySelector("#ka-p-run")?.addEventListener("click", (ev) => runTask(existing, ev.currentTarget));
      root.querySelector("#ka-p-logs")?.addEventListener("click", () => openRunsModal(existing));
      root.querySelector("#ka-p-reset")?.addEventListener("click", (ev) => resetProfile(existing, ev.currentTarget));
      root.querySelector("#ka-p-del")?.addEventListener("click", (ev) => deleteTask(existing, ev.currentTarget));
    }
  }

  function renderTaskCard(t) {
    const srcBadge =
      t.template_source === "builtin"
        ? `<span class="badge accent">内置</span>`
        : t.template_source === "plugin"
        ? `<span class="badge ok">插件</span>`
        : `<span class="badge">自定义</span>`;

    let statusBadge = `<span class="badge">未运行</span>`;
    if (t.running) statusBadge = `<span class="badge accent">运行中</span>`;
    else if (t.queued) statusBadge = `<span class="badge warn">排队中</span>`;
    else if (t.last_status === "ok") statusBadge = `<span class="badge ok">上次成功${t.last_reused_session ? " · 复用登录态" : ""}</span>`;
    else if (t.last_status === "failed") statusBadge = `<span class="badge danger">上次失败</span>`;
    else if (t.last_status === "skipped") statusBadge = `<span class="badge warn">已顺延/跳过</span>`;

    const dwell = dwellRange(t);
    const idInfo = t.profile?.identity || {};
    const profileText = idInfo.width
      ? `${idInfo.width}×${idInfo.height} · ${idInfo.locale || "en-US"} · ${idInfo.timezone || "UTC"} · 占用 ${formatBytes(t.profile?.size_bytes || 0)}`
      : `占用 ${formatBytes(t.profile?.size_bytes || 0)}`;

    return `
      <div class="card" style="margin-bottom:0">
        <div class="card-head" style="margin-bottom:0;flex-wrap:wrap;gap:10px">
          <div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <strong style="font-size:15px">${esc(t.name)}</strong>
              ${srcBadge}
              <span class="badge">${esc(t.template_name || t.template_id)}</span>
              ${t.enabled ? `<span class="badge ok">自动保活已启</span>` : `<span class="badge">已暂停</span>`}
              ${statusBadge}
            </div>
            <div class="td-muted" style="font-size:12.5px;margin-top:6px">
              调度：${esc(formatScheduleText(t))} · 随机停留 ${dwell.min}–${dwell.max} 秒
              ${t.next_run_at ? ` · 下次预计：<span class="mono">${esc(formatTime(t.next_run_at))}</span>` : ""}
              ${t.defer_count > 0 ? ` · 已顺延 ${esc(String(t.defer_count))} 次` : ""}
            </div>
            <div class="td-muted" style="font-size:12px;margin-top:4px">
              独立隔离区：<span class="mono">${esc(profileText)}</span>
            </div>
            ${
              t.last_message
                ? `<div class="td-muted" style="font-size:12px;margin-top:4px">最近摘要：${esc(t.last_message)}（${esc(formatTime(t.last_run_at))}）</div>`
                : ""
            }
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn-sm btn-primary" data-ka-action="run" data-id="${esc(t.id)}" ${t.running || t.queued ? "disabled" : ""}>立即运行</button>
            <button type="button" class="btn btn-sm" data-ka-action="toggle" data-id="${esc(t.id)}">${t.enabled ? "暂停" : "启用"}</button>
            <button type="button" class="btn btn-sm" data-ka-action="runs" data-id="${esc(t.id)}">日志</button>
            <button type="button" class="btn btn-sm" data-ka-action="edit" data-id="${esc(t.id)}">编辑</button>
            <button type="button" class="btn btn-sm" data-ka-action="reset" data-id="${esc(t.id)}" ${t.running ? "disabled" : ""}>重置隔离区</button>
            <button type="button" class="btn btn-sm btn-danger" data-ka-action="delete" data-id="${esc(t.id)}" ${t.running ? "disabled" : ""}>删除</button>
          </div>
        </div>
      </div>
    `;
  }

  function bindTaskCardActions(root, tasks) {
    root.querySelectorAll("[data-ka-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const act = btn.dataset.kaAction;
        const id = btn.dataset.id;
        const task = tasks.find((x) => x.id === id);
        if (!task) return;
        if (act === "run") await runTask(task, btn);
        else if (act === "edit") openTaskModal(task);
        else if (act === "runs") await openRunsModal(task);
        else if (act === "reset") await resetProfile(task, btn);
        else if (act === "delete") await deleteTask(task, btn);
        else if (act === "toggle") await toggleTask(task, btn);
      });
    });
  }

  async function toggleTask(task, btn) {
    const dwell = dwellRange(task);
    if (btn) btn.disabled = true;
    try {
      await apiPut(`/api/keepalive/tasks/${encodeURIComponent(task.id)}`, {
        name: task.name,
        template_id: task.template_id,
        enabled: !task.enabled,
        schedule_mode: task.schedule_mode,
        schedule_days: task.schedule_days || [],
        interval_days: task.interval_days || 0,
        day_of_month: task.day_of_month || 1,
        dwell_min_sec: dwell.min,
        dwell_max_sec: dwell.max,
        window_start: task.window_start,
        window_end: task.window_end,
        username: task.username || "",
        password: "",
        site_url: task.site_url || "",
        check_url_override: task.check_url_override || "",
        steps_override: task.steps_override || [],
      });
      toast(!task.enabled ? "已启用自动保活" : "已暂停自动保活", "ok");
      await load(false);
    } catch (err) {
      toast(err.message, "danger", 5000);
      if (btn) btn.disabled = false;
    }
  }

  async function runTask(task, btn) {
    if (btn) btn.disabled = true;
    try {
      const res = await apiPost(`/api/keepalive/tasks/${encodeURIComponent(task.id)}/run`, {});
      toast(res.message || "已加入串行队列", "ok");
      await load(false);
    } catch (err) {
      toast(err.message, "warn", 5500);
      if (btn) btn.disabled = false;
    }
  }

  async function resetProfile(task, btn) {
    const ok = await confirmDialog({
      title: "重置任务隔离区",
      message: `确定清空「${task.name}」的 Cookie 与本地登录状态吗？默认保留固定设备指纹（UA/分辨率/语言/时区），下次保活将自动重新登录。`,
      confirmLabel: "确认重置",
      danger: true,
    });
    if (!ok) return;
    if (btn) btn.disabled = true;
    try {
      await apiPost(`/api/keepalive/tasks/${encodeURIComponent(task.id)}/reset-profile`, { reset_identity: false });
      toast("已清空登录态，保留固定设备身份", "ok");
      await load(false);
    } catch (err) {
      toast(err.message, "danger");
      if (btn) btn.disabled = false;
    }
  }

  async function deleteTask(task, btn) {
    const ok = await confirmDialog({
      title: "删除保活任务",
      message: `确定删除「${task.name}」吗？该任务的运行日志与独立隔离区目录将被一并清理。`,
      confirmLabel: "删除",
      danger: true,
    });
    if (!ok) return;
    if (btn) btn.disabled = true;
    try {
      await apiDelete(`/api/keepalive/tasks/${encodeURIComponent(task.id)}`);
      toast("已删除保活任务", "ok");
      await load(false);
    } catch (err) {
      toast(err.message, "danger");
      if (btn) btn.disabled = false;
    }
  }

  function openCaptchaModal() {
    const cfg = snap?.settings || {};
    const bodyHTML = `
      <div class="field" style="margin-bottom:10px">
        <label>2Captcha API Key ${cfg.has_api_key ? `<span class="badge ok">已保存（${esc(cfg.masked_api_key)}）</span>` : `<span class="badge warn">未配置</span>`}</label>
        <input id="ka-cap-key" type="password" class="input mono" placeholder="${cfg.has_api_key ? "留空保持原 API Key 不变" : "粘贴你的 2Captcha API Key"}" autocomplete="new-password" />
        ${cfg.has_api_key ? `<label style="display:inline-flex;align-items:center;gap:6px;margin-top:6px;font-size:12px"><input type="checkbox" id="ka-cap-clear" style="width:auto" /><span>清空已保存的 API Key</span></label>` : ""}
      </div>
      <div class="form-row">
        <div class="field">
          <label>验证码求解超时（秒）</label>
          <input id="ka-cap-timeout" type="number" min="20" max="300" class="input mono" value="${esc(String(cfg.captcha_timeout_sec || 120))}" />
        </div>
        <div class="field">
          <label>锁忙碌顺延基准（分钟）</label>
          <input id="ka-cap-defer" type="number" min="2" max="30" class="input mono" value="${esc(String(cfg.defer_minutes || 5))}" />
        </div>
      </div>
      <div class="alert info" style="margin-top:10px;font-size:12.5px">
        统一通过 <code>https://2captcha.com</code>（<code>json=1</code>）查询余额与求解图片验证码、reCAPTCHA 和 Turnstile；留空保存不会覆盖原 Key。
      </div>
      <div id="ka-cap-test-result" style="margin-top:8px;font-size:13px"></div>
    `;
    openModal({
      title: "2Captcha 与调度设置",
      size: "md",
      closeOnBackdrop: false,
      bodyHTML,
      footerButtons: [
        {
          label: "查询余额 / 测试",
          onClick: async (_close, testBtn) => {
            const box = document.getElementById("ka-cap-test-result");
            if (box) box.innerHTML = `<span class="td-muted">正在查询 2Captcha 余额...</span>`;
            testBtn.disabled = true;
            try {
              const keyInput = document.getElementById("ka-cap-key")?.value?.trim() || "";
              const res = await apiPost("/api/keepalive/captcha/test", { api_key: keyInput });
              if (box) box.innerHTML = `<div class="alert ok">接口可用，当前余额：<strong>$${esc(Number(res.balance || 0).toFixed(4))}</strong></div>`;
              load(false);
            } catch (err) {
              if (box) box.innerHTML = `<div class="alert danger">${esc(err.message)}</div>`;
            } finally {
              testBtn.disabled = false;
            }
          },
        },
        { label: "取消" },
        {
          label: "保存设置",
          className: "btn-primary",
          onClick: async (close, saveBtn) => {
            saveBtn.disabled = true;
            try {
              await apiPut("/api/keepalive/settings", {
                api_key: document.getElementById("ka-cap-key")?.value?.trim() || "",
                clear_api_key: Boolean(document.getElementById("ka-cap-clear")?.checked),
                captcha_timeout_sec: Number(document.getElementById("ka-cap-timeout")?.value) || 120,
                defer_minutes: Number(document.getElementById("ka-cap-defer")?.value) || 5,
              });
              toast("已保存 2Captcha 与调度配置", "ok");
              close();
              await load(false);
            } catch (err) {
              toast(err.message, "danger");
              saveBtn.disabled = false;
            }
          },
        },
      ],
    });
  }

  async function openRunsModal(task) {
    try {
      const res = await apiGet(`/api/keepalive/tasks/${encodeURIComponent(task.id)}/runs`);
      const runs = res.runs || [];
      const shotVer = encodeURIComponent(task?.last_run_at || "");
      const shotURL = `./api/keepalive/tasks/${encodeURIComponent(task.id)}/screenshot${shotVer ? `?v=${shotVer}` : ""}`;
      const screenshotBlock = task.has_screenshot
        ? `<div style="border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-bottom:10px;background:var(--bg-inset)">
             <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px">
               <strong style="font-size:13px">最近一次运行凭证截图</strong>
               <a class="btn btn-sm" href="${shotURL}" target="_blank" rel="noopener noreferrer">新窗口打开原图 ↗</a>
             </div>
             <img src="${shotURL}" alt="最近一次运行截图" style="display:block;width:100%;max-height:280px;object-fit:contain;border:1px solid var(--border);border-radius:6px;background:#000" />
           </div>`
        : "";
      const bodyHTML =
        screenshotBlock +
        (runs.length === 0
          ? `<p class="td-muted">暂无运行记录。</p>`
          : `<div style="display:grid;gap:10px">
               ${runs
                 .map((r) => {
                   const bCls = r.status === "ok" ? "ok" : r.status === "failed" ? "danger" : "warn";
                   const evidenceHTML =
                     r.final_url || r.page_title
                       ? `<div class="td-muted" style="font-size:12px;margin-bottom:4px;word-break:break-all">
                            ${r.final_url ? `落地页：<span class="mono">${esc(r.final_url)}</span>` : ""}
                            ${r.final_url && r.page_title ? ` · ` : ""}
                            ${r.page_title ? `标题：${esc(r.page_title)}` : ""}
                          </div>`
                       : "";
                   return `
                     <div style="border:1px solid var(--border);border-radius:8px;padding:10px 12px">
                       <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px">
                         <span class="badge ${bCls}">${esc(runStatusLabel(r.status))}</span>
                         <span class="badge">${r.trigger_mode === "manual" ? "手动" : "定时"}</span>
                         ${r.reused_session ? `<span class="badge accent">复用登录态</span>` : ""}
                         ${r.has_screenshot ? `<span class="badge ok">已存截图</span>` : ""}
                         ${r.alert_sent ? `<span class="badge danger">已发告警邮件</span>` : ""}
                         <span class="td-muted mono" style="font-size:12px">${esc(formatTime(r.started_at))} · ${esc(String(r.duration_ms || 0))}ms</span>
                       </div>
                       <div style="font-size:13px;margin-bottom:4px">${esc(r.summary || "")}</div>
                       ${evidenceHTML}
                       <div class="td-muted" style="font-size:12px;margin-bottom:6px">释放缓存：${esc(formatBytes(r.cache_freed_bytes || 0))}</div>
                       ${
                         r.logs_text
                           ? `<pre class="mono" style="margin:0;padding:8px;background:var(--bg);border:1px solid var(--border);border-radius:6px;font-size:11.5px;white-space:pre-wrap;max-height:160px;overflow:auto">${esc(r.logs_text)}</pre>`
                           : ""
                       }
                     </div>`;
                 })
                 .join("")}
             </div>`);
      openModal({
        title: `运行日志：${task.name}`,
        size: "lg",
        bodyHTML,
        footerButtons: [{ label: "关闭" }],
      });
    } catch (err) {
      toast("读取运行日志失败：" + err.message, "danger");
    }
  }

  function collectCleanSteps(list) {
    return (list || []).map((s) => {
      const clean = { action: s.action };
      if (s.url) clean.url = s.url.trim();
      if (s.selector) clean.selector = s.selector.trim();
      if (s.value) clean.value = s.value;
      if (s.captcha_type) clean.captcha_type = s.captcha_type;
      if (s.target_input) clean.target_input = s.target_input.trim();
      if (s.url_contains) clean.url_contains = s.url_contains.trim();
      if (s.not_url_contains) clean.not_url_contains = s.not_url_contains.trim();
      if (s.text_contains) clean.text_contains = s.text_contains.trim();
      if (s.not_text) clean.not_text = s.not_text.trim();
      if (s.seconds) clean.seconds = Number(s.seconds) || 0;
      if (s.timeout_sec) clean.timeout_sec = Number(s.timeout_sec) || 0;
      if (s.optional) clean.optional = true;
      if (s.note) clean.note = s.note.trim();
      return clean;
    });
  }

  function createStepsEditor(box, getSteps, setSteps) {
    function renderStepsEditor() {
      if (!box) return;
      const steps = getSteps();
      if (steps.length === 0) {
        box.innerHTML = `<span class="td-muted" style="font-size:12px">当前未覆盖步骤，将自动使用所选模板内置流程（优先检测并复用登录态）。</span>`;
        return;
      }
      box.innerHTML = steps
        .map(
          (s, idx) => `
          <div style="border:1px solid var(--border);border-radius:8px;padding:8px;display:grid;gap:6px" data-step-idx="${idx}">
            <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
              <span class="badge">#${idx + 1}</span>
              <select class="input" data-sf="action" style="max-width:210px">
                ${ACTION_OPTIONS.map((o) => `<option value="${o.value}" ${s.action === o.value ? "selected" : ""}>${o.label}</option>`).join("")}
              </select>
              <label style="display:inline-flex;align-items:center;gap:4px;font-size:12px"><input type="checkbox" data-sf="optional" style="width:auto" ${s.optional ? "checked" : ""} />可选</label>
              <div style="margin-left:auto;display:flex;gap:4px">
                <button type="button" class="btn btn-sm" data-sact="up" ${idx === 0 ? "disabled" : ""}>↑</button>
                <button type="button" class="btn btn-sm" data-sact="down" ${idx === steps.length - 1 ? "disabled" : ""}>↓</button>
                <button type="button" class="btn btn-sm btn-danger" data-sact="del">删</button>
              </div>
            </div>
            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:6px">
              ${s.action === "goto" ? `<input class="input mono" data-sf="url" placeholder="目标 URL 或 {{site_url}}" value="${esc(s.url || "")}" />` : ""}
              ${["wait", "fill", "click", "assert"].includes(s.action) ? `<input class="input mono" data-sf="selector" placeholder="CSS 选择器" value="${esc(s.selector || "")}" />` : ""}
              ${s.action === "fill" ? `<input class="input mono" data-sf="value" placeholder="填写值（{{username}}/{{password}}）" value="${esc(s.value || "")}" />` : ""}
              ${
                s.action === "solve_captcha"
                  ? `<select class="input" data-sf="captcha_type">
                       <option value="turnstile" ${s.captcha_type === "turnstile" ? "selected" : ""}>turnstile</option>
                       <option value="recaptcha" ${s.captcha_type === "recaptcha" ? "selected" : ""}>recaptcha</option>
                       <option value="image" ${s.captcha_type === "image" ? "selected" : ""}>image</option>
                     </select>
                     ${s.captcha_type === "image" ? `<input class="input mono" data-sf="selector" placeholder="验证码图片选择器" value="${esc(s.selector || "")}" /><input class="input mono" data-sf="target_input" placeholder="结果输入框选择器" value="${esc(s.target_input || "")}" />` : ""}`
                  : ""
              }
              ${["wait", "assert"].includes(s.action) ? `<input class="input mono" data-sf="url_contains" placeholder="URL 包含（可选）" value="${esc(s.url_contains || "")}" /><input class="input mono" data-sf="not_url_contains" placeholder="URL 不得包含（如 /login）" value="${esc(s.not_url_contains || "")}" /><input class="input" data-sf="text_contains" placeholder="包含文本（可选）" value="${esc(s.text_contains || "")}" />` : ""}
              ${s.action === "assert" ? `<input class="input" data-sf="not_text" placeholder="不含文本（可选）" value="${esc(s.not_text || "")}" />` : ""}
              ${s.action === "sleep" ? `<input type="number" min="1" max="60" class="input mono" data-sf="seconds" placeholder="停留秒数" value="${esc(String(s.seconds || 3))}" />` : ""}
              ${s.action === "wait" ? `<input type="number" min="1" max="90" class="input mono" data-sf="timeout_sec" placeholder="超时秒数" value="${esc(String(s.timeout_sec || 15))}" />` : ""}
            </div>
          </div>`
        )
        .join("");

      box.querySelectorAll("[data-step-idx]").forEach((row) => {
        const i = Number(row.dataset.stepIdx);
        row.querySelectorAll("[data-sf]").forEach((inp) => {
          const field = inp.dataset.sf;
          inp.addEventListener("change", () => {
            const next = getSteps().slice();
            if (inp.type === "checkbox") next[i][field] = inp.checked;
            else if (inp.type === "number") next[i][field] = Number(inp.value) || 0;
            else next[i][field] = inp.value;
            setSteps(next);
            if (field === "action" || field === "captcha_type") renderStepsEditor();
          });
          if (inp.tagName === "INPUT" && inp.type !== "checkbox") {
            inp.addEventListener("input", () => {
              const next = getSteps().slice();
              next[i][field] = inp.type === "number" ? Number(inp.value) || 0 : inp.value;
              setSteps(next);
            });
          }
        });
        row.querySelectorAll("[data-sact]").forEach((b) => {
          b.addEventListener("click", () => {
            const next = getSteps().slice();
            const act = b.dataset.sact;
            if (act === "del") next.splice(i, 1);
            else if (act === "up" && i > 0) [next[i - 1], next[i]] = [next[i], next[i - 1]];
            else if (act === "down" && i < next.length - 1) [next[i + 1], next[i]] = [next[i], next[i + 1]];
            setSteps(next);
            renderStepsEditor();
          });
        });
      });
    }
    return { render: renderStepsEditor };
  }

  function openTaskModal(existing, defaultTplId = "") {
    const tpls = snap?.templates || [];
    const isEdit = Boolean(existing);
    const initTplId = existing?.template_id || defaultTplId || (tpls[0]?.id ?? "custom");
    const initMode = existing?.schedule_mode || "daily";
    const initDays = new Set(existing?.schedule_days || [1, 3, 5]);
    const dwell = dwellRange(existing);
    let steps = Array.isArray(existing?.steps_override) ? existing.steps_override.map((s) => ({ ...s })) : [];

    const bodyHTML = `
      <div style="display:grid;gap:12px">
        <div class="form-row">
          <div class="field">
            <label>任务名称</label>
            <input id="ka-f-name" class="input" placeholder="例如：我的自定义保活站点" value="${esc(existing?.name || "")}" />
          </div>
          <div class="field">
            <label>保活模板</label>
            <select id="ka-f-tpl" class="input">
              ${tpls
                .map(
                  (tpl) =>
                    `<option value="${esc(tpl.id)}" ${tpl.id === initTplId ? "selected" : ""}>${esc(tpl.name)}（${esc(tpl.source)}）</option>`
                )
                .join("")}
            </select>
          </div>
        </div>

        <div id="ka-f-tpl-desc" class="td-muted" style="font-size:12.5px"></div>

        <div class="form-row">
          <div class="field">
            <label>登录账号 / 邮箱</label>
            <input id="ka-f-user" class="input mono" placeholder="you@example.com" value="${esc(existing?.username || "")}" autocomplete="off" />
          </div>
          <div class="field">
            <label>登录密码 ${existing?.has_password ? `<span class="badge ok">已保存</span>` : ""}</label>
            <input id="ka-f-pass" type="password" class="input mono" placeholder="${existing?.has_password ? "留空保持原密码不变" : "填入登录密码"}" autocomplete="new-password" />
          </div>
        </div>

        <div class="form-row">
          <div class="field">
            <label>登录后随机停留区间（60–600 秒）</label>
            <div style="display:flex;gap:8px;align-items:center">
              <input id="ka-f-dmin" type="number" min="60" max="600" class="input mono" value="${esc(String(dwell.min))}" />
              <span class="td-muted">至</span>
              <input id="ka-f-dmax" type="number" min="60" max="600" class="input mono" value="${esc(String(dwell.max))}" />
              <span class="td-muted">秒</span>
            </div>
          </div>
          <div class="field">
            <label>调度频率</label>
            <select id="ka-f-mode" class="input">
              <option value="daily" ${initMode === "daily" ? "selected" : ""}>每天（在时间窗口内随机执行）</option>
              <option value="weekly" ${initMode === "weekly" ? "selected" : ""}>按周（勾选指定星期）</option>
              <option value="interval_days" ${initMode === "interval_days" ? "selected" : ""}>按间隔天数（每 N 天执行，1–90）</option>
              <option value="monthly" ${initMode === "monthly" ? "selected" : ""}>每月（指定日期 1–28 日）</option>
            </select>
          </div>
        </div>

        <div id="ka-f-days-wrap" class="${initMode === "weekly" ? "" : "hidden"}">
          <label style="display:block;font-size:12.5px;margin-bottom:6px;color:var(--text-muted)">勾选执行星期</label>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            ${WEEKDAYS.map(
              (w) =>
                `<label style="display:inline-flex;align-items:center;gap:4px;font-size:13px;cursor:pointer">
                   <input type="checkbox" class="ka-f-day" value="${w.v}" style="width:auto" ${initDays.has(w.v) ? "checked" : ""} />${w.label}
                 </label>`
            ).join("")}
          </div>
        </div>

        <div id="ka-f-interval-wrap" class="${initMode === "interval_days" ? "" : "hidden"}">
          <div class="field">
            <label>间隔天数（每 N 天执行一次，1–90）</label>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
              <input id="ka-f-interval" type="number" min="1" max="90" class="input mono" style="max-width:120px" value="${esc(String(existing?.interval_days || 7))}" />
              <button type="button" class="btn btn-sm" data-ka-preset-days="3">每 3 天</button>
              <button type="button" class="btn btn-sm" data-ka-preset-days="7">每 7 天</button>
              <button type="button" class="btn btn-sm" data-ka-preset-days="15">每 15 天</button>
              <button type="button" class="btn btn-sm" data-ka-preset-days="30">每 30 天</button>
            </div>
          </div>
        </div>

        <div id="ka-f-monthly-wrap" class="${initMode === "monthly" ? "" : "hidden"}">
          <div class="field">
            <label>每月执行日期（1–28 日，避免大小月跳过）</label>
            <input id="ka-f-dom" type="number" min="1" max="28" class="input mono" style="max-width:120px" value="${esc(String(existing?.day_of_month || 1))}" />
          </div>
        </div>

        <div class="form-row" id="ka-f-custom-urls">
          <div class="field">
            <label>自定义目标 URL（自定义模板用 {{site_url}}）</label>
            <input id="ka-f-siteurl" class="input mono" placeholder="https://example.com/login" value="${esc(existing?.site_url || "")}" />
          </div>
          <div class="field">
            <label>登录态检测页覆盖（可选）</label>
            <input id="ka-f-checkurl" class="input mono" placeholder="留空使用模板默认检测页" value="${esc(existing?.check_url_override || "")}" />
          </div>
        </div>

        <div class="field">
          <label>随机时间窗口（起 / 止）</label>
          <div style="display:flex;gap:8px;align-items:center;max-width:340px">
            <input id="ka-f-wstart" type="time" class="input mono" value="${esc(existing?.window_start || "08:00")}" />
            <span class="td-muted">至</span>
            <input id="ka-f-wend" type="time" class="input mono" value="${esc(existing?.window_end || "22:00")}" />
          </div>
        </div>

        <div style="border-top:1px solid var(--border);padding-top:10px">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:8px">
            <span style="font-weight:600;font-size:13px">可视化自定义保活步骤（留空则直接套用所选模板流程）</span>
            <div style="display:flex;gap:6px">
              <button type="button" class="btn btn-sm" id="ka-f-load-tpl-steps">载入模板步骤微调</button>
              <button type="button" class="btn btn-sm" id="ka-f-add-step">+ 添加步骤</button>
            </div>
          </div>
          <div id="ka-f-steps-list" style="display:grid;gap:8px"></div>
        </div>

        <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-size:13.5px">
          <input type="checkbox" id="ka-f-enabled" style="width:auto" ${existing ? (existing.enabled ? "checked" : "") : snap?.environment?.can_enable ? "checked" : ""} />
          <span>保存后立即启用定时自动保活（≤1GB 内存且 Swap &lt; 2GB 时将被硬拦截）</span>
        </label>
      </div>
    `;

    openModal({
      title: isEdit ? `编辑保活任务：${existing.name}` : "添加自定义网站保活任务",
      size: "lg",
      closeOnBackdrop: false,
      bodyHTML,
      footerButtons: [
        { label: "取消" },
        {
          label: isEdit ? "保存修改" : "创建任务",
          className: "btn-primary",
          onClick: async (close, saveBtn) => {
            const dmin = Number(document.getElementById("ka-f-dmin")?.value);
            const dmax = Number(document.getElementById("ka-f-dmax")?.value);
            if (!Number.isFinite(dmin) || !Number.isFinite(dmax) || dmin < 60 || dmax > 600 || dmin > dmax) {
              toast("停留时间范围必须在 60–600 秒之间且最短不能大于最长", "warn", 4500);
              return;
            }
            const payload = {
              name: document.getElementById("ka-f-name")?.value?.trim() || "",
              template_id: document.getElementById("ka-f-tpl")?.value || "custom",
              enabled: Boolean(document.getElementById("ka-f-enabled")?.checked),
              schedule_mode: document.getElementById("ka-f-mode")?.value || "daily",
              schedule_days: Array.from(document.querySelectorAll(".ka-f-day:checked")).map((el) => Number(el.value)),
              interval_days: Number(document.getElementById("ka-f-interval")?.value) || 0,
              day_of_month: Number(document.getElementById("ka-f-dom")?.value) || 1,
              dwell_min_sec: dmin,
              dwell_max_sec: dmax,
              window_start: document.getElementById("ka-f-wstart")?.value || "08:00",
              window_end: document.getElementById("ka-f-wend")?.value || "22:00",
              username: document.getElementById("ka-f-user")?.value?.trim() || "",
              password: document.getElementById("ka-f-pass")?.value || "",
              site_url: document.getElementById("ka-f-siteurl")?.value?.trim() || "",
              check_url_override: document.getElementById("ka-f-checkurl")?.value?.trim() || "",
              steps_override: collectCleanSteps(steps),
            };
            saveBtn.disabled = true;
            try {
              if (isEdit) {
                await apiPut(`/api/keepalive/tasks/${encodeURIComponent(existing.id)}`, payload);
                toast("已保存保活任务", "ok");
              } else {
                await apiPost("/api/keepalive/tasks", payload);
                toast("已创建保活任务与独立隔离区", "ok");
                if (payload.template_id !== "alwaysdata" && payload.template_id !== "x10hosting") {
                  activeTab = "custom";
                  showCustomTabForced = true;
                  if (typeof onTabChange === "function") onTabChange("custom");
                }
              }
              close();
              await load(false);
            } catch (err) {
              toast(err.message, "danger", 5500);
              saveBtn.disabled = false;
            }
          },
        },
      ],
    });

    const tplSel = document.getElementById("ka-f-tpl");
    const tplDesc = document.getElementById("ka-f-tpl-desc");
    const modeSel = document.getElementById("ka-f-mode");
    const daysWrap = document.getElementById("ka-f-days-wrap");
    const intervalWrap = document.getElementById("ka-f-interval-wrap");
    const monthlyWrap = document.getElementById("ka-f-monthly-wrap");

    const syncTplDesc = () => {
      const tpl = tpls.find((x) => x.id === tplSel?.value);
      if (tplDesc) tplDesc.textContent = tpl?.description || "";
    };
    const syncModeWraps = () => {
      const m = modeSel?.value || "daily";
      daysWrap?.classList.toggle("hidden", m !== "weekly");
      intervalWrap?.classList.toggle("hidden", m !== "interval_days");
      monthlyWrap?.classList.toggle("hidden", m !== "monthly");
    };
    syncTplDesc();
    syncModeWraps();
    tplSel?.addEventListener("change", syncTplDesc);
    modeSel?.addEventListener("change", syncModeWraps);
    intervalWrap?.querySelectorAll("[data-ka-preset-days]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const inp = document.getElementById("ka-f-interval");
        if (inp) inp.value = btn.dataset.kaPresetDays || "7";
      });
    });

    const stepsEditor = createStepsEditor(document.getElementById("ka-f-steps-list"), () => steps, (next) => { steps = next; });
    stepsEditor.render();
    document.getElementById("ka-f-add-step")?.addEventListener("click", () => {
      steps.push({ action: "goto", url: "{{site_url}}" });
      stepsEditor.render();
    });
    document.getElementById("ka-f-load-tpl-steps")?.addEventListener("click", () => {
      const tpl = tpls.find((x) => x.id === tplSel?.value);
      if (tpl && Array.isArray(tpl.login_steps)) {
        steps = tpl.login_steps.map((s) => ({ ...s }));
        stepsEditor.render();
        toast("已载入模板步骤，可自由微调", "info", 2000);
      }
    });
  }

  load(false);

  return () => {
    disposed = true;
    if (pollTimer) {
      window.clearInterval(pollTimer);
      pollTimer = null;
    }
    closeModal();
  };
}
