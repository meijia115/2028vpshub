import { apiDelete, apiGet, apiPost, apiPut } from "../api.js";
import { closeModal, confirmDialog, copyText, esc, formatBytes, formatTime, openModal, toast } from "../ui.js";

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

export function renderKeepalivePage(container, { navigate } = {}) {
  let disposed = false;
  let snap = null;
  let pollTimer = null;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>网站自动保活</h1>
        <p class="page-desc">一任务一独立隔离区与固定设备身份，优先复用有效登录态；低内存瘦身无头 Chromium 按需拉起、用完即毁，失败自动附带网页截图告警。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="ka-btn-captcha">2Captcha 设置</button>
        <button type="button" class="btn btn-sm" id="ka-btn-refresh">↻ 刷新</button>
        <button type="button" class="btn btn-sm btn-primary" id="ka-btn-add">+ 新建保活任务</button>
      </div>
    </div>
    <div id="ka-root">
      <div class="card"><span class="td-muted">正在加载网站自动保活状态...</span></div>
    </div>
  `;

  document.getElementById("ka-btn-refresh")?.addEventListener("click", () => load(true));
  document.getElementById("ka-btn-captcha")?.addEventListener("click", () => openCaptchaModal());
  document.getElementById("ka-btn-add")?.addEventListener("click", () => openTaskModal(null));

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
      const root = document.getElementById("ka-root");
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
    const root = document.getElementById("ka-root");
    if (!root || !snap) return;

    const env = snap.environment || {};
    const lock = snap.heavy_lock || {};
    const cfg = snap.settings || {};
    const tasks = snap.tasks || [];
    const tpls = snap.templates || [];
    const pluginErrs = snap.plugin_errors || [];

    const bannerClass = env.status === "block" ? "danger" : env.status === "warn" ? "warn" : "ok";
    const envBanner = `
      <div class="alert ${bannerClass}" style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:16px">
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

    const lockBadge = lock.busy
      ? `<span class="badge warn">占用中</span>`
      : `<span class="badge ok">空闲</span>`;
    const lockSub = lock.busy
      ? `${esc(lock.owner)}（${esc(lock.description || "重任务")} · 已运行 ${esc(String(lock.duration_sec || 0))}s）`
      : "保活 / Aria2 下载 / 备份共享错峰互斥锁，避免 1C1G 内存尖峰";

    const capBadge = cfg.has_api_key ? `<span class="badge ok">已配置</span>` : `<span class="badge warn">未配置</span>`;
    const capVal = cfg.last_balance ? `$${esc(cfg.last_balance)}` : cfg.has_api_key ? "待测试余额" : "未启用";

    const summaryCards = `
      <div class="grid-3" style="margin-bottom:16px">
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
        ? `<div class="card" style="margin-bottom:16px;text-align:center;padding:28px 16px">
             <p class="td-muted" style="margin:0 0 12px">还没有任何网站保活任务。点击右上角「+ 新建保活任务」即可快速接入 Alwaysdata、x10hosting 或自定义站点。</p>
             <button type="button" class="btn btn-primary btn-sm" id="ka-empty-add">+ 立即创建第一个保活任务</button>
           </div>`
        : `<div style="display:grid;gap:12px;margin-bottom:16px">
             ${tasks.map((t) => renderTaskCard(t)).join("")}
           </div>`;

    const pluginErrHTML =
      pluginErrs.length > 0
        ? `<div class="alert warn" style="margin-top:10px">
             <strong>部分插件模板加载失败（不影响面板和其他模板）：</strong>
             <ul style="margin:6px 0 0 18px;padding:0;font-size:12.5px">
               ${pluginErrs.map((e) => `<li><code>${esc(e.file)}</code>：${esc(e.error)}</li>`).join("")}
             </ul>
           </div>`
        : "";

    const pluginSection = `
      <details class="card" style="margin-top:16px">
        <summary style="cursor:pointer;font-weight:600;list-style:revert">
          模板清单与热插拔插件规范（当前共 ${tpls.length} 个模板）
        </summary>
        <div style="margin-top:12px">
          <p class="td-muted" style="margin:0 0 8px;font-size:13px">
            将符合声明式规范的 JSON 文件放入 <code>${esc(snap.plugins_dir || "/etc/vpshub/keepalive-templates")}</code> 即可热插拔扩展新主机模板（单文件上限 256 KB，禁止覆盖内置模板 <code>id</code>，严禁包含任意脚本）。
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
          <pre class="mono" style="margin:0;padding:12px;background:var(--bg);border:1px solid var(--border);border-radius:8px;overflow:auto;font-size:12px;max-height:240px">${esc(PLUGIN_EXAMPLE)}</pre>
        </div>
      </details>
    `;

    root.innerHTML = envBanner + summaryCards + taskCardsHTML + pluginSection;

    document.getElementById("ka-env-action")?.addEventListener("click", () => handleActionTarget(env.action_target));
    document.getElementById("ka-empty-add")?.addEventListener("click", () => openTaskModal(null));
    document.getElementById("ka-copy-plugin")?.addEventListener("click", () => copyText(PLUGIN_EXAMPLE, "已复制模板插件示例 JSON"));

    root.querySelectorAll("[data-ka-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const act = btn.dataset.kaAction;
        const id = btn.dataset.id;
        const task = tasks.find((x) => x.id === id);
        if (!task) return;
        if (act === "run") await runTask(task);
        else if (act === "edit") openTaskModal(task);
        else if (act === "runs") await openRunsModal(task);
        else if (act === "reset") await resetProfile(task);
        else if (act === "delete") await deleteTask(task);
        else if (act === "toggle") await toggleTask(task);
      });
    });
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

    let schedText = `每天 ${t.window_start}–${t.window_end} 随机窗口`;
    if (t.schedule_mode === "weekly") {
      schedText = `每周（${(t.schedule_days || []).map((d) => WEEKDAYS.find((w) => w.v === d)?.label || d).join("/")}）${t.window_start}–${t.window_end}`;
    } else if (t.schedule_mode === "interval_days") {
      schedText = `每 ${t.interval_days || 7} 天 ${t.window_start}–${t.window_end} 随机窗口`;
    } else if (t.schedule_mode === "monthly") {
      schedText = `每月 ${t.day_of_month || 1} 日 ${t.window_start}–${t.window_end} 随机窗口`;
    }

    const idInfo = t.profile?.identity || {};
    const profileText = idInfo.width
      ? `${idInfo.width}×${idInfo.height} · ${idInfo.locale || "en-US"} · ${idInfo.timezone || "UTC"} · 占用 ${formatBytes(t.profile?.size_bytes || 0)}`
      : `占用 ${formatBytes(t.profile?.size_bytes || 0)}`;

    return `
      <div class="card">
        <div class="card-head" style="flex-wrap:wrap;gap:10px">
          <div>
            <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
              <strong style="font-size:15px">${esc(t.name)}</strong>
              ${srcBadge}
              <span class="badge">${esc(t.template_name || t.template_id)}</span>
              ${t.enabled ? `<span class="badge ok">自动保活已启</span>` : `<span class="badge">已暂停</span>`}
              ${statusBadge}
            </div>
            <div class="td-muted" style="font-size:12.5px;margin-top:6px">
              调度：${esc(schedText)}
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
          <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center">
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

  async function toggleTask(task) {
    try {
      await apiPut(`/api/keepalive/tasks/${encodeURIComponent(task.id)}`, {
        name: task.name,
        template_id: task.template_id,
        enabled: !task.enabled,
        schedule_mode: task.schedule_mode,
        schedule_days: task.schedule_days || [],
        interval_days: task.interval_days || 0,
        day_of_month: task.day_of_month || 1,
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
    }
  }

  async function runTask(task) {
    try {
      const res = await apiPost(`/api/keepalive/tasks/${encodeURIComponent(task.id)}/run`, {});
      toast(res.message || "已加入串行队列", "ok");
      await load(false);
    } catch (err) {
      toast(err.message, "warn", 5500);
    }
  }

  async function resetProfile(task) {
    const ok = await confirmDialog({
      title: "重置任务隔离区",
      message: `确定清空「${task.name}」的 Cookie 与本地登录状态吗？默认保留固定设备指纹（UA/分辨率/语言/时区），下次保活将自动重新登录。`,
      confirmLabel: "确认重置",
      danger: true,
    });
    if (!ok) return;
    try {
      await apiPost(`/api/keepalive/tasks/${encodeURIComponent(task.id)}/reset-profile`, { reset_identity: false });
      toast("已清空登录态，保留固定设备身份", "ok");
      await load(false);
    } catch (err) {
      toast(err.message, "danger");
    }
  }

  async function deleteTask(task) {
    const ok = await confirmDialog({
      title: "删除保活任务",
      message: `确定删除「${task.name}」吗？该任务的运行日志与独立隔离区目录将被一并清理。`,
      confirmLabel: "删除",
      danger: true,
    });
    if (!ok) return;
    try {
      await apiDelete(`/api/keepalive/tasks/${encodeURIComponent(task.id)}`);
      toast("已删除保活任务", "ok");
      await load(false);
    } catch (err) {
      toast(err.message, "danger");
    }
  }

  function openCaptchaModal() {
    const cfg = snap?.settings || {};
    const bodyHTML = `
      <div class="field" style="margin-bottom:10px">
        <label>2Captcha API Key ${cfg.has_api_key ? `<span class="badge ok">已保存（${esc(cfg.masked_api_key)}）</span>` : `<span class="badge warn">未配置</span>`}</label>
        <input id="ka-cap-key" type="password" class="input mono" placeholder="${cfg.has_api_key ? "留空保持原 API Key 不变" : "粘贴你的 2Captcha API Key"}" autocomplete="new-password" />
        ${cfg.has_api_key ? `<label style="display:inline-flex;align-items:center;gap:6px;margin-top:6px;font-size:12px"><input type="checkbox" id="ka-cap-clear" /><span>清空已保存的 API Key</span></label>` : ""}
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
      bodyHTML,
      footerButtons: [
        {
          label: "查询余额 / 测试",
          onClick: async () => {
            const box = document.getElementById("ka-cap-test-result");
            if (box) box.innerHTML = `<span class="td-muted">正在查询 2Captcha 余额...</span>`;
            try {
              const keyInput = document.getElementById("ka-cap-key")?.value?.trim() || "";
              const res = await apiPost("/api/keepalive/captcha/test", { api_key: keyInput });
              if (box) box.innerHTML = `<div class="alert ok">接口可用，当前余额：<strong>$${esc(Number(res.balance || 0).toFixed(4))}</strong></div>`;
              load(false);
            } catch (err) {
              if (box) box.innerHTML = `<div class="alert danger">${esc(err.message)}</div>`;
            }
          },
        },
        { label: "取消" },
        {
          label: "保存设置",
          className: "btn-primary",
          onClick: async (close) => {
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
      const screenshotBlock = task.has_screenshot
        ? `<div style="border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin-bottom:10px;background:var(--bg-inset)">
             <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px">
               <strong style="font-size:13px">最近一次运行凭证截图</strong>
               <a class="btn btn-sm" href="/api/keepalive/tasks/${encodeURIComponent(task.id)}/screenshot?t=${Date.now()}" target="_blank" rel="noopener noreferrer">新窗口打开原图 ↗</a>
             </div>
             <img src="/api/keepalive/tasks/${encodeURIComponent(task.id)}/screenshot?t=${Date.now()}" alt="最近一次运行截图" style="display:block;width:100%;max-height:280px;object-fit:contain;border:1px solid var(--border);border-radius:6px;background:#000" />
           </div>`
        : "";
      const bodyHTML =
        screenshotBlock +
        (runs.length === 0
          ? `<p class="td-muted">暂无运行记录。</p>`
          : `<div style="display:grid;gap:10px;max-height:54vh;overflow:auto">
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
                         <span class="badge ${bCls}">${esc(r.status)}</span>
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
        bodyHTML,
        footerButtons: [{ label: "关闭" }],
      });
    } catch (err) {
      toast("读取运行日志失败：" + err.message, "danger");
    }
  }

  function openTaskModal(existing) {
    const tpls = snap?.templates || [];
    const isEdit = Boolean(existing);
    const initTplId = existing?.template_id || (tpls[0]?.id ?? "alwaysdata");
    const initMode = existing?.schedule_mode || "daily";
    const initDays = new Set(existing?.schedule_days || [1, 3, 5]);
    let steps = Array.isArray(existing?.steps_override) ? existing.steps_override.map((s) => ({ ...s })) : [];

    const bodyHTML = `
      <div style="display:grid;gap:12px;max-height:66vh;overflow:auto;padding-right:2px">
        <div class="form-row">
          <div class="field">
            <label>任务名称</label>
            <input id="ka-f-name" class="input" placeholder="例如：我的 Alwaysdata 账号 1" value="${esc(existing?.name || "")}" />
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

        <div class="form-row">
          <div class="field">
            <label>调度频率</label>
            <select id="ka-f-mode" class="input">
              <option value="daily" ${initMode === "daily" ? "selected" : ""}>每天（在时间窗口内随机执行）</option>
              <option value="weekly" ${initMode === "weekly" ? "selected" : ""}>按周（勾选指定星期）</option>
              <option value="interval_days" ${initMode === "interval_days" ? "selected" : ""}>按间隔天数（每 N 天执行，1–90）</option>
              <option value="monthly" ${initMode === "monthly" ? "selected" : ""}>每月（指定日期 1–28 日）</option>
            </select>
          </div>
          <div class="field">
            <label>随机时间窗口（起 / 止）</label>
            <div style="display:flex;gap:8px;align-items:center">
              <input id="ka-f-wstart" type="time" class="input mono" value="${esc(existing?.window_start || "08:00")}" />
              <span class="td-muted">至</span>
              <input id="ka-f-wend" type="time" class="input mono" value="${esc(existing?.window_end || "22:00")}" />
            </div>
          </div>
        </div>

        <div id="ka-f-days-wrap" class="${initMode === "weekly" ? "" : "hidden"}">
          <label style="display:block;font-size:12.5px;margin-bottom:6px;color:var(--text-muted)">勾选执行星期</label>
          <div style="display:flex;gap:10px;flex-wrap:wrap">
            ${WEEKDAYS.map(
              (w) =>
                `<label style="display:inline-flex;align-items:center;gap:4px;font-size:13px;cursor:pointer">
                   <input type="checkbox" class="ka-f-day" value="${w.v}" ${initDays.has(w.v) ? "checked" : ""} />${w.label}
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
          <input type="checkbox" id="ka-f-enabled" ${existing ? (existing.enabled ? "checked" : "") : snap?.environment?.can_enable ? "checked" : ""} />
          <span>保存后立即启用定时自动保活（≤1GB 内存且 Swap &lt; 2GB 时将被硬拦截）</span>
        </label>
      </div>
    `;

    openModal({
      title: isEdit ? `编辑保活任务：${existing.name}` : "新建网站自动保活任务",
      bodyHTML,
      footerButtons: [
        { label: "取消" },
        {
          label: isEdit ? "保存修改" : "创建任务",
          className: "btn-primary",
          onClick: async (close) => {
            const payload = {
              name: document.getElementById("ka-f-name")?.value?.trim() || "",
              template_id: document.getElementById("ka-f-tpl")?.value || "custom",
              enabled: Boolean(document.getElementById("ka-f-enabled")?.checked),
              schedule_mode: document.getElementById("ka-f-mode")?.value || "daily",
              schedule_days: Array.from(document.querySelectorAll(".ka-f-day:checked")).map((el) => Number(el.value)),
              interval_days: Number(document.getElementById("ka-f-interval")?.value) || 0,
              day_of_month: Number(document.getElementById("ka-f-dom")?.value) || 1,
              window_start: document.getElementById("ka-f-wstart")?.value || "08:00",
              window_end: document.getElementById("ka-f-wend")?.value || "22:00",
              username: document.getElementById("ka-f-user")?.value?.trim() || "",
              password: document.getElementById("ka-f-pass")?.value || "",
              site_url: document.getElementById("ka-f-siteurl")?.value?.trim() || "",
              check_url_override: document.getElementById("ka-f-checkurl")?.value?.trim() || "",
              steps_override: collectSteps(),
            };
            try {
              if (isEdit) {
                await apiPut(`/api/keepalive/tasks/${encodeURIComponent(existing.id)}`, payload);
                toast("已保存保活任务", "ok");
              } else {
                await apiPost("/api/keepalive/tasks", payload);
                toast("已创建保活任务与独立隔离区", "ok");
              }
              close();
              await load(false);
            } catch (err) {
              toast(err.message, "danger", 5500);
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

    function collectSteps() {
      return steps.map((s) => {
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

    function renderStepsEditor() {
      const box = document.getElementById("ka-f-steps-list");
      if (!box) return;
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
              <label style="display:inline-flex;align-items:center;gap:4px;font-size:12px"><input type="checkbox" data-sf="optional" ${s.optional ? "checked" : ""} />可选</label>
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
            if (inp.type === "checkbox") steps[i][field] = inp.checked;
            else if (inp.type === "number") steps[i][field] = Number(inp.value) || 0;
            else steps[i][field] = inp.value;
            if (field === "action" || field === "captcha_type") renderStepsEditor();
          });
          if (inp.tagName === "INPUT" && inp.type !== "checkbox") {
            inp.addEventListener("input", () => {
              steps[i][field] = inp.type === "number" ? Number(inp.value) || 0 : inp.value;
            });
          }
        });
        row.querySelectorAll("[data-sact]").forEach((b) => {
          b.addEventListener("click", () => {
            const act = b.dataset.sact;
            if (act === "del") steps.splice(i, 1);
            else if (act === "up" && i > 0) [steps[i - 1], steps[i]] = [steps[i], steps[i - 1]];
            else if (act === "down" && i < steps.length - 1) [steps[i + 1], steps[i]] = [steps[i], steps[i + 1]];
            renderStepsEditor();
          });
        });
      });
    }

    document.getElementById("ka-f-add-step")?.addEventListener("click", () => {
      steps.push({ action: "goto", url: "{{site_url}}" });
      renderStepsEditor();
    });
    document.getElementById("ka-f-load-tpl-steps")?.addEventListener("click", () => {
      const tpl = tpls.find((x) => x.id === tplSel?.value);
      if (tpl && Array.isArray(tpl.login_steps)) {
        steps = tpl.login_steps.map((s) => ({ ...s }));
        renderStepsEditor();
        toast("已载入模板步骤，可自由微调", "info", 2000);
      }
    });
    renderStepsEditor();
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
