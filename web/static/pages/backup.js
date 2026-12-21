import { apiGet, apiPost, apiPut } from "../api.js";
import { bindAdvPanels, esc, toast } from "../ui.js";

function fmtBytes(n) {
  const v = Number(n || 0);
  if (v >= 1024 ** 3) return `${(v / 1024 ** 3).toFixed(2)} GiB`;
  if (v >= 1024 ** 2) return `${(v / 1024 ** 2).toFixed(2)} MiB`;
  if (v >= 1024) return `${(v / 1024).toFixed(1)} KiB`;
  return `${v} B`;
}

function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("zh-CN", { hour12: false });
}

function statusBadge(st) {
  if (st === "ok" || st === "succeeded") return `<span class="badge badge-ok">成功</span>`;
  if (st === "partial" || st === "warn") return `<span class="badge badge-warn">警告</span>`;
  if (st === "failed") return `<span class="badge badge-danger">失败</span>`;
  if (st === "running") return `<span class="badge badge-info">进行中</span>`;
  return `<span class="badge">${esc(st || "未知")}</span>`;
}

function checkPasswordStrength(pw) {
  if (!pw) return { valid: false, score: 0, message: "" };
  const issues = [];
  if (pw.length < 12) issues.push("至少 12 位");
  if (pw.length > 128) issues.push("不超过 128 位");
  let cats = 0;
  if (/[A-Z]/.test(pw)) cats++;
  if (/[a-z]/.test(pw)) cats++;
  if (/[0-9]/.test(pw)) cats++;
  if (/[^A-Za-z0-9]/.test(pw)) cats++;
  if (cats < 3) issues.push("需含大小写字母/数字/符号至少 3 类");
  let score = 0;
  if (pw.length >= 12) score++;
  if (pw.length >= 16) score++;
  if (cats >= 3) score++;
  if (cats === 4) score++;
  return {
    valid: issues.length === 0,
    score,
    message: issues.length ? `强度不足：${issues.join("，")}` : score >= 4 ? "强度：极强（请务必离线抄录）" : "强度：合格（请务必离线抄录）",
  };
}

export function renderBackupPage(container, { initialTab = "config", onTabChange } = {}) {
  const validTabs = ["config", "restore"];
  let disposed = false;
  let pollTimer = null;
  let snap = null;
  let activeTab = validTabs.includes(initialTab) ? initialTab : "config";
  let versions = [];
  let selectedVersion = null;
  let inspectedManifest = null;
  let lastRestoreReport = null;
  let lastRestoreReq = null;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>加密备份与还原</h1>
        <p class="page-desc">原生纯 Go SQLite 在线热备 + 流式 1 MiB AES-256-GCM 加密打包，支持 GitHub 私有仓库与 Alwaysdata FTPS 多地备份及新机一键搬家。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="bk-refresh">↻ 刷新状态</button>
        <button type="button" class="btn btn-primary btn-sm" id="bk-run-now">立即执行加密备份</button>
      </div>
    </div>
    <div class="pill-tabs" role="tablist" aria-label="备份与还原切换">
      <button type="button" class="pill-tab ${activeTab === "config" ? "active" : ""}" role="tab" data-bk-tab="config" aria-selected="${activeTab === "config"}">加密备份</button>
      <button type="button" class="pill-tab ${activeTab === "restore" ? "active" : ""}" role="tab" data-bk-tab="restore" aria-selected="${activeTab === "restore"}">换机还原与历史</button>
    </div>
    <div id="bk-root"><div class="card"><span class="td-muted">正在加载备份配置与状态...</span></div></div>
    <div id="bk-modal-root"></div>
  `;

  function setTab(tab) {
    activeTab = validTabs.includes(tab) ? tab : "config";
    container.querySelectorAll("[data-bk-tab]").forEach((btn) => {
      const act = btn.dataset.bkTab === activeTab;
      btn.classList.toggle("active", act);
      btn.setAttribute("aria-selected", String(act));
    });
    if (typeof onTabChange === "function") onTabChange(activeTab);
    if (snap) render();
  }

  container.querySelectorAll("[data-bk-tab]").forEach((btn) => {
    btn.addEventListener("click", () => setTab(btn.dataset.bkTab));
  });
  container.querySelector("#bk-refresh")?.addEventListener("click", () => load(true));
  container.querySelector("#bk-run-now")?.addEventListener("click", () => runBackupNow());

  function stopPoll() {
    if (pollTimer) {
      clearTimeout(pollTimer);
      pollTimer = null;
    }
  }

  async function load(showToast = false) {
    try {
      const res = await apiGet("/api/backup/status");
      if (disposed) return;
      snap = res.data || {};
      render();
      if (snap.active_task && snap.active_task.state === "running") {
        pollTask(snap.active_task.id);
      }
      if (showToast) toast("已刷新备份状态", "ok", 1800);
    } catch (err) {
      if (disposed) return;
      const root = document.getElementById("bk-root");
      if (root) root.innerHTML = `<div class="alert danger">加载备份状态失败：${esc(err.message)}</div>`;
    }
  }

  async function pollTask(taskId) {
    stopPoll();
    try {
      const res = await apiGet(`/api/backup/tasks/${encodeURIComponent(taskId)}`, { skipAuthRedirect: false });
      if (disposed) return;
      const t = res.task;
      if (t) {
        if (!snap) snap = {};
        snap.active_task = t;
        if (t.report) lastRestoreReport = t.report;
        updateTaskBanner(t);
        if (t.state === "running") {
          pollTimer = setTimeout(() => pollTask(taskId), 1200);
        } else {
          if (t.state === "succeeded") {
            toast(t.kind === "restore" ? "还原任务已完成" : "加密备份已完成", "ok", 4000);
          } else if (t.kind === "restore" && t.error_code === "SOURCE_SWITCH_REQUIRED" && lastRestoreReq && t.suggested_fallback) {
            showSourceSwitchModal(t, async () => {
              const retryPayload = { ...lastRestoreReq, source_override: t.suggested_fallback };
              lastRestoreReq = retryPayload;
              try {
                const retryRes = await apiPost("/api/backup/restore", retryPayload);
                if (retryRes.task) {
                  snap.active_task = retryRes.task;
                  updateTaskBanner(retryRes.task);
                  pollTask(retryRes.task.id);
                }
                toast(`已按您的确认临时切换到 ${t.suggested_fallback} 并重新发起还原`, "info", 4000);
              } catch (retryErr) {
                toast(retryErr.message || "切源重试失败", "danger", 5500);
              }
            });
          } else {
            toast(t.message || "任务结束（含失败/警告）", "warn", 5000);
          }
          await load(false);
        }
      }
    } catch {
      // ignore transient poll errors
    }
  }

  function updateTaskBanner(t) {
    const el = document.getElementById("bk-task-banner");
    if (!el || !t) return;
    const logs = (t.logs || []).slice(-12).join("\n");
    const cls = t.state === "failed" ? "danger" : t.state === "partial" ? "warn" : t.state === "succeeded" ? "ok" : "info";
    el.innerHTML = `
      <div class="alert ${cls}" style="margin-bottom:14px;">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <strong>${t.kind === "restore" ? "还原任务" : "备份任务"}：${esc(t.step || t.message || t.state)}（${Number(t.progress || 0)}%）</strong>
          ${statusBadge(t.state)}
        </div>
        <div style="margin-top:6px;background:rgba(255,255,255,.08);height:6px;border-radius:3px;overflow:hidden;">
          <div style="width:${Math.min(100, Math.max(4, Number(t.progress || 0)))}%;height:100%;background:var(--accent-blue, #58a6ff);"></div>
        </div>
        ${logs ? `<pre style="margin-top:8px;max-height:160px;overflow:auto;font-size:12px;white-space:pre-wrap;color:var(--fg-muted);">${esc(logs)}</pre>` : ""}
      </div>
    `;
  }

  async function runBackupNow() {
    try {
      const res = await apiPost("/api/backup/run", {});
      if (res.task) {
        if (!snap) snap = {};
        snap.active_task = res.task;
        updateTaskBanner(res.task);
        pollTask(res.task.id);
      }
      toast("已发起加密备份任务", "info");
    } catch (err) {
      toast(err.message || "无法启动备份任务", "danger", 5000);
    }
  }

  function numVal(id, fallback) {
    const raw = document.getElementById(id)?.value;
    if (raw === undefined || raw === null || String(raw).trim() === "") return fallback;
    const n = Number(raw);
    return Number.isNaN(n) ? fallback : n;
  }

  function readFormConfig() {
    const modChecks = [...document.querySelectorAll(".bk-mod-cb:checked")].map((el) => el.value);
    return {
      schedule_enabled: Boolean(document.getElementById("bk-sched-enabled")?.checked),
      schedule_mode: document.getElementById("bk-sched-mode")?.value || "daily",
      hour: numVal("bk-sched-hour", 3),
      minute: numVal("bk-sched-min", 30),
      day_of_week: numVal("bk-sched-dow", 0),
      day_of_month: numVal("bk-sched-dom", 1),
      custom_every_hrs: numVal("bk-sched-every", 24),
      keep_count: numVal("bk-keep-count", 7),
      modules: modChecks,
      github: {
        enabled: Boolean(document.getElementById("bk-gh-enabled")?.checked),
        owner: (document.getElementById("bk-gh-owner")?.value || "").trim(),
        repo: (document.getElementById("bk-gh-repo")?.value || "").trim(),
        token: (document.getElementById("bk-gh-token")?.value || "").trim(),
        log_path: (document.getElementById("bk-gh-log")?.value || "BACKUP_LOG.md").trim(),
        branch: (document.getElementById("bk-gh-branch")?.value || "").trim(),
      },
      ftp: {
        enabled: Boolean(document.getElementById("bk-ftp-enabled")?.checked),
        protocol: document.getElementById("bk-ftp-proto")?.value || "ftps",
        host: (document.getElementById("bk-ftp-host")?.value || "").trim(),
        port: Number(document.getElementById("bk-ftp-port")?.value || 21),
        username: (document.getElementById("bk-ftp-user")?.value || "").trim(),
        password: document.getElementById("bk-ftp-pass")?.value || "",
        remote_dir: (document.getElementById("bk-ftp-dir")?.value || "/backups/vpshub").trim(),
        log_path: (document.getElementById("bk-ftp-log")?.value || "BACKUP_LOG.md").trim(),
        insecure_skip_verify: Boolean(document.getElementById("bk-ftp-insecure")?.checked),
      },
    };
  }

  function closeModal() {
    const m = document.getElementById("bk-modal-root");
    if (m) m.innerHTML = "";
  }

  function showSourceSwitchModal(task, onConfirm) {
    const root = document.getElementById("bk-modal-root");
    if (!root) return;
    root.innerHTML = `
      <div class="modal-backdrop" style="position:fixed;inset:0;background:rgba(0,0,0,.68);z-index:1000;display:flex;align-items:center;justify-content:center;padding:12px;">
        <div class="card" style="width:min(480px,96vw);max-height:90vh;overflow-y:auto;">
          <h3 style="margin-top:0;">确认临时切换软件下载源</h3>
          <div class="alert warn" style="margin:10px 0;">
            ${esc(task.message || "补装缺失软件时首选下载源不可达，系统已停止并等待您的明确确认。")}
          </div>
          <p class="td-muted" style="font-size:13px;">
            失败源：<code>${esc(task.failed_source || "未知")}</code> → 建议临时切换至：<code>${esc(task.suggested_fallback || "")}</code>。
            不会修改您的默认首选源配置，仅对本次换机补装生效。
          </p>
          <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:16px;">
            <button type="button" class="btn btn-sm" id="bk-src-cancel">取消</button>
            <button type="button" class="btn btn-primary btn-sm" id="bk-src-ok">确认临时切换并重试</button>
          </div>
        </div>
      </div>
    `;
    document.getElementById("bk-src-cancel")?.addEventListener("click", closeModal);
    document.getElementById("bk-src-ok")?.addEventListener("click", () => {
      closeModal();
      onConfirm();
    });
  }

  function showPasswordConfirmModal(newPassword, onConfirmed) {
    const root = document.getElementById("bk-modal-root");
    if (!root) return;
    root.innerHTML = `
      <div class="modal-backdrop" style="position:fixed;inset:0;background:rgba(0,0,0,.68);z-index:1000;display:flex;align-items:center;justify-content:center;padding:12px;">
        <div class="card" style="width:min(460px,96vw);max-height:90vh;overflow-y:auto;">
          <h3 style="margin-top:0;">⚠️ 备份密码二次确认（防遗忘提醒）</h3>
          <div class="alert warn" style="margin:10px 0;">
            备份包采用强加密 <strong>Argon2id + AES-256-GCM</strong>。<strong>一旦遗忘此密码，任何人都无法解密还原您的数据。</strong>请务必立即离线抄录保存！
          </div>
          <label class="form-label">请再次输入相同的备份密码</label>
          <input type="password" class="input" id="bk-pw-confirm-input" placeholder="再次输入以核对" autocomplete="new-password" />
          <label style="display:flex;gap:8px;align-items:flex-start;margin-top:12px;font-size:13px;cursor:pointer;">
            <input type="checkbox" id="bk-pw-offline-ack" style="margin-top:3px;" />
            <span>我已将本次备份加密密码离线抄录保存，知晓遗忘后将永久无法解密备份包。</span>
          </label>
          <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:16px;">
            <button type="button" class="btn btn-sm" id="bk-pw-cancel">取消</button>
            <button type="button" class="btn btn-primary btn-sm" id="bk-pw-ok">确认并保存</button>
          </div>
        </div>
      </div>
    `;
    document.getElementById("bk-pw-cancel")?.addEventListener("click", closeModal);
    document.getElementById("bk-pw-ok")?.addEventListener("click", () => {
      const again = document.getElementById("bk-pw-confirm-input")?.value || "";
      const ack = Boolean(document.getElementById("bk-pw-offline-ack")?.checked);
      if (again !== newPassword) {
        toast("两次输入的备份密码不一致，请重新核对", "danger");
        return;
      }
      if (!ack) {
        toast("请先勾选确认已离线抄录备份密码", "warn");
        return;
      }
      closeModal();
      onConfirmed();
    });
  }

  function openFTPDirPicker(ftpCfg, onPick) {
    const root = document.getElementById("bk-modal-root");
    if (!root) return;
    let curDir = ftpCfg.remote_dir || "/";

    root.innerHTML = `
      <div class="modal-backdrop" style="position:fixed;inset:0;background:rgba(0,0,0,.68);z-index:1000;display:flex;align-items:center;justify-content:center;padding:12px;">
        <div class="card" style="width:min(540px,96vw);max-height:90vh;overflow-y:auto;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <h3 style="margin:0;">选择远端 FTP/FTPS 备份目录</h3>
            <button type="button" class="btn btn-sm" id="bk-ftp-close">关闭</button>
          </div>
          <div style="display:flex;gap:8px;align-items:center;margin-top:12px;flex-wrap:wrap;">
            <button type="button" class="btn btn-sm" id="bk-ftp-up">↑ 上一级</button>
            <code id="bk-ftp-cur" style="flex:1;min-width:140px;word-break:break-all;padding:4px 8px;background:#0d1117;border:1px solid #30363d;border-radius:6px;">${esc(curDir)}</code>
            <button type="button" class="btn btn-sm" id="bk-ftp-refresh-dir">↻ 刷新</button>
          </div>
          <div id="bk-ftp-dir-list" style="margin-top:10px;border:1px solid #30363d;border-radius:6px;min-height:140px;max-height:260px;overflow-y:auto;padding:6px;">
            <span class="td-muted">正在读取远端目录...</span>
          </div>
          <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap;">
            <input type="text" class="input" id="bk-ftp-newdir" placeholder="输入新建子目录名（如 vpshub）" style="flex:1;min-width:160px;" />
            <button type="button" class="btn btn-sm" id="bk-ftp-mkdir">+ 新建目录</button>
          </div>
          <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:14px;">
            <button type="button" class="btn btn-sm" id="bk-ftp-cancel">取消</button>
            <button type="button" class="btn btn-primary btn-sm" id="bk-ftp-select">选定当前目录</button>
          </div>
        </div>
      </div>
    `;

    async function loadDir(target) {
      const listEl = document.getElementById("bk-ftp-dir-list");
      const curEl = document.getElementById("bk-ftp-cur");
      if (listEl) listEl.innerHTML = `<span class="td-muted">正在读取 ${esc(target)} ...</span>`;
      try {
        const res = await apiPost("/api/backup/ftp/dirs", { ftp: ftpCfg, dir: target });
        curDir = res.current || "/";
        if (curEl) curEl.textContent = curDir;
        const dirs = res.dirs || [];
        if (!listEl) return;
        if (dirs.length === 0) {
          listEl.innerHTML = `<div class="td-muted" style="padding:12px;">当前目录下暂无子目录，可直接点击「选定当前目录」或下方新建子目录。</div>`;
          return;
        }
        listEl.innerHTML = dirs.map((d) => `
          <button type="button" class="btn btn-sm bk-dir-item" data-path="${esc(d.path)}" style="width:100%;justify-content:flex-start;margin-bottom:4px;text-align:left;">
            📁 ${esc(d.name)}
          </button>
        `).join("");
        listEl.querySelectorAll(".bk-dir-item").forEach((b) => {
          b.addEventListener("click", () => loadDir(b.dataset.path));
        });
      } catch (err) {
        if (listEl) listEl.innerHTML = `<div class="alert danger">${esc(err.message)}</div>`;
      }
    }

    document.getElementById("bk-ftp-close")?.addEventListener("click", closeModal);
    document.getElementById("bk-ftp-cancel")?.addEventListener("click", closeModal);
    document.getElementById("bk-ftp-refresh-dir")?.addEventListener("click", () => loadDir(curDir));
    document.getElementById("bk-ftp-up")?.addEventListener("click", () => {
      if (curDir === "/" || !curDir) return loadDir("/");
      const parent = curDir.replace(/\/+$/, "").split("/").slice(0, -1).join("/") || "/";
      loadDir(parent);
    });
    document.getElementById("bk-ftp-mkdir")?.addEventListener("click", async () => {
      const name = (document.getElementById("bk-ftp-newdir")?.value || "").trim();
      if (!name) return toast("请输入要新建的目录名", "warn");
      try {
        const res = await apiPost("/api/backup/ftp/mkdir", { ftp: ftpCfg, parent: curDir, name });
        toast(res.message || "目录已创建", "ok");
        document.getElementById("bk-ftp-newdir").value = "";
        await loadDir(res.created || curDir);
      } catch (err) {
        toast(err.message || "创建目录失败", "danger");
      }
    });
    document.getElementById("bk-ftp-select")?.addEventListener("click", () => {
      closeModal();
      onPick(curDir);
    });

    loadDir(curDir);
  }

  function renderRestoreReportHTML(report) {
    if (!report) return "";
    const checks = (report.service_checks || []).map((c) => `
      <tr>
        <td>${esc(c.name)} <span class="td-muted">(${esc(c.unit)})</span></td>
        <td>${statusBadge(c.status)}</td>
        <td>${esc(c.message)}</td>
      </tr>
    `).join("");
    const dnsRows = (report.dns_checklist || []).map((d) => `
      <tr>
        <td><code>${esc(d.domain)}</code></td>
        <td>${esc(d.role)}</td>
        <td><code>${esc(d.new_ip)}</code></td>
        <td class="td-muted">${esc(d.hint)}</td>
      </tr>
    `).join("");
    const warns = (report.warnings || []).map((w) => `<li>${esc(w)}</li>`).join("");

    return `
      <div class="card" style="margin-top:14px;border-color:#238636;">
        <h3 style="margin-top:0;">✅ 还原完成自检报告 &amp; 换机收尾 DNS 清单</h3>
        <p class="td-muted" style="margin:6px 0 12px;">
          备份包：<code>${esc(report.archive_name)}</code> ｜
          旧 IP：<code>${esc(report.old_ip || "未记录")}</code> → 新机 IPv4：<code>${esc(report.new_ip || "未探测")}</code>
          ${report.ip_replaced ? `（<strong>已自动替换代理分享链接与面板记录</strong>）` : ""}
        </p>
        ${report.installed_apps?.length ? `<div class="alert ok" style="margin-bottom:10px;">已自动补装软件：${esc(report.installed_apps.join("、"))}</div>` : ""}
        ${warns ? `<div class="alert warn" style="margin-bottom:10px;"><strong>注意事项：</strong><ul style="margin:4px 0 0 18px;">${warns}</ul></div>` : ""}
        ${checks ? `
          <h4 style="margin:12px 0 6px;">服务状态逐项自检</h4>
          <div class="table-wrap"><table class="table"><thead><tr><th>服务</th><th>状态</th><th>说明</th></tr></thead><tbody>${checks}</tbody></table></div>
        ` : ""}
        <div style="display:flex;justify-content:space-between;align-items:center;margin:14px 0 6px;flex-wrap:wrap;gap:8px;">
          <h4 style="margin:0;">换机收尾 DNS 修改清单</h4>
          ${report.dns_checklist?.length ? `<button type="button" class="btn btn-sm" id="bk-copy-dns">复制全部 DNS 清单</button>` : ""}
        </div>
        ${dnsRows ? `
          <div class="alert info" style="margin-bottom:8px;">请前往对应 DNS 服务商，将以下所有域名的 <strong>A 记录</strong> 修改为新机 IPv4 <code>${esc(report.new_ip || "<新机IP>")}</code>。生效后网站访问、代理连接与 acme.sh 自动续签即全面恢复。</div>
          <div class="table-wrap"><table class="table"><thead><tr><th>域名</th><th>用途</th><th>目标 IPv4</th><th>操作提示</th></tr></thead><tbody>${dnsRows}</tbody></table></div>
        ` : `<p class="td-muted">当前恢复范围未包含需要调整 DNS 的域名。</p>`}
      </div>
    `;
  }

  function render() {
    const root = document.getElementById("bk-root");
    if (!root || !snap) return;
    const cfg = snap.config || {};
    const gh = cfg.github || {};
    const ftp = cfg.ftp || {};
    const meta = snap.meta || {};
    const mods = snap.modules || [];
    const checkedMods = new Set(cfg.modules || mods.map((m) => m.id));
    const history = snap.history || [];

    root.innerHTML = `
      <div id="bk-task-banner"></div>

      <div id="bk-pane-config" class="${activeTab === "config" ? "" : "hidden"}">
        <div class="grid-3">
          <div class="metric-card">
            <div class="metric-label"><span>最近备份状态</span>${meta.last_status ? statusBadge(meta.last_status) : `<span class="badge">尚未执行</span>`}</div>
            <div class="metric-val" style="font-size:16px">${esc(fmtTime(meta.last_run_at))}</div>
            <div class="metric-sub">下次定时：${esc(cfg.schedule_enabled ? fmtTime(meta.next_run_at) : "未开启")}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label"><span>临时空间与估算体积</span></div>
            <div class="metric-val" style="font-size:18px">${esc(fmtBytes(snap.free_disk_bytes))} 可用</div>
            <div class="metric-sub">当前待备数据约 ${esc(fmtBytes(snap.estimated_size_bytes))}</div>
          </div>
          <div class="metric-card ${snap.heavy_lock?.busy ? "is-warn" : ""}">
            <div class="metric-label"><span>重任务错峰互斥锁</span><span class="badge ${snap.heavy_lock?.busy ? "warn" : "ok"}">${snap.heavy_lock?.busy ? "占用中" : "空闲"}</span></div>
            <div class="metric-val" style="font-size:16px">${snap.heavy_lock?.busy ? esc(snap.heavy_lock.owner) : "可随时备份"}</div>
            <div class="metric-sub">与 Chromium 保活 / Aria2 下载错峰防 OOM</div>
          </div>
        </div>

        <div class="grid-2" style="align-items:start">
          <div class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">加密密码、定时与模块范围</h2>
                <p class="card-sub">全部 SQLite 库自动执行原生纯 Go 在线热备（无外部 sqlite3 依赖）。</p>
              </div>
            </div>

            <div class="field">
              <label for="bk-pw-input">AES-256 备份加密密码 ${cfg.has_password ? `<span class="badge badge-ok">已设置（留空保留）</span>` : `<span class="badge badge-warn">未设置</span>`}</label>
              <input type="password" class="input" id="bk-pw-input" placeholder="${cfg.has_password ? "留空保持原密码；修改需 ≥12 位强密码" : "≥12 位，含大小写/数字/符号至少 3 类"}" autocomplete="new-password" />
              <div id="bk-pw-strength" class="td-muted" style="font-size:12px;margin-top:4px;"></div>
            </div>

            <div class="form-2">
              <div class="field">
                <label for="bk-keep-count">最大保留份数（超额自动清理）</label>
                <input type="number" class="input" id="bk-keep-count" min="1" max="90" value="${Number(cfg.keep_count || 7)}" />
              </div>
              <div class="field">
                <label for="bk-sched-mode">定时周期</label>
                <select class="input" id="bk-sched-mode">
                  <option value="daily" ${cfg.schedule_mode === "daily" ? "selected" : ""}>每天</option>
                  <option value="weekly" ${cfg.schedule_mode === "weekly" ? "selected" : ""}>每周</option>
                  <option value="monthly" ${cfg.schedule_mode === "monthly" ? "selected" : ""}>每月</option>
                  <option value="custom" ${cfg.schedule_mode === "custom" ? "selected" : ""}>自定义间隔（小时）</option>
                </select>
              </div>
            </div>

            <div class="switch-row" style="flex-wrap:wrap">
              <label style="display:flex;gap:8px;align-items:center;cursor:pointer;">
                <input type="checkbox" id="bk-sched-enabled" style="width:auto" ${cfg.schedule_enabled ? "checked" : ""} />
                <strong>启用定时自动加密备份</strong>
              </label>
              <span id="bk-sched-detail" style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                <input type="number" class="input mono" id="bk-sched-hour" min="0" max="23" value="${Number(cfg.hour ?? 3)}" style="width:68px;" /> 点
                <input type="number" class="input mono" id="bk-sched-min" min="0" max="59" value="${Number(cfg.minute ?? 30)}" style="width:68px;" /> 分
                <select class="input" id="bk-sched-dow" style="width:auto;display:${cfg.schedule_mode === "weekly" ? "inline-block" : "none"};">
                  ${["周日","周一","周二","周三","周四","周五","周六"].map((l, i) => `<option value="${i}" ${Number(cfg.day_of_week || 0) === i ? "selected" : ""}>${l}</option>`).join("")}
                </select>
                <input type="number" class="input mono" id="bk-sched-dom" min="1" max="28" value="${Number(cfg.day_of_month || 1)}" style="width:72px;display:${cfg.schedule_mode === "monthly" ? "inline-block" : "none"};" title="每月几号(1-28)" />
                <input type="number" class="input mono" id="bk-sched-every" min="1" max="720" value="${Number(cfg.custom_every_hrs || 24)}" style="width:80px;display:${cfg.schedule_mode === "custom" ? "inline-block" : "none"};" title="每隔多少小时" />
              </span>
            </div>

            <div class="adv-panel is-compact" data-adv-panel style="margin-top:10px">
              <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
                <span class="adv-panel-arrow" aria-hidden="true">▸</span>
                <span class="adv-panel-label">选择默认纳入备份的模块（已勾选 ${checkedMods.size} / ${mods.length}）</span>
              </button>
              <div class="adv-panel-body">
                <div style="display:grid;gap:8px;margin-bottom:8px">
                  ${mods.map((m) => `
                    <label style="display:flex;gap:8px;align-items:flex-start;padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg);cursor:pointer;">
                      <input type="checkbox" class="bk-mod-cb" value="${esc(m.id)}" ${checkedMods.has(m.id) ? "checked" : ""} style="width:auto;margin-top:3px;" />
                      <span>
                        <strong style="font-size:13px;">${esc(m.label)}</strong><br/>
                        <span class="td-muted" style="font-size:12px;">${esc(m.description)}</span>
                      </span>
                    </label>
                  `).join("")}
                </div>
              </div>
            </div>

            <div class="btn-row" style="margin-top:14px">
              <button type="button" class="btn btn-primary" id="bk-save-cfg">保存全部备份与目的地配置</button>
            </div>
          </div>

          <div style="display:grid;gap:14px">
            <div class="card">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px">
                <h2 class="card-title">GitHub 私有加密仓库</h2>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;font-size:13px">
                  <input type="checkbox" id="bk-gh-enabled" style="width:auto" ${gh.enabled ? "checked" : ""} /> 启用
                </label>
              </div>
              <p class="td-muted" style="font-size:12px;margin:0 0 10px">上传至 Releases 并自动轮转清理；仓库内增量追加 <code>BACKUP_LOG.md</code>。</p>
              <div class="form-2">
                <div class="field">
                  <label for="bk-gh-owner">Owner（用户名/组织）</label>
                  <input type="text" class="input" id="bk-gh-owner" value="${esc(gh.owner || "")}" placeholder="如 yourname" />
                </div>
                <div class="field">
                  <label for="bk-gh-repo">私有仓库名</label>
                  <input type="text" class="input" id="bk-gh-repo" value="${esc(gh.repo || "")}" placeholder="如 vpshub-backups" />
                </div>
              </div>
              <div class="field">
                <label for="bk-gh-token">Personal Access Token ${gh.has_token ? `<span class="badge badge-ok">已保存（留空保留）</span>` : ""}</label>
                <input type="password" class="input" id="bk-gh-token" placeholder="需 repo / Contents + Releases 写权限" autocomplete="new-password" />
              </div>
              <div class="form-2">
                <div class="field">
                  <label for="bk-gh-log">日志文件</label>
                  <input type="text" class="input" id="bk-gh-log" value="${esc(gh.log_path || "BACKUP_LOG.md")}" />
                </div>
                <div class="field">
                  <label for="bk-gh-branch">分支（可留空默认）</label>
                  <input type="text" class="input" id="bk-gh-branch" value="${esc(gh.branch || "")}" placeholder="main" />
                </div>
              </div>
              <div class="btn-row">
                <button type="button" class="btn btn-sm" id="bk-gh-test">测试连通性</button>
              </div>
            </div>

            <div class="card">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:4px">
                <h2 class="card-title">FTP / FTPS（适配 Alwaysdata）</h2>
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;font-size:13px">
                  <input type="checkbox" id="bk-ftp-enabled" style="width:auto" ${ftp.enabled ? "checked" : ""} /> 启用
                </label>
              </div>
              <p class="td-muted" style="font-size:12px;margin:0 0 10px">纯 Go 实现，内置控制/数据连接 TLS 会话复用（防 Alwaysdata 522 报错）。</p>
              <div class="form-2">
                <div class="field">
                  <label for="bk-ftp-proto">协议</label>
                  <select class="input" id="bk-ftp-proto">
                    <option value="ftps" ${ftp.protocol === "ftps" ? "selected" : ""}>显式 FTPS (AUTH TLS，推荐)</option>
                    <option value="ftps-implicit" ${ftp.protocol === "ftps-implicit" ? "selected" : ""}>隐式 FTPS (990)</option>
                    <option value="ftp" ${ftp.protocol === "ftp" ? "selected" : ""}>明文 FTP（不推荐）</option>
                  </select>
                </div>
                <div class="field">
                  <label for="bk-ftp-port">端口</label>
                  <input type="number" class="input" id="bk-ftp-port" value="${Number(ftp.port || 21)}" />
                </div>
              </div>
              <div class="field">
                <label for="bk-ftp-host">主机地址</label>
                <input type="text" class="input" id="bk-ftp-host" value="${esc(ftp.host || "")}" placeholder="如 ftp-xxx.alwaysdata.net" />
              </div>
              <div class="form-2">
                <div class="field">
                  <label for="bk-ftp-user">用户名</label>
                  <input type="text" class="input" id="bk-ftp-user" value="${esc(ftp.username || "")}" />
                </div>
                <div class="field">
                  <label for="bk-ftp-pass">密码 ${ftp.has_password ? `<span class="badge badge-ok">已保存</span>` : ""}</label>
                  <input type="password" class="input" id="bk-ftp-pass" placeholder="留空保留原密码" autocomplete="new-password" />
                </div>
              </div>
              <div class="field">
                <label for="bk-ftp-dir">远端存放目录</label>
                <div style="display:flex;gap:8px;">
                  <input type="text" class="input" id="bk-ftp-dir" value="${esc(ftp.remote_dir || "/backups/vpshub")}" style="flex:1;" />
                  <button type="button" class="btn btn-sm" id="bk-ftp-browse">📂 浏览并选择</button>
                </div>
              </div>
              <div style="display:flex;gap:10px;align-items:center;margin-bottom:10px;flex-wrap:wrap;">
                <input type="text" class="input" id="bk-ftp-log" value="${esc(ftp.log_path || "BACKUP_LOG.md")}" style="width:160px;" title="增量日志文件名" />
                <label style="display:flex;gap:6px;align-items:center;font-size:12px;cursor:pointer;">
                  <input type="checkbox" id="bk-ftp-insecure" style="width:auto" ${ftp.insecure_skip_verify ? "checked" : ""} /> 跳过自签证书校验
                </label>
              </div>
              <div class="btn-row">
                <button type="button" class="btn btn-sm" id="bk-ftp-test">测试连通性</button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div id="bk-pane-restore" class="${activeTab === "restore" ? "" : "hidden"}">
        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">按需勾选回滚 &amp; 新机一键搬家向导</h2>
              <p class="card-sub">拉取历史加密版本 → 输入密码校验预览 → 自由勾选要恢复的模块 → 自动补装缺失软件并替换新机 IPv4 → 输出自检报告与 DNS 修改清单。</p>
            </div>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px;">
            <select class="input" id="bk-ver-src" style="width:auto;">
              <option value="all">全部已配置来源</option>
              <option value="github">仅 GitHub 私有仓库</option>
              <option value="ftp">仅 FTP / FTPS</option>
            </select>
            <button type="button" class="btn btn-sm btn-primary" id="bk-load-vers">拉取历史版本列表</button>
          </div>
          <div id="bk-vers-box">${renderVersionsBox()}</div>
          <div id="bk-restore-step2" style="margin-top:12px;">${renderRestoreStep2()}</div>
          <div id="bk-restore-report">${renderRestoreReportHTML(lastRestoreReport)}</div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">最近备份与还原历史</h2>
              <p class="card-sub">记录文件大小、SHA-256 摘要及执行结果。</p>
            </div>
            <span class="badge">${history.length} 条记录</span>
          </div>
          ${history.length === 0 ? `<div class="empty-box">暂无执行记录。</div>` : `
            <div class="table-wrap">
              <table>
                <thead><tr><th>时间</th><th>类型</th><th>状态</th><th>文件 / 大小</th><th>SHA-256</th><th>摘要</th></tr></thead>
                <tbody>
                  ${history.map((h) => `
                    <tr>
                      <td style="white-space:nowrap;">${esc(fmtTime(h.started_at))}</td>
                      <td>${h.kind === "restore" ? "还原" : h.trigger_mode === "scheduled" ? "定时备份" : "手动备份"}</td>
                      <td>${statusBadge(h.status)}</td>
                      <td><div><code>${esc(h.archive_name || "—")}</code></div><div class="td-muted" style="font-size:12px;">${esc(h.size_bytes ? fmtBytes(h.size_bytes) : "")}</div></td>
                      <td>${h.sha256 ? `<code title="${esc(h.sha256)}">${esc(h.sha256.slice(0, 12))}...</code>` : "—"}</td>
                      <td style="font-size:12px;">${esc(h.summary || "")}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            </div>
          `}
        </div>
      </div>
    `;

    bindAdvPanels(root);
    if (snap.active_task) updateTaskBanner(snap.active_task);

    // 绑定事件
    const pwInput = document.getElementById("bk-pw-input");
    const pwHint = document.getElementById("bk-pw-strength");
    pwInput?.addEventListener("input", () => {
      const val = pwInput.value || "";
      if (!val) {
        pwHint.textContent = "";
        return;
      }
      const r = checkPasswordStrength(val);
      pwHint.textContent = r.message;
      pwHint.style.color = r.valid ? "#3fb950" : "#f85149";
    });

    document.getElementById("bk-sched-mode")?.addEventListener("change", (e) => {
      const v = e.target.value;
      document.getElementById("bk-sched-dow").style.display = v === "weekly" ? "inline-block" : "none";
      document.getElementById("bk-sched-dom").style.display = v === "monthly" ? "inline-block" : "none";
      document.getElementById("bk-sched-every").style.display = v === "custom" ? "inline-block" : "none";
    });

    document.getElementById("bk-gh-test")?.addEventListener("click", async () => {
      const cfgNow = readFormConfig().github;
      try {
        const res = await apiPost("/api/backup/github/test", cfgNow);
        const info = res.result || {};
        if (info.warning) toast(info.warning, "warn", 6000);
        else toast(`GitHub 私有仓库连接成功：${info.full_name}`, "ok", 4000);
      } catch (err) {
        toast(err.message || "GitHub 连通测试失败", "danger", 5000);
      }
    });

    document.getElementById("bk-ftp-test")?.addEventListener("click", async () => {
      const cfgNow = readFormConfig().ftp;
      try {
        const res = await apiPost("/api/backup/ftp/test", cfgNow);
        toast(res.message || "FTP/FTPS 连通测试成功", "ok", 4000);
      } catch (err) {
        toast(err.message || "FTP/FTPS 连通测试失败", "danger", 5000);
      }
    });

    document.getElementById("bk-ftp-browse")?.addEventListener("click", () => {
      const ftpCfg = readFormConfig().ftp;
      if (!ftpCfg.host || !ftpCfg.username) {
        toast("请先填写 FTP/FTPS 主机地址与用户名", "warn");
        return;
      }
      openFTPDirPicker(ftpCfg, (chosen) => {
        const input = document.getElementById("bk-ftp-dir");
        if (input) input.value = chosen;
        toast(`已选定远端目录：${chosen}`, "ok");
      });
    });

    document.getElementById("bk-save-cfg")?.addEventListener("click", async () => {
      const payload = readFormConfig();
      const newPw = document.getElementById("bk-pw-input")?.value || "";
      const doSave = async (pw, confirmed) => {
        try {
          if (pw) {
            payload.password = pw;
            payload.password_confirm = confirmed;
          }
          await apiPut("/api/backup/config", payload);
          toast("备份配置已保存", "ok");
          await load(false);
        } catch (err) {
          toast(err.message || "保存失败", "danger", 5000);
        }
      };

      if (newPw) {
        const chk = checkPasswordStrength(newPw);
        if (!chk.valid) {
          toast(chk.message, "danger", 5000);
          return;
        }
        showPasswordConfirmModal(newPw, () => doSave(newPw, true));
      } else {
        await doSave("", false);
      }
    });

    document.getElementById("bk-load-vers")?.addEventListener("click", async () => {
      const src = document.getElementById("bk-ver-src")?.value || "all";
      const box = document.getElementById("bk-vers-box");
      if (box) box.innerHTML = `<span class="td-muted">正在拉取历史备份列表...</span>`;
      try {
        const res = await apiGet(`/api/backup/versions?source=${encodeURIComponent(src)}`);
        versions = res.versions || [];
        if (res.warnings?.length) toast(res.warnings.join("；"), "warn", 5000);
        selectedVersion = null;
        inspectedManifest = null;
        render();
      } catch (err) {
        toast(err.message || "拉取历史版本失败", "danger");
        if (box) box.innerHTML = `<div class="alert danger">${esc(err.message)}</div>`;
      }
    });

    bindVersionEvents();
    bindRestoreEvents();
    bindCopyDNS();
  }

  function renderVersionsBox() {
    if (!versions.length) {
      return `<div class="td-muted" style="font-size:13px;">点击上方「拉取历史版本列表」查看 GitHub Releases 或 FTP/FTPS 中的加密备份包。</div>`;
    }
    return `
      <div class="table-wrap">
        <table class="table">
          <thead><tr><th>选择</th><th>来源</th><th>文件名</th><th>大小</th><th>时间</th></tr></thead>
          <tbody>
            ${versions.map((v, idx) => `
              <tr>
                <td><input type="radio" name="bk-ver-pick" value="${idx}" ${selectedVersion && selectedVersion.id === v.id && selectedVersion.source === v.source ? "checked" : ""} /></td>
                <td><span class="badge">${esc(v.source.toUpperCase())}</span></td>
                <td><code>${esc(v.name)}</code>${v.tag ? ` <span class="td-muted">(${esc(v.tag)})</span>` : ""}</td>
                <td>${esc(fmtBytes(v.size_bytes))}</td>
                <td>${esc(fmtTime(v.created_at))}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderRestoreStep2() {
    if (!selectedVersion) return "";
    const mods = inspectedManifest?.modules || [];
    return `
      <div style="padding:12px;border:1px solid #30363d;border-radius:8px;background:#0d1117;">
        <div style="margin-bottom:8px;"><strong>已选备份包：</strong><code>${esc(selectedVersion.name)}</code>（${esc(selectedVersion.source.toUpperCase())}）</div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
          <input type="password" class="input" id="bk-restore-pw" placeholder="输入该备份包对应的 AES-256 解密密码" style="flex:1;min-width:220px;" />
          <button type="button" class="btn btn-sm" id="bk-inspect-btn">校验并预览内容</button>
        </div>
        ${inspectedManifest ? `
          <div class="alert ok" style="margin-top:10px;">
            校验通过！备份时间：${esc(fmtTime(inspectedManifest.created_at))} ｜ 源主机：<code>${esc(inspectedManifest.hostname)}</code> ｜ 旧 IP：<code>${esc(inspectedManifest.public_ip || "无")}</code>
            ${inspectedManifest.installed_apps?.length ? `<br/>检测到已用软件：<code>${esc(inspectedManifest.installed_apps.join(", "))}</code>` : ""}
          </div>
          <div style="margin-top:10px;">
            <strong>勾选要恢复的模块：</strong>
            <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:6px;">
              ${mods.map((m) => `
                <label style="display:flex;gap:6px;align-items:center;cursor:pointer;">
                  <input type="checkbox" class="bk-res-mod" value="${esc(m)}" checked />
                  <span>${esc(m)}</span>
                </label>
              `).join("")}
            </div>
          </div>
          <div style="display:flex;gap:14px;flex-wrap:wrap;margin-top:10px;font-size:13px;">
            <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" id="bk-res-autoinstall" checked /> 自动补装新机缺失软件</label>
            <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" id="bk-res-replaceip" checked /> 自动探测新机公网 IPv4 并替换旧 IP</label>
            <label style="display:flex;gap:6px;align-items:center;cursor:pointer;"><input type="checkbox" id="bk-res-startsvc" checked /> 按依赖顺序启动/重载服务并自检</label>
          </div>
          <div style="margin-top:12px;">
            <button type="button" class="btn btn-primary btn-sm" id="bk-exec-restore">开始执行还原</button>
          </div>
        ` : ""}
      </div>
    `;
  }

  function bindVersionEvents() {
    document.querySelectorAll('input[name="bk-ver-pick"]').forEach((r) => {
      r.addEventListener("change", () => {
        selectedVersion = versions[Number(r.value)] || null;
        inspectedManifest = null;
        render();
      });
    });
  }

  function bindRestoreEvents() {
    document.getElementById("bk-inspect-btn")?.addEventListener("click", async () => {
      const pw = document.getElementById("bk-restore-pw")?.value || "";
      if (!pw) return toast("请输入解密密码", "warn");
      try {
        toast("正在下载并流式校验加密包...", "info");
        const res = await apiPost("/api/backup/inspect", {
          source: selectedVersion.source,
          id: selectedVersion.id,
          name: selectedVersion.name,
          password: pw,
        });
        inspectedManifest = res.manifest;
        const pwVal = pw;
        render();
        const pwEl = document.getElementById("bk-restore-pw");
        if (pwEl) pwEl.value = pwVal;
        toast("加密包校验通过，请勾选要恢复的模块", "ok");
      } catch (err) {
        toast(err.message || "解密校验失败", "danger", 5500);
      }
    });

    document.getElementById("bk-exec-restore")?.addEventListener("click", async () => {
      const pw = document.getElementById("bk-restore-pw")?.value || "";
      const mods = [...document.querySelectorAll(".bk-res-mod:checked")].map((el) => el.value);
      if (!pw) return toast("请先输入解密密码", "warn");
      if (!mods.length) return toast("请至少勾选一个要恢复的模块", "warn");
      const reqPayload = {
        source: selectedVersion.source,
        id: selectedVersion.id,
        name: selectedVersion.name,
        password: pw,
        modules: mods,
        auto_install_app: Boolean(document.getElementById("bk-res-autoinstall")?.checked),
        replace_ip: Boolean(document.getElementById("bk-res-replaceip")?.checked),
        start_services: Boolean(document.getElementById("bk-res-startsvc")?.checked),
      };
      lastRestoreReq = reqPayload;
      try {
        const res = await apiPost("/api/backup/restore", reqPayload);
        if (res.task) {
          snap.active_task = res.task;
          updateTaskBanner(res.task);
          pollTask(res.task.id);
        }
        toast("已开始执行还原任务", "info");
      } catch (err) {
        toast(err.message || "启动还原失败", "danger", 5500);
      }
    });
  }

  function bindCopyDNS() {
    document.getElementById("bk-copy-dns")?.addEventListener("click", async () => {
      const lines = (lastRestoreReport?.dns_checklist || []).map((d) => `${d.domain} (${d.role}) -> A ${d.new_ip}`);
      try {
        await navigator.clipboard.writeText(lines.join("\n"));
        toast("已复制全部 DNS 修改清单", "ok");
      } catch {
        toast("复制失败，请手动选中表格复制", "warn");
      }
    });
  }

  load(false);

  return () => {
    disposed = true;
    stopPoll();
    closeModal();
  };
}
