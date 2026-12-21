import { apiGet, apiPost } from "../api.js";
import { closeModal, confirmDialog, copyText, esc, openModal, toast } from "../ui.js";

function sourceLabel(src) {
  if (src === "alwaysdata") return "Alwaysdata 官方镜像";
  if (src === "github") return "GitHub Releases";
  if (src === "apt") return "系统 APT 官方源";
  return src || "未知";
}

function precheckBadge(status) {
  if (status === "ok") return `<span class="badge ok"><i class="dot"></i>自检通过</span>`;
  if (status === "warn") return `<span class="badge warn"><i class="dot"></i>低配提醒</span>`;
  if (status === "block") return `<span class="badge danger"><i class="dot"></i>环境拦截</span>`;
  return `<span class="badge">待检测</span>`;
}

function appStatusBadge(app) {
  if (!app.installed) {
    return `<span class="badge">未安装</span>`;
  }
  if (app.has_service) {
    if (app.running) {
      return `<span class="badge ok"><i class="dot"></i>运行中</span>`;
    }
    if (!app.config_ready) {
      return `<span class="badge accent"><i class="dot"></i>已安装（待配置）</span>`;
    }
    return `<span class="badge warn"><i class="dot"></i>已停止</span>`;
  }
  return `<span class="badge ok"><i class="dot"></i>已安装</span>`;
}

function fmtMB(mb) {
  const n = Number(mb) || 0;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} GB`;
  return `${Math.round(n)} MB`;
}

const STORE_GROUPS = [
  {
    id: "base_web",
    label: "底座与建站",
    description: "建站与证书核心组件（Caddy 随仓库快照维护、PHP 8.3 静态编译含 WebP、acme.sh 独立申请续签证书）。",
    appIds: ["caddy", "php", "acme"],
  },
  {
    id: "proxy_routing",
    label: "代理与分流",
    description: "TCP 443 核心代理底座（Xray）、UDP 高速抗审查（Hysteria 2）与固定版 dae 透明分流。",
    appIds: ["xray", "hysteria", "dae"],
  },
  {
    id: "drive_dl",
    label: "网盘与下载",
    description: "Telegram 网盘底座、专版 Rclone、OpenList 静态版、Aria2 与可选本机轻量 PostgreSQL。",
    appIds: ["teldrive", "rclone", "openlist", "aria2", "postgresql"],
  },
  {
    id: "keepalive",
    label: "保活环境",
    description: "定时无头浏览器保活所需依赖；低内存主机必须先开启 ≥ 2GB Swap。",
    appIds: ["chromium"],
  },
];

function resolveStoreGroup(app) {
  const hit = STORE_GROUPS.find((g) => g.appIds.includes(app.id));
  if (hit) return hit.id;
  if (app.category === "proxy") return "proxy_routing";
  if (app.category === "drive") return "drive_dl";
  if (app.category === "keepalive") return "keepalive";
  return "base_web";
}

export function renderAppstorePage(container, { navigate } = {}) {
  let disposed = false;
  let storeData = null;
  let activeCategory = "all";

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>软件商城</h1>
        <p class="page-desc">用什么装什么，保持低内存不臃肿。所有静态安装包均强制通过 Ed25519 验签与 SHA-256 校验，首选源失败绝不静默切换。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="as-refresh">↻ 刷新状态</button>
        <button type="button" class="btn btn-sm" id="as-goto-source">更改默认源</button>
      </div>
    </div>

    <div id="as-summary"></div>
    <div class="pill-tabs" id="as-cat-pills" role="tablist" aria-label="软件分类"></div>
    <div id="as-body">
      <div class="card"><span class="td-muted">正在检测本机硬件、软件状态与前置条件...</span></div>
    </div>
    <div id="as-drawer-root"></div>
  `;

  document.getElementById("as-refresh")?.addEventListener("click", () => loadApps(true));
  document.getElementById("as-goto-source")?.addEventListener("click", () => {
    if (typeof navigate === "function") navigate("system/entry");
  });

  async function loadApps(showToast = false) {
    try {
      const res = await apiGet("/api/appstore/apps");
      if (disposed) return;
      storeData = res;
      renderAll();
      if (showToast) toast("已刷新软件商城与环境自检状态", "ok", 2200);
    } catch (err) {
      if (disposed) return;
      document.getElementById("as-body").innerHTML = `
        <div class="alert danger">加载软件商城失败：${esc(err.message)}</div>
      `;
    }
  }

  function renderAll() {
    if (!storeData) return;
    const host = storeData.host || {};
    const pref = storeData.preferred_source || "alwaysdata";
    const apps = storeData.apps || [];

    const summaryEl = document.getElementById("as-summary");
    summaryEl.innerHTML = `
      <div class="card as-host-bar">
        <div class="kv-grid">
          <div>
            <div class="kv-k">当前默认下载源</div>
            <div class="kv-v" style="color:var(--accent)">${esc(sourceLabel(pref))}</div>
          </div>
          <div>
            <div class="kv-k">物理内存 / Swap</div>
            <div class="kv-v">${esc(fmtMB(host.mem_total_mb))} / ${esc(fmtMB(host.swap_total_mb))}</div>
          </div>
          <div>
            <div class="kv-k">可用磁盘 / 架构</div>
            <div class="kv-v">${esc(fmtMB(host.disk_free_mb))} / ${esc(host.arch || "-")}</div>
          </div>
          <div>
            <div class="kv-k">内核版本 / BTF</div>
            <div class="kv-v">${esc(host.kernel_release || "-")} · ${host.has_btf ? "支持" : (host.is_openvz ? "OpenVZ" : "未检测到")}</div>
          </div>
        </div>
      </div>
    `;

    const grouped = STORE_GROUPS.map((g) => ({
      ...g,
      apps: apps.filter((a) => resolveStoreGroup(a) === g.id),
    })).filter((g) => g.apps.length > 0);

    const pillsEl = document.getElementById("as-cat-pills");
    const pillItems = [
      { id: "all", label: "全部软件", count: apps.length },
      ...grouped.map((g) => ({ id: g.id, label: g.label, count: g.apps.length })),
    ];
    pillsEl.innerHTML = pillItems
      .map(
        (p) =>
          `<button type="button" class="pill-tab ${activeCategory === p.id ? "active" : ""}" role="tab" aria-selected="${activeCategory === p.id}" data-cat="${esc(p.id)}">${esc(p.label)} <span class="pill-tab-badge">${p.count}</span></button>`
      )
      .join("");
    pillsEl.querySelectorAll(".pill-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeCategory = btn.dataset.cat || "all";
        renderAll();
      });
    });

    const bodyEl = document.getElementById("as-body");
    const visibleGroups = activeCategory === "all" ? grouped : grouped.filter((g) => g.id === activeCategory);
    bodyEl.innerHTML = visibleGroups
      .map((grp) => {
        const list = grp.apps;
        return `
          <section class="as-section">
            <div class="as-section-head">
              <h2>${esc(grp.label)}</h2>
              <p>${esc(grp.description)}</p>
            </div>
            <div class="as-grid ${list.length === 1 ? "is-single" : ""}">
              ${list.map(renderAppCard).join("")}
            </div>
          </section>
        `;
      })
      .join("");

    bindCardEvents(bodyEl);
  }

  function renderAppCard(app) {
    const pre = app.precheck || { status: "ok", summary: "" };
    const showPrecheckBox = pre.status === "warn" || pre.status === "block" || Boolean(app.precheck_type);
    const verDisplay = app.installed && app.installed_version ? app.installed_version : app.target_version;
    const rssText = app.running && app.memory_rss_mb > 0 ? `<span class="badge">内存 ${esc(app.memory_rss_mb.toFixed(1))} MB</span>` : "";

    const flags = [];
    if (app.pinned) flags.push(`<span class="badge accent">锁死版本</span>`);
    if (app.flavor === "musl") flags.push(`<span class="badge">musl 静态</span>`);
    if (app.flavor === "spc-musl-static" || app.flavor === "alpine-musl-static") flags.push(`<span class="badge">CI 静态编译</span>`);
    if (app.install_kind === "apt") flags.push(`<span class="badge">系统 APT</span>`);
    if (app.upgrade_allowed) flags.push(`<span class="badge ok">允许受控升级</span>`);

    const canInstall = !app.installed && pre.status !== "block";
    const installDisabledTitle = pre.status === "block" ? `title="${esc(pre.summary)}"` : "";

    const actions = [];
    if (!app.installed) {
      actions.push(`<button type="button" class="btn btn-sm btn-primary" data-act="install" data-id="${esc(app.id)}" ${canInstall ? "" : "disabled"} ${installDisabledTitle}>一键安装</button>`);
    } else {
      if (app.has_service) {
        if (app.running) {
          actions.push(`<button type="button" class="btn btn-sm" data-act="service" data-op="restart" data-id="${esc(app.id)}">重启</button>`);
          actions.push(`<button type="button" class="btn btn-sm" data-act="service" data-op="stop" data-id="${esc(app.id)}">停止</button>`);
        } else {
          actions.push(`<button type="button" class="btn btn-sm btn-primary" data-act="service" data-op="start" data-id="${esc(app.id)}">启动</button>`);
        }
        actions.push(`<button type="button" class="btn btn-sm" data-act="logs" data-id="${esc(app.id)}">查看日志</button>`);
      }
      if (app.upgrade_allowed) {
        actions.push(`<button type="button" class="btn btn-sm btn-accent" data-act="check-upgrade" data-id="${esc(app.id)}">检查升级</button>`);
      }
      if (!app.is_base) {
        actions.push(`<button type="button" class="btn btn-sm btn-danger" data-act="uninstall" data-id="${esc(app.id)}">卸载</button>`);
      }
    }

    const precheckAlertClass = pre.status === "block" ? "danger" : pre.status === "warn" ? "warn" : "ok";
    const jumpSwapBtn =
      pre.action_target === "dashboard"
        ? `<div style="margin-top:8px"><button type="button" class="btn btn-sm btn-accent" data-act="goto-dashboard">${esc(pre.action_label || "前往首页处理")}</button></div>`
        : "";

    return `
      <article class="as-card ${pre.status === "block" && !app.installed ? "is-blocked" : ""}">
        <div class="as-card-top">
          <div>
            <div class="as-card-title">${esc(app.name)}</div>
            <div class="as-card-ver mono">${app.installed ? "当前" : "目标"}：${esc(verDisplay)}</div>
          </div>
          <div class="as-status-stack">
            ${appStatusBadge(app)}
            ${rssText}
          </div>
        </div>

        <div class="as-flags">${flags.join("")}</div>

        <p class="as-desc">${esc(app.description)}</p>
        <p class="as-tip">${esc(app.plain_tip)}</p>

        ${
          showPrecheckBox
            ? `<div class="as-precheck alert ${precheckAlertClass}">
                <div class="as-precheck-head">${precheckBadge(pre.status)} <strong>前置环境检测</strong></div>
                <div>${esc(pre.summary)}</div>
                ${jumpSwapBtn}
              </div>`
            : ""
        }

        <div class="as-card-foot">
          <div class="btn-group">${actions.join("")}</div>
          ${app.next_phase_hint ? `<span class="as-phase-note">${esc(app.next_phase_hint)}</span>` : ""}
        </div>
      </article>
    `;
  }

  function findApp(id) {
    return (storeData?.apps || []).find((a) => a.id === id);
  }

  function bindCardEvents(root) {
    root.querySelectorAll("[data-act='goto-dashboard']").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (typeof navigate === "function") navigate("dashboard");
      });
    });

    root.querySelectorAll("[data-act='install']").forEach((btn) => {
      btn.addEventListener("click", () => {
        const app = findApp(btn.dataset.id);
        if (!app) return;
        startInstall(app, { sourceOverride: "", confirmRisk: false });
      });
    });

    root.querySelectorAll("[data-act='service']").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const app = findApp(btn.dataset.id);
        const op = btn.dataset.op;
        if (!app || !op) return;
        btn.disabled = true;
        try {
          await apiPost(`/api/appstore/apps/${encodeURIComponent(app.id)}/action`, { action: op });
          toast(`已对 ${app.name} 执行 ${op}`, "ok");
          await loadApps(false);
        } catch (err) {
          toast(`操作失败：${err.message}`, "danger", 5000);
          btn.disabled = false;
        }
      });
    });

    root.querySelectorAll("[data-act='logs']").forEach((btn) => {
      btn.addEventListener("click", () => {
        const app = findApp(btn.dataset.id);
        if (app) openLogsDrawer(app);
      });
    });

    root.querySelectorAll("[data-act='check-upgrade']").forEach((btn) => {
      btn.addEventListener("click", () => {
        const app = findApp(btn.dataset.id);
        if (app) checkUpgradeFlow(app, "");
      });
    });

    root.querySelectorAll("[data-act='uninstall']").forEach((btn) => {
      btn.addEventListener("click", () => {
        const app = findApp(btn.dataset.id);
        if (app) openUninstallModal(app);
      });
    });
  }

  function showProgressModal(title, statusText, percent, detailsHTML = "") {
    return openModal({
      title,
      closeOnBackdrop: false,
      bodyHTML: `
        <div class="as-progress-step">${esc(statusText)}</div>
        <div class="progress ${percent >= 100 ? "ok" : ""}" style="height:10px;margin:10px 0 12px">
          <i style="width:${Math.max(5, Math.min(100, percent))}%"></i>
        </div>
        ${detailsHTML}
      `,
      footerButtons: [],
    });
  }

  function renderVerifySummary(task) {
    if (!task) return "";
    const switchedBadge = task.temp_switched ? `<span class="badge warn">已临时切源</span>` : "";
    const manifestBadge = task.manifest_verified ? `<span class="badge ok">Ed25519 验签通过</span>` : `<span class="badge">APT / 未验签</span>`;
    const shaBadge = task.sha256_verified ? `<span class="badge ok">SHA-256 校验通过</span>` : "";
    const shaLine = task.sha256 ? `<div class="field-hint mono" style="margin-top:6px;word-break:break-all">SHA-256: ${esc(task.sha256)}</div>` : "";
    return `
      <div class="as-verify-row">
        <span class="badge accent">命中源：${esc(sourceLabel(task.source))}</span>
        ${switchedBadge}
        ${manifestBadge}
        ${shaBadge}
      </div>
      ${shaLine}
    `;
  }

  function askSwitchSourceModal({ title, failedSource, suggestedFallback, reason, onConfirm }) {
    openModal({
      title: title || "下载源连接失败 — 是否临时切换备用源？",
      closeOnBackdrop: false,
      bodyHTML: `
        <div class="alert warn">
          从 <strong>${esc(sourceLabel(failedSource))}</strong> 拉取失败，系统遵循安全与防扣费红线，<strong>绝不会静默自动切换下载源</strong>。
        </div>
        <p style="margin:0 0 10px"><strong>失败原因：</strong>${esc(reason)}</p>
        <p class="field-hint" style="margin:0">如你同意，本次操作将<strong>仅临时</strong>切换到 <strong>${esc(sourceLabel(suggestedFallback))}</strong> 重试，不会修改你在「面板管理与安全」中保存的默认首选源。</p>
      `,
      footerButtons: [
        { label: "取消", onClick: (close) => close() },
        {
          label: `同意临时切换到 ${sourceLabel(suggestedFallback)}`,
          className: "btn-accent",
          onClick: (close) => {
            close();
            onConfirm(suggestedFallback);
          },
        },
      ],
    });
  }

  async function startInstall(app, { sourceOverride, confirmRisk }) {
    // 若前置自检为低配警告且尚未确认风险，先弹大白话确认框
    if (app.precheck?.status === "warn" && app.precheck?.needs_confirm && !confirmRisk) {
      const go = await confirmDialog({
        title: `安装风险提示 — ${app.name}`,
        message: `${app.precheck.summary} 确定仍要在本机继续安装吗？`,
        confirmLabel: "我已知晓风险，继续安装",
      });
      if (!go) return;
      confirmRisk = true;
    }

    const activeLabel = sourceOverride
      ? `临时源：${sourceLabel(sourceOverride)}`
      : app.install_kind === "apt"
        ? "系统 APT 官方源"
        : `默认源：${sourceLabel(storeData?.preferred_source)}`;
    showProgressModal(
      `正在安装 ${app.name}`,
      `正在连接 ${activeLabel} 并执行安全校验与部署...`,
      38,
      `<p class="field-hint" style="margin:0">过程需要拉取软件包并校验 Ed25519 签名与 SHA-256，请勿关闭当前页面。</p>`
    );

    try {
      const res = await apiPost(`/api/appstore/apps/${encodeURIComponent(app.id)}/install`, {
        source_override: sourceOverride || "",
        confirm_risk: Boolean(confirmRisk),
      });
      const task = res.task || {};
      openModal({
        title: `${app.name} 安装完成`,
        bodyHTML: `
          <div class="alert ok">${esc(res.message || task.message || "安装成功")}</div>
          ${renderVerifySummary(task)}
        `,
        footerButtons: [{ label: "完成并刷新", className: "btn-primary", onClick: (close) => close() }],
      });
      await loadApps(false);
    } catch (err) {
      const data = err.data || {};
      if (data.code === "SOURCE_UNREACHABLE" && data.suggested_fallback) {
        askSwitchSourceModal({
          title: `安装 ${app.name} 失败：是否临时切源？`,
          failedSource: data.failed_source || sourceOverride || storeData?.preferred_source,
          suggestedFallback: data.suggested_fallback,
          reason: data.detail || err.message,
          onConfirm: (fallbackSrc) => startInstall(app, { sourceOverride: fallbackSrc, confirmRisk }),
        });
        return;
      }
      const cls = data.code === "SECURITY_VERIFY_FAILED" ? "danger" : "warn";
      openModal({
        title: `${app.name} 安装未完成`,
        bodyHTML: `
          <div class="alert ${cls}">${esc(err.message)}</div>
          ${data.detail ? `<p class="field-hint" style="margin:0">${esc(data.detail)}</p>` : ""}
        `,
        footerButtons: [
          ...(data.action_target === "dashboard"
            ? [{ label: data.action_label || "去首页开 Swap", className: "btn-accent", onClick: (close) => { close(); navigate?.("dashboard"); } }]
            : []),
          { label: "关闭", onClick: (close) => close() },
        ],
      });
    }
  }

  async function checkUpgradeFlow(app, sourceOverride) {
    showProgressModal(`正在检查 ${app.name} 稳定版更新`, `正在从 ${sourceLabel(sourceOverride || storeData?.preferred_source)} 拉取签名清单...`, 40);
    try {
      const res = await apiPost(`/api/appstore/apps/${encodeURIComponent(app.id)}/check-upgrade`, {
        source_override: sourceOverride || "",
      });
      const u = res.upgrade || {};
      openModal({
        title: `检查升级 — ${app.name}`,
        bodyHTML: `
          <div class="alert ${u.has_update ? "info" : "ok"}">${esc(u.message)}</div>
          <div class="as-verify-row">
            <span class="badge accent">命中源：${esc(sourceLabel(u.source))}</span>
            ${u.temp_switched ? `<span class="badge warn">已临时切源</span>` : ""}
            ${u.manifest_verified ? `<span class="badge ok">Ed25519 验签通过</span>` : ""}
          </div>
          <p class="field-hint" style="margin:10px 0 0">升级前会自动备份旧程序，若新版本启动失败将<strong>自动回滚</strong>至旧版本。</p>
        `,
        footerButtons: [
          { label: "关闭", onClick: (close) => close() },
          {
            label: u.has_update ? `立即升级到 ${u.latest_version}` : `重新安装 ${u.latest_version}`,
            className: "btn-primary",
            onClick: (close) => {
              close();
              runUpgradeFlow(app, sourceOverride || "");
            },
          },
        ],
      });
    } catch (err) {
      const data = err.data || {};
      if (data.code === "SOURCE_UNREACHABLE" && data.suggested_fallback) {
        askSwitchSourceModal({
          title: `检查 ${app.name} 升级失败：是否临时切源？`,
          failedSource: data.failed_source || sourceOverride || storeData?.preferred_source,
          suggestedFallback: data.suggested_fallback,
          reason: data.detail || err.message,
          onConfirm: (fallbackSrc) => checkUpgradeFlow(app, fallbackSrc),
        });
        return;
      }
      openModal({
        title: `检查升级失败 — ${app.name}`,
        bodyHTML: `<div class="alert danger">${esc(err.message)}</div>`,
        footerButtons: [{ label: "关闭", onClick: (close) => close() }],
      });
    }
  }

  async function runUpgradeFlow(app, sourceOverride) {
    showProgressModal(
      `正在受控升级 ${app.name}`,
      "正在验签下载、备份旧二进制、原子替换并验收重启...",
      55,
      `<p class="field-hint" style="margin:0">如新版本启动异常，后台会自动回滚并拉起旧版本。</p>`
    );
    try {
      const res = await apiPost(`/api/appstore/apps/${encodeURIComponent(app.id)}/upgrade`, {
        source_override: sourceOverride || "",
      });
      const task = res.task || {};
      openModal({
        title: `${app.name} 升级成功`,
        bodyHTML: `
          <div class="alert ok">${esc(res.message || task.message)}</div>
          ${renderVerifySummary(task)}
        `,
        footerButtons: [{ label: "完成", className: "btn-primary", onClick: (close) => close() }],
      });
      await loadApps(false);
    } catch (err) {
      const data = err.data || {};
      if (data.code === "SOURCE_UNREACHABLE" && data.suggested_fallback) {
        askSwitchSourceModal({
          title: `升级 ${app.name} 失败：是否临时切源？`,
          failedSource: data.failed_source || sourceOverride || storeData?.preferred_source,
          suggestedFallback: data.suggested_fallback,
          reason: data.detail || err.message,
          onConfirm: (fallbackSrc) => runUpgradeFlow(app, fallbackSrc),
        });
        return;
      }
      openModal({
        title: data.rolled_back ? `${app.name} 升级失败（已自动回滚）` : `${app.name} 升级失败`,
        bodyHTML: `
          <div class="alert danger">${esc(err.message)}</div>
          ${data.rolled_back ? `<div class="alert ok" style="margin-bottom:0">已自动还原旧版本程序并重新拉起服务，请查看日志排查原因。</div>` : ""}
        `,
        footerButtons: [
          ...(app.has_service ? [{ label: "查看日志", onClick: (close) => { close(); openLogsDrawer(app); } }] : []),
          { label: "关闭", onClick: (close) => close() },
        ],
      });
      await loadApps(false);
    }
  }

  function openUninstallModal(app) {
    const box = openModal({
      title: `卸载 ${app.name}`,
      bodyHTML: `
        <p style="margin:0 0 12px">确定要停止并卸载 <strong>${esc(app.name)}</strong> 吗？</p>
        <label class="as-checkbox-row">
          <input type="checkbox" id="as-keep-data" checked />
          <span>保留配置文件与数据目录（推荐，方便今后重装恢复；不会删除 <code>/var/www</code> 网站数据）</span>
        </label>
      `,
      footerButtons: [
        { label: "取消", onClick: (close) => close() },
        {
          label: "确认卸载",
          className: "btn-danger",
          onClick: async (close) => {
            const keepData = Boolean(box.querySelector("#as-keep-data")?.checked);
            close();
            try {
              const res = await apiPost(`/api/appstore/apps/${encodeURIComponent(app.id)}/uninstall`, { keep_data: keepData });
              toast(res.message || `已卸载 ${app.name}`, "ok");
              await loadApps(false);
            } catch (err) {
              toast(`卸载失败：${err.message}`, "danger", 5000);
            }
          },
        },
      ],
    });
  }

  async function openLogsDrawer(app) {
    const root = document.getElementById("as-drawer-root");
    if (!root) return;
    let lines = 120;

    const closeDrawer = () => {
      root.innerHTML = "";
    };

    root.innerHTML = `
      <div class="as-drawer-backdrop" id="as-drawer-bg"></div>
      <aside class="as-drawer" role="dialog" aria-label="${esc(app.name)} 日志">
        <div class="as-drawer-head">
          <div>
            <h3>${esc(app.name)} 最近日志</h3>
            <div class="field-hint mono">${esc(app.unit || "")}</div>
          </div>
          <div class="btn-group">
            <select id="as-log-lines" style="width:auto;padding:4px 8px;font-size:12px">
              <option value="80">最近 80 行</option>
              <option value="120" selected>最近 120 行</option>
              <option value="300">最近 300 行</option>
            </select>
            <button type="button" class="btn btn-sm" id="as-log-refresh">刷新</button>
            <button type="button" class="btn btn-sm" id="as-log-copy">复制</button>
            <button type="button" class="btn btn-sm" id="as-log-close">关闭</button>
          </div>
        </div>
        <pre class="as-log-pre" id="as-log-content">正在读取 journalctl 日志...</pre>
      </aside>
    `;

    root.querySelector("#as-drawer-bg")?.addEventListener("click", closeDrawer);
    root.querySelector("#as-log-close")?.addEventListener("click", closeDrawer);
    const contentEl = root.querySelector("#as-log-content");

    const fetchLogs = async () => {
      contentEl.textContent = "正在读取 journalctl 日志...";
      try {
        const res = await apiGet(`/api/appstore/apps/${encodeURIComponent(app.id)}/logs?lines=${lines}`);
        contentEl.textContent = res.logs || "（暂无日志）";
      } catch (err) {
        contentEl.textContent = `读取日志失败：${err.message}`;
      }
    };

    root.querySelector("#as-log-lines")?.addEventListener("change", (e) => {
      lines = Number(e.target.value) || 120;
      fetchLogs();
    });
    root.querySelector("#as-log-refresh")?.addEventListener("click", fetchLogs);
    root.querySelector("#as-log-copy")?.addEventListener("click", () => {
      copyText(contentEl.textContent || "", "已复制服务日志");
    });

    await fetchLogs();
  }

  loadApps(false);

  return () => {
    disposed = true;
    closeModal();
    const drawer = document.getElementById("as-drawer-root");
    if (drawer) drawer.innerHTML = "";
  };
}
