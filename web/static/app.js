import { apiGet, apiPost, setUnauthorizedHandler } from "./api.js";
import { closeModal, esc, svgIcon, toast } from "./ui.js";
import { renderLoginPage } from "./pages/login.js";
import { renderDashboardPage } from "./pages/dashboard.js";
import { renderAppstorePage } from "./pages/appstore.js";
import { renderSitesPage } from "./pages/sites.js";
import { renderProxyPage } from "./pages/proxy.js";
import { renderDrivePage } from "./pages/drive.js";
import { renderKeepalivePage } from "./pages/keepalive.js";
import { renderBackupPage } from "./pages/backup.js";
import { mountFirewallSection } from "./pages/firewall.js";
import { mountNotifySection } from "./pages/notify.js";
import { mountSettingsSection } from "./pages/settings.js";

const NAV_GROUPS = [
  {
    label: "概览",
    items: [
      { id: "dashboard", label: "首页仪表盘", icon: "grid" },
      { id: "appstore", label: "软件商城", icon: "store" },
    ],
  },
  {
    label: "核心服务",
    items: [
      { id: "sites", label: "网站与证书", icon: "globe" },
      { id: "proxy", label: "代理与分流", icon: "bolt" },
      { id: "drive", label: "网盘与下载", icon: "drive" },
      { id: "keepalive", label: "网站自动保活", icon: "pulse" },
    ],
  },
  {
    label: "运维与系统",
    items: [
      { id: "backup", label: "备份与还原", icon: "archive" },
      { id: "system", label: "系统与安全", icon: "shield" },
    ],
  },
];

const ROUTE_META = {
  dashboard: { title: "首页仪表盘" },
  appstore: { title: "软件商城" },
  sites: { title: "网站与证书" },
  proxy: { title: "代理与分流" },
  drive: { title: "网盘与下载" },
  keepalive: { title: "网站自动保活" },
  backup: { title: "备份与还原" },
  system: { title: "系统与安全" },
};

const NAV_IDS = NAV_GROUPS.flatMap((g) => g.items.map((it) => it.id));

const LEGACY_REDIRECTS = {
  certs: { page: "sites", tab: "certs" },
  routing: { page: "proxy", tab: "dae" },
  firewall: { page: "system", tab: "firewall" },
  notify: { page: "system", tab: "notify" },
  settings: { page: "system", tab: "entry" },
};

const VALID_TABS = {
  sites: ["dns", "certs", "list"],
  proxy: ["reality", "hy2", "dae", "traffic"],
  drive: ["teldrive", "rclone", "openlist", "aria2"],
  keepalive: ["status", "alwaysdata", "x10hosting", "custom"],
  backup: ["config", "restore"],
  system: ["firewall", "notify", "entry", "security", "audit"],
};

const DEFAULT_TABS = {
  sites: "dns",
  proxy: "reality",
  drive: "teldrive",
  keepalive: "status",
  backup: "config",
  system: "firewall",
};

const ICONS = {
  grid: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M1 2.75C1 1.784 1.784 1 2.75 1h3.5c.966 0 1.75.784 1.75 1.75v3.5A1.75 1.75 0 0 1 6.25 8h-3.5A1.75 1.75 0 0 1 1 6.25Zm8.5 0C9.5 1.784 10.284 1 11.25 1h2c.966 0 1.75.784 1.75 1.75v3.5A1.75 1.75 0 0 1 13.25 8h-2A1.75 1.75 0 0 1 9.5 6.25ZM1 11.25C1 10.284 1.784 9.5 2.75 9.5h3.5c.966 0 1.75.784 1.75 1.75v2A1.75 1.75 0 0 1 6.25 15h-3.5A1.75 1.75 0 0 1 1 13.25Zm8.5 0c0-.966.784-1.75 1.75-1.75h2c.966 0 1.75.784 1.75 1.75v2A1.75 1.75 0 0 1 13.25 15h-2a1.75 1.75 0 0 1-1.75-1.75Z"/></svg>`,
  store: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M8.75.933a1.75 1.75 0 0 0-1.5 0L2.25 3.31A1.75 1.75 0 0 0 1.25 4.89v6.22a1.75 1.75 0 0 0 1 1.58l5 2.377a1.75 1.75 0 0 0 1.5 0l5-2.377a1.75 1.75 0 0 0 1-1.58V4.89a1.75 1.75 0 0 0-1-1.58Zm-.857 1.355a.25.25 0 0 1 .214 0l4.643 2.207L8 6.75 3.25 4.495ZM2.75 5.915l4.5 2.14v5.172l-4.357-2.071a.25.25 0 0 1-.143-.226Zm6 7.312V8.055l4.5-2.14v5.015a.25.25 0 0 1-.143.226Z"/></svg>`,
  shield: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M7.467.133a1.748 1.748 0 0 1 1.066 0l5.25 1.68A1.75 1.75 0 0 1 15 3.48V7c0 1.566-.32 3.182-1.303 4.682-.983 1.498-2.585 2.813-5.032 3.855a1.697 1.697 0 0 1-1.33 0c-2.447-1.042-4.049-2.357-5.032-3.855C1.32 10.182 1 8.566 1 7V3.48a1.75 1.75 0 0 1 1.217-1.667Z"/></svg>`,
  globe: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M8 0a8 8 0 1 1 0 16A8 8 0 0 1 8 0ZM5.78 8.75a9.64 9.64 0 0 0 1.363 4.177c.255.426.542.832.857 1.215.245-.296.551-.705.857-1.215A9.64 9.64 0 0 0 10.22 8.75Zm4.44-1.5a9.64 9.64 0 0 0-1.363-4.177c-.307-.51-.612-.919-.857-1.215a9.927 9.927 0 0 0-.857 1.215A9.64 9.64 0 0 0 5.78 7.25Zm-5.944 1.5H1.543a6.507 6.507 0 0 0 4.666 5.5c-.123-.181-.24-.365-.352-.552-.715-1.192-1.437-2.874-1.581-4.948Zm-2.733-1.5h2.733c.144-2.074.866-3.756 1.58-4.948.12-.197.237-.381.353-.552a6.507 6.507 0 0 0-4.666 5.5Zm10.181 1.5c-.144 2.074-.866 3.756-1.58 4.948-.12.197-.237.381-.353.552a6.507 6.507 0 0 0 4.666-5.5Zm2.733-1.5a6.507 6.507 0 0 0-4.666-5.5c.123.181.24.365.353.552.714 1.192 1.436 2.874 1.58 4.948Z"/></svg>`,
  cert: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M8 1a5 5 0 0 0-3.2 8.837V15l3.2-1.7 3.2 1.7V9.837A5 5 0 0 0 8 1Zm0 1.5a3.5 3.5 0 1 1 0 7 3.5 3.5 0 0 1 0-7Zm0 1.25a2.25 2.25 0 1 0 0 4.5 2.25 2.25 0 0 0 0-4.5Z"/></svg>`,
  bolt: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M9.504.43a1.516 1.516 0 0 1 2.437 1.713L10.415 5.5h2.123c1.57 0 2.346 1.909 1.22 3.004l-7.34 7.142a1.249 1.249 0 0 1-.871.354h-.302a1.25 1.25 0 0 1-1.157-1.723L5.633 10.5H3.462c-1.57 0-2.346-1.909-1.22-3.004L9.504.429Z"/></svg>`,
  route: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M11 2a2 2 0 1 1 1.732 3H10.5A2.5 2.5 0 0 0 8 7.5v1A4 4 0 0 1 4.268 12.48 2 2 0 1 1 4 10.5a2.5 2.5 0 0 0 2.5-2.5v-1A4 4 0 0 1 10.5 3h2.232A2 2 0 0 1 11 2Z"/></svg>`,
  drive: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M4.406 3.342A5.53 5.53 0 0 1 8 2c2.69 0 4.923 2 5.166 4.579C14.758 6.804 16 8.137 16 9.773 16 11.569 14.502 13 12.687 13H3.781C1.708 13 0 11.366 0 9.318c0-1.763 1.266-3.223 2.942-3.593.143-.863.698-1.723 1.464-2.383Z"/></svg>`,
  pulse: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M6 2a.75.75 0 0 1 .696.471L10 10.731l1.304-3.26A.75.75 0 0 1 12 7h3.25a.75.75 0 0 1 0 1.5h-2.742l-1.812 4.528a.751.751 0 0 1-1.392 0L6 4.77 4.696 8.03A.75.75 0 0 1 4 8.5H.75a.75.75 0 0 1 0-1.5h2.742l1.812-4.529A.751.751 0 0 1 6 2Z"/></svg>`,
  archive: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M0 2.75C0 1.784.784 1 1.75 1h12.5c.966 0 1.75.784 1.75 1.75v1.5A1.75 1.75 0 0 1 14.25 6H1.75A1.75 1.75 0 0 1 0 4.25Zm1.75-.25a.25.25 0 0 0-.25.25v1.5c0 .138.112.25.25.25h12.5a.25.25 0 0 0 .25-.25v-1.5a.25.25 0 0 0-.25-.25ZM1.75 7h12.5a.75.75 0 0 1 .75.75v5.5A1.75 1.75 0 0 1 13.25 15H2.75A1.75 1.75 0 0 1 1 13.25v-5.5A.75.75 0 0 1 1.75 7Zm4.5 2.5a.75.75 0 0 0 0 1.5h3.5a.75.75 0 0 0 0-1.5Z"/></svg>`,
  lock: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M4 4a4 4 0 0 1 8 0v2h.25c.966 0 1.75.784 1.75 1.75v5.5A1.75 1.75 0 0 1 12.25 15h-8.5A1.75 1.75 0 0 1 2 13.25v-5.5C2 6.784 2.784 6 3.75 6H4Zm8.25 3.5h-8.5a.25.25 0 0 0-.25.25v5.5c0 .138.112.25.25.25h8.5a.25.25 0 0 0 .25-.25v-5.5a.25.25 0 0 0-.25-.25ZM10.5 6V4a2.5 2.5 0 1 0-5 0v2Z"/></svg>`,
  mail: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><path d="M1.75 2h12.5c.966 0 1.75.784 1.75 1.75v8.5A1.75 1.75 0 0 1 14.25 14H1.75A1.75 1.75 0 0 1 0 12.25v-8.5C0 2.784.784 2 1.75 2ZM1.5 12.251c0 .138.112.25.25.25h12.5a.25.25 0 0 0 .25-.25V5.809L8.38 9.397a.75.75 0 0 1-.76 0L1.5 5.809v6.442Zm13-8.181v-.32a.25.25 0 0 0-.25-.25H1.75a.25.25 0 0 0-.25.25v.32L8 7.88Z"/></svg>`,
  dot: `<svg class="nav-icon" viewBox="0 0 16 16" fill="currentColor"><circle cx="8" cy="8" r="3" opacity="0.55"/></svg>`,
};

const state = {
  authenticated: false,
  username: "",
  version: "dev",
  authStatus: null,
  currentPage: "dashboard",
  currentTab: "",
  cleanupPage: null,
};

function parseRoute(rawInput) {
  const cleaned = String(rawInput ?? window.location.hash)
    .replace(/^#\/?/, "")
    .trim();
  if (!cleaned) return { page: "dashboard", tab: "", redirected: false };

  const [pathPart, queryPart = ""] = cleaned.split("?");
  const segs = pathPart.split("/").filter(Boolean);
  let page = (segs[0] || "").toLowerCase();
  let tab = (segs[1] || "").toLowerCase();
  let redirected = false;

  if (LEGACY_REDIRECTS[page]) {
    const target = LEGACY_REDIRECTS[page];
    page = target.page;
    tab = target.tab;
    redirected = true;
  }

  // Legacy query support: #proxy?tab=hysteria / #proxy?tab=xray
  if (page === "proxy" && !tab && queryPart) {
    const params = new URLSearchParams(queryPart);
    const qt = (params.get("tab") || "").toLowerCase();
    if (qt === "hysteria" || qt === "hy2") {
      tab = "hy2";
      redirected = true;
    } else if (qt === "xray" || qt === "reality") {
      tab = "reality";
      redirected = true;
    }
  }

  if (!NAV_IDS.includes(page)) {
    return { page: "dashboard", tab: "", redirected: true };
  }

  const allowed = VALID_TABS[page];
  if (allowed) {
    if (page === "proxy" && tab === "hysteria") {
      tab = "hy2";
      redirected = true;
    } else if (page === "proxy" && tab === "xray") {
      tab = "reality";
      redirected = true;
    } else if (page === "system" && tab === "settings") {
      tab = "entry";
      redirected = true;
    } else if (page === "system" && (tab === "account" || tab === "totp" || tab === "captcha")) {
      tab = "security";
      redirected = true;
    }
    if (!tab || !allowed.includes(tab)) {
      tab = DEFAULT_TABS[page] || allowed[0];
    }
  } else {
    tab = "";
  }

  return { page, tab, redirected };
}

function buildHash(page, tab) {
  return tab ? `#${page}/${tab}` : `#${page}`;
}

function syncHash(page, tab, { replace = true } = {}) {
  const next = buildHash(page, tab);
  if (window.location.hash !== next) {
    if (replace) {
      window.history.replaceState(null, "", next);
    } else {
      window.history.pushState(null, "", next);
    }
  }
}

function teardownCurrentPage() {
  if (typeof state.cleanupPage === "function") {
    try {
      state.cleanupPage();
    } catch {
      // ignore cleanup error
    }
    state.cleanupPage = null;
  }
}

async function boot() {
  setUnauthorizedHandler(() => {
    closeModal();
    if (!state.authenticated) return;
    state.authenticated = false;
    teardownCurrentPage();
    toast("登录已过期，请重新登录", "warn");
    showLogin();
  });

  try {
    const health = await apiGet("/api/health", { skipAuthRedirect: true });
    if (health && health.version) state.version = health.version;
  } catch {
    // non-fatal
  }

  await refreshAuthAndRender();

  window.addEventListener("hashchange", () => {
    if (!state.authenticated) return;
    const next = parseRoute(window.location.hash);
    if (next.page !== state.currentPage || next.tab !== state.currentTab || next.redirected) {
      navigate(next.tab ? `${next.page}/${next.tab}` : next.page);
    }
  });
}

async function refreshAuthAndRender() {
  try {
    const auth = await apiGet("/api/auth/status", { skipAuthRedirect: true });
    state.authStatus = auth;
    state.authenticated = Boolean(auth.authenticated);
    state.username = auth.username || "";
  } catch (err) {
    const root = document.getElementById("app");
    root.className = "app-booting";
    root.innerHTML = `<div class="boot-box">无法连接面板接口：${esc(err.message)}</div>`;
    return;
  }

  if (state.authenticated) {
    const route = parseRoute(window.location.hash);
    state.currentPage = route.page;
    state.currentTab = route.tab;
    renderShell();
    navigate(route.tab ? `${route.page}/${route.tab}` : route.page);
  } else {
    showLogin();
  }
}

function showLogin() {
  closeModal();
  teardownCurrentPage();
  document.title = "登录 — VPS Hub";
  const root = document.getElementById("app");
  root.className = "";
  renderLoginPage(root, state.authStatus || {}, async (loginRes) => {
    state.authenticated = true;
    state.username = loginRes.username || "";
    const route = parseRoute(window.location.hash);
    state.currentPage = route.page;
    state.currentTab = route.tab;
    renderShell();
    navigate(route.tab ? `${route.page}/${route.tab}` : route.page);
    if (loginRes.used_recovery_code) {
      toast("你使用了应急恢复码登录，建议立即检查 2FA 设置", "warn", 5500);
    } else if (loginRes.login_via_domain) {
      toast("已通过绑定域名登录成功，关闭原 IP 访问开关已解锁", "ok", 5000);
    } else {
      toast("欢迎回来，登录成功", "ok");
    }
  });
}

function renderShell() {
  const root = document.getElementById("app");
  root.className = "";
  root.innerHTML = `
    <div class="app-shell">
      <div class="sidebar-backdrop" id="sidebar-backdrop"></div>
      <aside class="sidebar" id="sidebar">
        <div class="sidebar-head">
          <div class="brand-logo">VH</div>
          <div class="brand-meta">
            <div class="brand-title">VPS Hub</div>
            <div class="brand-ver">${esc(state.version)}</div>
          </div>
        </div>

        <nav id="nav-enabled" aria-label="主导航">
          ${NAV_GROUPS.map(
            (group) => `
            <div class="nav-group-label">${esc(group.label)}</div>
            <div class="nav-list">
              ${group.items
                .map(
                  (n) => `
                <button type="button" class="nav-item" data-page="${esc(n.id)}">
                  <span class="nav-left">${ICONS[n.icon]}<span>${esc(n.label)}</span></span>
                </button>`
                )
                .join("")}
            </div>`
          ).join("")}
        </nav>

        <div class="sidebar-foot">
          <div class="user-row">
            <span>管理员：<span class="user-name" id="sidebar-username">${esc(state.username)}</span></span>
          </div>
          <button type="button" class="btn btn-sm btn-block" id="btn-logout">退出登录</button>
        </div>
      </aside>

      <div class="main-wrap">
        <div class="mobile-bar">
          <button type="button" class="btn btn-sm" id="btn-menu-toggle">${svgIcon("menu")} 菜单</button>
          <span class="brand-title">VPS Hub</span>
          <span class="brand-ver">${esc(state.version)}</span>
        </div>
        <main class="main-content" id="page-root"></main>
      </div>
    </div>
  `;

  const sidebar = document.getElementById("sidebar");
  const backdrop = document.getElementById("sidebar-backdrop");
  const closeDrawer = () => {
    sidebar.classList.remove("open");
    backdrop.classList.remove("open");
  };

  document.getElementById("btn-menu-toggle")?.addEventListener("click", () => {
    sidebar.classList.toggle("open");
    backdrop.classList.toggle("open");
  });
  backdrop?.addEventListener("click", closeDrawer);

  document.querySelectorAll("#nav-enabled .nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.page;
      closeDrawer();
      if (target) navigate(target);
    });
  });

  document.getElementById("btn-logout")?.addEventListener("click", async () => {
    try {
      await apiPost("/api/auth/logout", {}, { skipAuthRedirect: true });
    } catch {
      // ignore
    }
    state.authenticated = false;
    teardownCurrentPage();
    try {
      state.authStatus = await apiGet("/api/auth/status", { skipAuthRedirect: true });
    } catch {
      // keep previous
    }
    showLogin();
    toast("已安全退出登录", "info");
  });
}

function renderSystemPage(container, { initialTab = "firewall", onTabChange } = {}) {
  let activeTab = VALID_TABS.system.includes(initialTab) ? initialTab : "firewall";
  let cleanupInner = null;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>系统与安全</h1>
        <p class="page-desc">统一管理防火墙规则、SMTP 邮件告警、登录入口与下载源、账密/2FA/人机验证及操作审计日志。</p>
      </div>
      <div class="header-actions" id="sys-header-actions"></div>
    </div>

    <div class="pill-tabs" role="tablist" aria-label="系统与安全分区">
      <button type="button" class="pill-tab ${activeTab === "firewall" ? "active" : ""}" role="tab" data-sys-tab="firewall" aria-selected="${activeTab === "firewall"}">防火墙</button>
      <button type="button" class="pill-tab ${activeTab === "notify" ? "active" : ""}" role="tab" data-sys-tab="notify" aria-selected="${activeTab === "notify"}">邮件告警</button>
      <button type="button" class="pill-tab ${activeTab === "entry" ? "active" : ""}" role="tab" data-sys-tab="entry" aria-selected="${activeTab === "entry"}">入口与下载源</button>
      <button type="button" class="pill-tab ${activeTab === "security" ? "active" : ""}" role="tab" data-sys-tab="security" aria-selected="${activeTab === "security"}">登录与安全</button>
      <button type="button" class="pill-tab ${activeTab === "audit" ? "active" : ""}" role="tab" data-sys-tab="audit" aria-selected="${activeTab === "audit"}">审计日志</button>
    </div>

    <div id="sys-tab-slot"></div>
  `;

  const actionsEl = container.querySelector("#sys-header-actions");

  function renderHeaderActions(actions) {
    if (!actionsEl) return;
    actionsEl.innerHTML = "";
    (actions || []).forEach((a) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `btn btn-sm ${a.className || ""}`.trim();
      btn.textContent = a.label;
      btn.disabled = Boolean(a.disabled);
      btn.addEventListener("click", a.onClick);
      actionsEl.appendChild(btn);
    });
  }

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

  function mountTab(tab) {
    activeTab = VALID_TABS.system.includes(tab) ? tab : "firewall";
    container.querySelectorAll("[data-sys-tab]").forEach((btn) => {
      const isAct = btn.dataset.sysTab === activeTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", String(isAct));
    });
    if (typeof onTabChange === "function") onTabChange(activeTab);

    teardownInner();
    const slot = container.querySelector("#sys-tab-slot");
    if (!slot) return;
    slot.innerHTML = "";
    renderHeaderActions([]);

    if (activeTab === "firewall") {
      cleanupInner = mountFirewallSection(slot, { onRegisterActions: renderHeaderActions });
    } else if (activeTab === "notify") {
      cleanupInner = mountNotifySection(slot, { onRegisterActions: renderHeaderActions });
    } else {
      cleanupInner = mountSettingsSection(slot, {
        section: activeTab,
        onRegisterActions: renderHeaderActions,
        onUsernameChanged: (name) => {
          state.username = name;
          const el = document.getElementById("sidebar-username");
          if (el) el.textContent = name;
        },
        onForceRelogin: async () => {
          state.authenticated = false;
          teardownCurrentPage();
          try {
            state.authStatus = await apiGet("/api/auth/status", { skipAuthRedirect: true });
          } catch {
            // ignore
          }
          showLogin();
        },
      });
    }
  }

  container.querySelectorAll("[data-sys-tab]").forEach((btn) => {
    btn.addEventListener("click", () => mountTab(btn.dataset.sysTab));
  });

  mountTab(activeTab);

  return () => {
    teardownInner();
  };
}

function navigate(target) {
  closeModal();
  const { page: pageId, tab } = parseRoute(target);
  teardownCurrentPage();
  state.currentPage = pageId;
  state.currentTab = tab;
  syncHash(pageId, tab, { replace: true });
  window.scrollTo(0, 0);

  const meta = ROUTE_META[pageId];
  document.title = meta ? `${meta.title} — VPS Hub` : "VPS Hub";

  document.querySelectorAll("#nav-enabled .nav-item").forEach((el) => {
    const active = el.dataset.page === pageId;
    el.classList.toggle("active", active);
    if (active) el.setAttribute("aria-current", "page");
    else el.removeAttribute("aria-current");
  });

  const container = document.getElementById("page-root");
  if (!container) return;

  const onTabChange = (nextTab) => {
    state.currentTab = nextTab;
    syncHash(pageId, nextTab, { replace: true });
  };

  if (pageId === "dashboard") {
    state.cleanupPage = renderDashboardPage(container, { navigate });
  } else if (pageId === "appstore") {
    state.cleanupPage = renderAppstorePage(container, { navigate });
  } else if (pageId === "sites") {
    state.cleanupPage = renderSitesPage(container, { navigate, initialTab: tab, onTabChange });
  } else if (pageId === "proxy") {
    state.cleanupPage = renderProxyPage(container, { navigate, initialTab: tab, onTabChange });
  } else if (pageId === "drive") {
    state.cleanupPage = renderDrivePage(container, { navigate, initialTab: tab, onTabChange });
  } else if (pageId === "keepalive") {
    state.cleanupPage = renderKeepalivePage(container, { navigate, initialTab: tab, onTabChange });
  } else if (pageId === "backup") {
    state.cleanupPage = renderBackupPage(container, { navigate, initialTab: tab, onTabChange });
  } else if (pageId === "system") {
    state.cleanupPage = renderSystemPage(container, { initialTab: tab, onTabChange });
  }
}

boot();
