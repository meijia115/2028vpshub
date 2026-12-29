// 通用 UI 工具：安全转义、Toast、弹窗、一键复制、字节/速率/时长格式化

export function esc(val) {
  return String(val ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function toast(message, level = "info", durationMs = 3600) {
  const root = document.getElementById("toast-root");
  if (!root) return;
  const el = document.createElement("div");
  el.className = `toast ${level}`;
  el.textContent = message;
  root.appendChild(el);
  window.setTimeout(() => {
    el.remove();
  }, durationMs);
}

const ICON_PATHS = {
  refresh: `<path d="M1.705 8.005a.75.75 0 0 1 .834.656 5.5 5.5 0 0 0 9.592 2.97l-1.204-1.204a.25.25 0 0 1 .177-.427h3.646a.25.25 0 0 1 .25.25v3.646a.25.25 0 0 1-.427.177l-1.38-1.38A7.002 7.002 0 0 1 1.05 8.84a.75.75 0 0 1 .656-.834ZM8 2.5a5.487 5.487 0 0 0-4.131 1.869l1.204 1.204A.25.25 0 0 1 4.896 6H1.25A.25.25 0 0 1 1 5.75V2.104a.25.25 0 0 1 .427-.177l1.38 1.38A7.002 7.002 0 0 1 14.95 7.16a.75.75 0 0 1-1.49.178A5.5 5.5 0 0 0 8 2.5Z"/>`,
  dice: `<path d="M3.5 1.5h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2Zm0 1.5a.5.5 0 0 0-.5.5v9a.5.5 0 0 0 .5.5h9a.5.5 0 0 0 .5-.5v-9a.5.5 0 0 0-.5-.5h-9ZM5.75 6.5a1 1 0 1 1 0-2 1 1 0 0 1 0 2Zm4.5 0a1 1 0 1 1 0-2 1 1 0 0 1 0 2ZM8 9a1 1 0 1 1 0-2 1 1 0 0 1 0 2Zm-2.25 2.5a1 1 0 1 1 0-2 1 1 0 0 1 0 2Zm4.5 0a1 1 0 1 1 0-2 1 1 0 0 1 0 2Z"/>`,
  lock: `<path d="M4 4a4 4 0 0 1 8 0v2h.25c.966 0 1.75.784 1.75 1.75v5.5A1.75 1.75 0 0 1 12.25 15h-8.5A1.75 1.75 0 0 1 2 13.25v-5.5C2 6.784 2.784 6 3.75 6H4Zm8.25 3.5h-8.5a.25.25 0 0 0-.25.25v5.5c0 .138.112.25.25.25h8.5a.25.25 0 0 0 .25-.25v-5.5a.25.25 0 0 0-.25-.25ZM10.5 6V4a2.5 2.5 0 1 0-5 0v2Z"/>`,
  warn: `<path d="M6.457 1.047c.659-1.234 2.427-1.234 3.086 0l6.082 11.378A1.75 1.75 0 0 1 14.082 15H1.918a1.75 1.75 0 0 1-1.543-2.575Zm1.763.707a.25.25 0 0 0-.44 0L1.698 13.132a.25.25 0 0 0 .22.368h12.164a.25.25 0 0 0 .22-.368Zm.53 3.996v2.5a.75.75 0 0 1-1.5 0v-2.5a.75.75 0 0 1 1.5 0ZM9 11a1 1 0 1 1-2 0 1 1 0 0 1 2 0Z"/>`,
  menu: `<path d="M1 2.75A.75.75 0 0 1 1.75 2h12.5a.75.75 0 0 1 0 1.5H1.75A.75.75 0 0 1 1 2.75Zm0 5A.75.75 0 0 1 1.75 7h12.5a.75.75 0 0 1 0 1.5H1.75A.75.75 0 0 1 1 7.75ZM1.75 12h12.5a.75.75 0 0 1 0 1.5H1.75a.75.75 0 0 1 0-1.5Z"/>`,
  eye: `<path d="M8 2c1.981 0 3.671.992 4.933 2.078 1.27 1.091 2.187 2.345 2.637 3.023a1.62 1.62 0 0 1 0 1.798c-.45.678-1.367 1.932-2.637 3.023C11.67 13.008 9.981 14 8 14c-1.981 0-3.671-.992-4.933-2.078C1.797 10.83.88 9.576.43 8.898a1.62 1.62 0 0 1 0-1.798c.45-.677 1.367-1.931 2.637-3.022C4.33 2.992 6.019 2 8 2ZM1.679 7.932a.12.12 0 0 0 0 .136c.411.622 1.241 1.75 2.366 2.717C5.176 11.758 6.527 12.5 8 12.5c1.473 0 2.825-.742 3.955-1.715 1.124-.967 1.954-2.096 2.366-2.717a.12.12 0 0 0 0-.136c-.412-.621-1.242-1.75-2.366-2.717C10.824 4.242 9.473 3.5 8 3.5c-1.473 0-2.825.742-3.955 1.715-1.124.967-1.954 2.096-2.366 2.717ZM8 10a2 2 0 1 1-.001-3.999A2 2 0 0 1 8 10Z"/>`,
  copy: `<path d="M0 6.75C0 5.784.784 5 1.75 5h1.5a.75.75 0 0 1 0 1.5h-1.5a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-1.5a.75.75 0 0 1 1.5 0v1.5A1.75 1.75 0 0 1 9.25 16h-7.5A1.75 1.75 0 0 1 0 14.25Z"/><path d="M5 1.75C5 .784 5.784 0 6.75 0h7.5C15.216 0 16 .784 16 1.75v7.5A1.75 1.75 0 0 1 14.25 11h-7.5A1.75 1.75 0 0 1 5 9.25Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25Z"/>`,
};

export function svgIcon(name, size = 14) {
  const path = ICON_PATHS[name];
  if (!path) return "";
  return `<svg class="ui-ico" width="${size}" height="${size}" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">${path}</svg>`;
}

const scriptLoadCache = new Map();

export function loadScriptOnce(src) {
  const existing = document.querySelector(`script[src="${src}"]`);
  if (existing && existing.dataset.loaded === "1") {
    return Promise.resolve();
  }
  if (scriptLoadCache.has(src)) {
    return scriptLoadCache.get(src);
  }
  const p = new Promise((resolve, reject) => {
    if (existing) existing.remove();
    const s = document.createElement("script");
    s.src = src;
    s.async = true;
    s.defer = true;
    s.onload = () => {
      s.dataset.loaded = "1";
      resolve();
    };
    s.onerror = () => {
      s.remove();
      scriptLoadCache.delete(src);
      reject(new Error("无法加载外部验证组件（请检查网络连通性）"));
    };
    document.head.appendChild(s);
  });
  scriptLoadCache.set(src, p);
  return p;
}

export async function copyText(text, label = "已复制到剪贴板") {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      if (!ok) {
        throw new Error("execCommand returned false");
      }
    }
    toast(label, "ok");
    return true;
  } catch {
    toast("自动复制失败，请手动选中文本复制", "warn");
    return false;
  }
}

let activeModalCleanup = null;

export function closeModal() {
  if (typeof activeModalCleanup === "function") {
    const fn = activeModalCleanup;
    activeModalCleanup = null;
    try {
      fn();
    } catch {
      // ignore
    }
  }
  const root = document.getElementById("modal-root");
  if (!root) return;
  root.classList.add("hidden");
  root.innerHTML = "";
  root.onclick = null;
  document.body.classList.remove("modal-open");
}

export function openModal({ title, bodyHTML, footerButtons = [], closeOnBackdrop = true, size = "md" }) {
  closeModal();
  const root = document.getElementById("modal-root");
  if (!root) return null;
  const prevFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const sizeClass = size === "sm" || size === "lg" ? `modal-${size}` : "modal-md";

  root.innerHTML = `
    <div class="modal-box ${sizeClass}" tabindex="-1">
      <h3>${esc(title)}</h3>
      <div class="modal-body">${bodyHTML}</div>
      <div class="modal-foot"></div>
    </div>
  `;
  const box = root.querySelector(".modal-box");
  const foot = root.querySelector(".modal-foot");
  const btnRefs = [];
  for (const b of footerButtons) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `btn ${b.className || ""}`.trim();
    btn.textContent = b.label;
    btn.disabled = Boolean(b.disabled);
    if (b.id) btn.id = b.id;
    btn.addEventListener("click", () => {
      if (btn.disabled) return;
      if (b.onClick) b.onClick(closeModal, btn, btnRefs);
      else closeModal();
    });
    foot.appendChild(btn);
    btnRefs.push(btn);
  }
  box._buttons = btnRefs;

  const onKeyDown = (e) => {
    if (e.key === "Escape" && closeOnBackdrop) {
      e.preventDefault();
      closeModal();
    }
  };
  document.addEventListener("keydown", onKeyDown);
  activeModalCleanup = () => {
    document.removeEventListener("keydown", onKeyDown);
    if (prevFocus && typeof prevFocus.focus === "function" && document.contains(prevFocus)) {
      prevFocus.focus();
    }
  };

  document.body.classList.add("modal-open");
  root.classList.remove("hidden");
  root.onclick = (e) => {
    if (closeOnBackdrop && e.target === root) closeModal();
  };

  const firstFocus = box.querySelector("input:not([disabled]), select:not([disabled]), textarea:not([disabled])") || btnRefs[0] || box;
  if (firstFocus && typeof firstFocus.focus === "function") {
    firstFocus.focus();
  }
  return box;
}

export function confirmDialog({ title, message, confirmLabel = "确认", danger = false }) {
  return new Promise((resolve) => {
    openModal({
      title,
      bodyHTML: `<p style="margin:0">${esc(message)}</p>`,
      footerButtons: [
        { label: "取消", onClick: (close) => { close(); resolve(false); } },
        {
          label: confirmLabel,
          className: danger ? "btn-danger" : "btn-primary",
          onClick: (close) => { close(); resolve(true); },
        },
      ],
    });
  });
}

export function formatBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(val >= 10 ? 1 : 2)} ${units[idx]}`;
}

export function formatRate(bytesPerSec) {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatUptime(sec) {
  const s = Math.floor(Number(sec) || 0);
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d} 天 ${h} 小时 ${m} 分`;
  if (h > 0) return `${h} 小时 ${m} 分`;
  return `${m} 分钟`;
}

export function formatTime(isoStr) {
  if (!isoStr) return "-";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  return d.toLocaleString("zh-CN", { hour12: false });
}

export function setAdvPanelOpen(panel, shouldOpen) {
  if (!panel) return;
  const open = Boolean(shouldOpen);
  panel.classList.toggle("is-open", open);
  const head = panel.querySelector("[data-adv-toggle]");
  if (head) head.setAttribute("aria-expanded", String(open));
  const arrow = panel.querySelector(".adv-panel-arrow");
  if (arrow) arrow.textContent = open ? "▾" : "▸";
}

export function bindAdvPanels(root) {
  if (!root) return;
  try {
    root.querySelectorAll("[data-adv-toggle]").forEach((btn) => {
      if (btn.dataset.advBound === "1") return;
      btn.dataset.advBound = "1";
      btn.addEventListener("click", () => {
        const panel = btn.closest("[data-adv-panel]");
        if (!panel) return;
        setAdvPanelOpen(panel, !panel.classList.contains("is-open"));
      });
    });
  } catch (err) {
    console.error("绑定折叠面板失败：", err);
  }
}
