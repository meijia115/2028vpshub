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

export async function copyText(text, label = "已复制到剪贴板") {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
    }
    toast(label, "ok");
    return true;
  } catch {
    toast("自动复制失败，请手动选中文本复制", "warn");
    return false;
  }
}

export function closeModal() {
  const root = document.getElementById("modal-root");
  if (!root) return;
  root.classList.add("hidden");
  root.innerHTML = "";
}

export function openModal({ title, bodyHTML, footerButtons = [], closeOnBackdrop = true }) {
  const root = document.getElementById("modal-root");
  if (!root) return null;
  root.innerHTML = `
    <div class="modal-box">
      <h3>${esc(title)}</h3>
      <div class="modal-body">${bodyHTML}</div>
      <div class="modal-foot"></div>
    </div>
  `;
  const foot = root.querySelector(".modal-foot");
  for (const b of footerButtons) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `btn ${b.className || ""}`;
    btn.textContent = b.label;
    btn.addEventListener("click", () => {
      if (b.onClick) b.onClick(closeModal);
      else closeModal();
    });
    foot.appendChild(btn);
  }
  root.classList.remove("hidden");
  root.onclick = (e) => {
    if (closeOnBackdrop && e.target === root) closeModal();
  };
  return root.querySelector(".modal-box");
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
