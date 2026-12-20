import { apiGet, apiPost, apiPut } from "../api.js";
import { esc, toast } from "../ui.js";

export function renderNotifyPage(container) {
  let disposed = false;
  let snap = null;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>邮件通知</h1>
        <p class="page-desc">配置通用 SMTP 服务器（纯 Go 发送引擎，支持 SSL 465 / STARTTLS 587 与附件）及 7 类独立告警事件开关。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="nt-refresh">↻ 刷新配置</button>
      </div>
    </div>
    <div id="nt-root">
      <div class="card"><span class="td-muted">正在加载邮件通知配置...</span></div>
    </div>
  `;

  document.getElementById("nt-refresh")?.addEventListener("click", () => load(true));

  async function load(showToast = false) {
    try {
      const res = await apiGet("/api/notify/config");
      if (disposed) return;
      snap = res.data || {};
      render();
      if (showToast) toast("已刷新邮件通知配置", "ok", 2000);
    } catch (err) {
      if (disposed) return;
      const root = document.getElementById("nt-root");
      if (root) root.innerHTML = `<div class="alert danger">加载配置失败：${esc(err.message)}</div>`;
    }
  }

  function render() {
    const root = document.getElementById("nt-root");
    if (!root || !snap) return;

    const smtp = snap.smtp || {};
    const events = snap.events || {};
    const meta = snap.event_meta || [];

    root.innerHTML = `
      <form id="nt-form">
        <div class="card" style="margin-bottom:16px">
          <div class="card-head">
            <div>
              <h2>SMTP 邮件服务器配置</h2>
              <p class="card-sub">支持 QQ、163、Gmail、企业邮、Resend 等标准 SMTP。QQ/163/Gmail 请填写 <strong>SMTP 授权码 / 应用专用密码</strong>，不是网页登录密码。</p>
            </div>
            <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-weight:600">
              <input type="checkbox" id="nt-enabled" ${smtp.enabled ? "checked" : ""} />
              <span>启用邮件告警</span>
            </label>
          </div>

          <div class="form-grid">
            <div class="field">
              <label>SMTP 主机地址</label>
              <input id="nt-host" class="input mono" value="${esc(smtp.host || "")}" placeholder="如 smtp.qq.com / smtp.gmail.com" />
            </div>
            <div class="field">
              <label>加密方式与端口</label>
              <div style="display:flex;gap:8px">
                <select id="nt-enc" class="input">
                  <option value="ssl" ${(smtp.encryption || "ssl") === "ssl" ? "selected" : ""}>SSL/TLS 隐式加密（465）</option>
                  <option value="starttls" ${smtp.encryption === "starttls" ? "selected" : ""}>STARTTLS 升级加密（587）</option>
                  <option value="none" ${smtp.encryption === "none" ? "selected" : ""}>无加密（仅限本地中继）</option>
                </select>
                <input id="nt-port" type="number" min="1" max="65535" class="input mono" style="max-width:100px" value="${esc(String(smtp.port || 465))}" />
              </div>
            </div>

            <div class="field">
              <label>SMTP 用户名</label>
              <input id="nt-user" class="input mono" value="${esc(smtp.username || "")}" placeholder="通常为发件邮箱账号" autocomplete="off" />
            </div>
            <div class="field">
              <label>密码 / 授权码 ${smtp.has_password ? `<span class="badge ok">已保存</span>` : `<span class="badge warn">未设置</span>`}</label>
              <input id="nt-pass" type="password" class="input mono" value="" placeholder="${smtp.has_password ? "留空保持原密码不变" : "请输入 SMTP 授权码"}" autocomplete="new-password" />
              ${smtp.has_password ? `<label style="display:inline-flex;align-items:center;gap:6px;margin-top:4px;font-size:12px"><input type="checkbox" id="nt-clear-pass" /><span>清空已保存密码</span></label>` : ""}
            </div>

            <div class="field">
              <label>发件人邮箱</label>
              <input id="nt-from" class="input mono" value="${esc(smtp.from || "")}" placeholder="alert@example.com" />
            </div>
            <div class="field">
              <label>发件人显示名称（可选）</label>
              <input id="nt-from-name" class="input" value="${esc(smtp.from_name || "")}" placeholder="VPS Hub 告警" />
            </div>

            <div class="field field-full">
              <label>默认收件人邮箱（多个用逗号分隔）</label>
              <input id="nt-to" class="input mono" value="${esc(smtp.to || "")}" placeholder="me@example.com, ops@example.com" />
            </div>
          </div>
        </div>

        <div class="card" style="margin-bottom:16px">
          <div class="card-head">
            <div>
              <h2>告警事件独立开关（7 类）</h2>
              <p class="card-sub">关闭某类事件后，对应模块触发时将静默跳过邮件发送，不影响业务功能。</p>
            </div>
          </div>

          <div style="display:grid;gap:10px">
            ${meta.map((ev) => `
              <label style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;cursor:pointer">
                <div>
                  <div style="font-weight:600;display:flex;align-items:center;gap:8px">
                    ${esc(ev.label)}
                    ${ev.recommended ? `<span class="badge ok">强烈建议开启</span>` : ""}
                  </div>
                  <div class="td-muted" style="font-size:12.5px;margin-top:2px">${esc(ev.description)}</div>
                </div>
                <input type="checkbox" data-ev-key="${esc(ev.key)}" ${events[ev.key] ? "checked" : ""} style="margin-top:4px" />
              </label>
            `).join("")}
          </div>

          <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:16px">
            <button type="submit" class="btn btn-primary" id="nt-save">保存 SMTP 与告警开关</button>
          </div>
        </div>
      </form>

      <div class="card">
        <div class="card-head">
          <div>
            <h2>发送测试邮件</h2>
            <p class="card-sub">请先点击上方「保存 SMTP 与告警开关」，再发送测试邮件验证连通性与授权码是否正确。</p>
          </div>
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center">
          <input id="nt-test-to" class="input mono" style="max-width:340px" placeholder="临时收件人（留空发至默认收件人）" />
          <button type="button" class="btn btn-primary" id="nt-test-btn">发送测试邮件</button>
        </div>
        <div id="nt-test-msg" style="margin-top:10px"></div>
      </div>
    `;

    // 切换加密方式时联动默认端口
    const encSel = document.getElementById("nt-enc");
    const portInput = document.getElementById("nt-port");
    encSel?.addEventListener("change", () => {
      if (!portInput) return;
      if (encSel.value === "ssl" && (portInput.value === "587" || portInput.value === "25")) {
        portInput.value = "465";
      } else if (encSel.value === "starttls" && (portInput.value === "465" || portInput.value === "25")) {
        portInput.value = "587";
      } else if (encSel.value === "none" && (portInput.value === "465" || portInput.value === "587")) {
        portInput.value = "25";
      }
    });

    document.getElementById("nt-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const evMap = {};
      root.querySelectorAll("[data-ev-key]").forEach((el) => {
        evMap[el.dataset.evKey] = Boolean(el.checked);
      });
      const btn = document.getElementById("nt-save");
      if (btn) btn.disabled = true;
      try {
        const res = await apiPut("/api/notify/config", {
          enabled: Boolean(document.getElementById("nt-enabled")?.checked),
          host: document.getElementById("nt-host")?.value.trim() || "",
          port: Number(document.getElementById("nt-port")?.value || 465),
          encryption: document.getElementById("nt-enc")?.value || "ssl",
          username: document.getElementById("nt-user")?.value.trim() || "",
          password: document.getElementById("nt-pass")?.value || "",
          clear_password: Boolean(document.getElementById("nt-clear-pass")?.checked),
          from: document.getElementById("nt-from")?.value.trim() || "",
          from_name: document.getElementById("nt-from-name")?.value.trim() || "",
          to: document.getElementById("nt-to")?.value.trim() || "",
          events: evMap,
        });
        snap = res.data || snap;
        render();
        toast("SMTP 与告警事件开关已保存", "ok", 3000);
      } catch (err) {
        toast(`保存失败：${err.message}`, "danger", 5500);
      } finally {
        if (btn) btn.disabled = false;
      }
    });

    document.getElementById("nt-test-btn")?.addEventListener("click", async () => {
      const btn = document.getElementById("nt-test-btn");
      const msg = document.getElementById("nt-test-msg");
      if (btn) btn.disabled = true;
      if (msg) msg.innerHTML = `<div class="alert info">正在连接 SMTP 服务器并发送测试邮件...</div>`;
      try {
        const res = await apiPost("/api/notify/test", {
          to: document.getElementById("nt-test-to")?.value.trim() || "",
        });
        if (msg) msg.innerHTML = `<div class="alert ok">${esc(res.message || "测试邮件发送成功")}</div>`;
        toast("测试邮件发送成功", "ok", 3500);
      } catch (err) {
        if (msg) msg.innerHTML = `<div class="alert danger">${esc(err.message)}</div>`;
        toast("测试邮件发送失败", "danger", 4500);
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  load(false);

  return () => {
    disposed = true;
  };
}
