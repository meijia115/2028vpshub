import { apiGet, apiPost, apiPut } from "../api.js";
import { esc, toast } from "../ui.js";

export function mountNotifySection(container, { onRegisterActions } = {}) {
  let disposed = false;
  let snap = null;

  container.innerHTML = `<div class="card"><span class="td-muted">正在加载邮件通知配置...</span></div>`;

  if (typeof onRegisterActions === "function") {
    onRegisterActions([{ label: "↻ 刷新配置", onClick: () => load(true) }]);
  }

  async function load(showToast = false) {
    try {
      const res = await apiGet("/api/notify/config");
      if (disposed) return;
      snap = res.data || {};
      render();
      if (showToast) toast("已刷新邮件通知配置", "ok", 2000);
    } catch (err) {
      if (disposed) return;
      container.innerHTML = `<div class="alert danger">加载配置失败：${esc(err.message)}</div>`;
    }
  }

  function render() {
    if (!snap) return;
    const smtp = snap.smtp || {};
    const events = snap.events || {};
    const meta = snap.event_meta || [];

    container.innerHTML = `
      <form id="nt-form">
        <div class="grid-2" style="align-items:start">
          <div style="display:grid;gap:14px">
            <div class="card">
              <div class="card-head">
                <div>
                  <h2 class="card-title">SMTP 邮件服务器配置</h2>
                  <p class="card-sub">QQ/163/Gmail 请填写 <strong>SMTP 授权码 / 应用专用密码</strong>，不是网页登录密码。</p>
                </div>
                <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-weight:600;white-space:nowrap">
                  <input type="checkbox" id="nt-enabled" style="width:auto" ${smtp.enabled ? "checked" : ""} />
                  <span>启用告警</span>
                </label>
              </div>

              <div class="field">
                <label for="nt-host">SMTP 主机地址</label>
                <input id="nt-host" class="input mono" value="${esc(smtp.host || "")}" placeholder="如 smtp.qq.com / smtp.gmail.com" />
              </div>

              <div class="form-2">
                <div class="field">
                  <label for="nt-enc">加密方式</label>
                  <select id="nt-enc" class="input">
                    <option value="ssl" ${(smtp.encryption || "ssl") === "ssl" ? "selected" : ""}>SSL/TLS（465）</option>
                    <option value="starttls" ${smtp.encryption === "starttls" ? "selected" : ""}>STARTTLS（587）</option>
                    <option value="none" ${smtp.encryption === "none" ? "selected" : ""}>无加密（本地）</option>
                  </select>
                </div>
                <div class="field">
                  <label for="nt-port">端口</label>
                  <input id="nt-port" type="number" min="1" max="65535" class="input mono" value="${esc(String(smtp.port || 465))}" />
                </div>
              </div>

              <div class="form-2">
                <div class="field">
                  <label for="nt-user">SMTP 用户名</label>
                  <input id="nt-user" class="input mono" value="${esc(smtp.username || "")}" placeholder="通常为发件邮箱" autocomplete="off" />
                </div>
                <div class="field">
                  <label for="nt-pass">密码 / 授权码 ${smtp.has_password ? `<span class="badge ok">已保存</span>` : `<span class="badge warn">未设置</span>`}</label>
                  <input id="nt-pass" type="password" class="input mono" value="" placeholder="${smtp.has_password ? "留空保持原密码" : "SMTP 授权码"}" autocomplete="new-password" />
                  ${smtp.has_password ? `<label style="display:inline-flex;align-items:center;gap:6px;margin-top:4px;font-size:12px"><input type="checkbox" id="nt-clear-pass" style="width:auto" /><span>清空已保存密码</span></label>` : ""}
                </div>
              </div>

              <div class="form-2">
                <div class="field">
                  <label for="nt-from">发件人邮箱</label>
                  <input id="nt-from" class="input mono" value="${esc(smtp.from || "")}" placeholder="alert@example.com" />
                </div>
                <div class="field">
                  <label for="nt-from-name">发件人显示名称（可选）</label>
                  <input id="nt-from-name" class="input" value="${esc(smtp.from_name || "")}" placeholder="VPS Hub 告警" />
                </div>
              </div>

              <div class="field">
                <label for="nt-to">默认收件人邮箱（多个用逗号分隔）</label>
                <input id="nt-to" class="input mono" value="${esc(smtp.to || "")}" placeholder="me@example.com, ops@example.com" />
              </div>

              <button type="submit" class="btn btn-primary" id="nt-save">保存 SMTP 与告警开关</button>
            </div>

            <div class="card">
              <div class="card-head" style="margin-bottom:10px">
                <div>
                  <h2 class="card-title">发送测试邮件</h2>
                  <p class="card-sub">请先保存 SMTP 配置，再发一封测试邮件确认连通性。</p>
                </div>
              </div>
              <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">
                <input id="nt-test-to" class="input mono" style="flex:1;min-width:200px" placeholder="临时收件人（留空发至默认收件人）" />
                <button type="button" class="btn btn-accent" id="nt-test-btn">发送测试邮件</button>
              </div>
              <div id="nt-test-msg" style="margin-top:10px"></div>
            </div>
          </div>

          <div class="card">
            <div class="card-head">
              <div>
                <h2 class="card-title">告警事件独立开关（${meta.length} 类）</h2>
                <p class="card-sub">关闭某类事件后对应模块将静默跳过发信，不影响业务运行。</p>
              </div>
            </div>
            <div style="display:grid;gap:9px">
              ${meta.map((ev) => `
                <label style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;background:var(--bg-inset);cursor:pointer">
                  <div>
                    <div style="font-weight:600;display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:13.5px">
                      ${esc(ev.label)}
                      ${ev.recommended ? `<span class="badge ok">建议开启</span>` : ""}
                    </div>
                    <div class="td-muted" style="font-size:12px;margin-top:2px">${esc(ev.description)}</div>
                  </div>
                  <input type="checkbox" data-ev-key="${esc(ev.key)}" style="width:auto;margin-top:4px;flex-shrink:0" ${events[ev.key] ? "checked" : ""} />
                </label>
              `).join("")}
            </div>
          </div>
        </div>
      </form>
    `;

    const encSel = container.querySelector("#nt-enc");
    const portInput = container.querySelector("#nt-port");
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

    container.querySelector("#nt-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const evMap = {};
      container.querySelectorAll("[data-ev-key]").forEach((el) => {
        evMap[el.dataset.evKey] = Boolean(el.checked);
      });
      const btn = container.querySelector("#nt-save");
      if (btn) btn.disabled = true;
      try {
        const res = await apiPut("/api/notify/config", {
          enabled: Boolean(container.querySelector("#nt-enabled")?.checked),
          host: container.querySelector("#nt-host")?.value.trim() || "",
          port: Number(container.querySelector("#nt-port")?.value || 465),
          encryption: container.querySelector("#nt-enc")?.value || "ssl",
          username: container.querySelector("#nt-user")?.value.trim() || "",
          password: container.querySelector("#nt-pass")?.value || "",
          clear_password: Boolean(container.querySelector("#nt-clear-pass")?.checked),
          from: container.querySelector("#nt-from")?.value.trim() || "",
          from_name: container.querySelector("#nt-from-name")?.value.trim() || "",
          to: container.querySelector("#nt-to")?.value.trim() || "",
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

    container.querySelector("#nt-test-btn")?.addEventListener("click", async () => {
      const btn = container.querySelector("#nt-test-btn");
      const msg = container.querySelector("#nt-test-msg");
      if (btn) btn.disabled = true;
      if (msg) msg.innerHTML = `<div class="alert info">正在连接 SMTP 服务器并发送测试邮件...</div>`;
      try {
        const res = await apiPost("/api/notify/test", {
          to: container.querySelector("#nt-test-to")?.value.trim() || "",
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

export function renderNotifyPage(container) {
  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>邮件通知</h1>
        <p class="page-desc">配置通用 SMTP 服务器及 7 类独立告警事件开关。</p>
      </div>
      <div class="header-actions" id="nt-standalone-actions"></div>
    </div>
    <div id="nt-standalone-slot"></div>
  `;
  const actionsEl = container.querySelector("#nt-standalone-actions");
  return mountNotifySection(container.querySelector("#nt-standalone-slot"), {
    onRegisterActions: (actions) => {
      if (!actionsEl) return;
      actionsEl.innerHTML = "";
      actions.forEach((a) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = `btn btn-sm ${a.className || ""}`.trim();
        b.textContent = a.label;
        b.addEventListener("click", a.onClick);
        actionsEl.appendChild(b);
      });
    },
  });
}
