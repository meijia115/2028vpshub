import { apiGet, apiPost, apiPut } from "../api.js";
import { closeModal, confirmDialog, copyText, esc, formatTime, openModal, toast } from "../ui.js";

function loadScriptOnce(src) {
  return new Promise((resolve, reject) => {
    if (document.querySelector(`script[src="${src}"]`)) {
      resolve();
      return;
    }
    const s = document.createElement("script");
    s.src = src;
    s.async = true;
    s.defer = true;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error("无法加载官方人机验证组件（请检查网络）"));
    document.head.appendChild(s);
  });
}

export function renderSettingsPage(container, { onUsernameChanged, onForceRelogin }) {
  let stopped = false;
  let activeSection = "entry";
  let curSettings = null;
  let recoveryRemaining = 0;
  let canDisableIP = false;
  let auditOffset = 0;
  const auditLimit = 15;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>面板管理与安全</h1>
        <p class="page-desc">管理登录入口、默认下载源、域名防锁死开关、2FA 动态码、人机验证及操作审计日志。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="btn-settings-reload">重新读取配置</button>
      </div>
    </div>

    <div class="section-pills" id="settings-pills">
      <button type="button" class="pill-btn active" data-sec="entry">入口与下载源</button>
      <button type="button" class="pill-btn" data-sec="account">账号与防爆破</button>
      <button type="button" class="pill-btn" data-sec="totp">2FA 二次验证</button>
      <button type="button" class="pill-btn" data-sec="captcha">人机验证（先测后启）</button>
      <button type="button" class="pill-btn" data-sec="audit">操作审计日志</button>
    </div>

    <div id="settings-body">
      <div class="card"><div class="td-muted">正在读取配置...</div></div>
    </div>
  `;

  container.querySelectorAll("#settings-pills .pill-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeSection = btn.dataset.sec;
      container.querySelectorAll("#settings-pills .pill-btn").forEach((b) => b.classList.toggle("active", b === btn));
      renderActiveSection();
    });
  });

  container.querySelector("#btn-settings-reload")?.addEventListener("click", () => loadSettings());

  async function loadSettings() {
    try {
      const res = await apiGet("/api/settings");
      if (stopped) return;
      curSettings = res.settings;
      recoveryRemaining = Number(res.recovery_codes_remaining || 0);
      canDisableIP = Boolean(res.can_disable_ip_access);
      renderActiveSection();
    } catch (err) {
      if (!stopped) toast(err.message || "读取面板设置失败", "danger");
    }
  }

  function renderActiveSection() {
    const body = container.querySelector("#settings-body");
    if (!body || !curSettings) return;
    if (activeSection === "entry") renderEntrySection(body);
    else if (activeSection === "account") renderAccountSection(body);
    else if (activeSection === "totp") renderTOTPSection(body);
    else if (activeSection === "captcha") renderCaptchaSection(body);
    else if (activeSection === "audit") renderAuditSection(body);
  }

  function renderEntrySection(body) {
    const s = curSettings;
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">修改面板端口与入口路径（防迷路平滑切换）</h2>
            <p class="card-sub">保存前会自动检测端口是否被占用；修改端口时会先联动防火墙放行新端口，并弹出高亮新地址 + 复制按钮 + 倒计时跳转。</p>
          </div>
        </div>
        <form id="form-endpoint">
          <div class="form-row">
            <div class="field">
              <label for="set-port">面板访问端口（1024–65535，禁止 8443）</label>
              <input id="set-port" type="number" min="1024" max="65535" value="${esc(s.port)}" required>
            </div>
            <div class="field">
              <label for="set-path">安全入口路径（防止扫描器直接发现面板）</label>
              <input id="set-path" type="text" value="${esc(s.entry_path)}" placeholder="/a8k3m9p2" required>
            </div>
          </div>
          <div class="btn-group">
            <button type="submit" class="btn btn-primary" id="btn-endpoint-preview">预检并修改入口</button>
          </div>
        </form>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">默认首选软件下载源</h2>
            <p class="card-sub">软件商城与面板升级均严格按你选定的首选源拉取；若拉取失败不会静默切源，而是提示原因后等你确认。</p>
          </div>
        </div>
        <div class="choice-grid" id="source-choices">
          <label class="choice-card ${s.preferred_source === "alwaysdata" ? "selected" : ""}">
            <input type="radio" name="pref-source" value="alwaysdata" ${s.preferred_source === "alwaysdata" ? "checked" : ""}>
            <div>
              <div class="choice-title">Alwaysdata 静态资源站（默认推荐）</div>
              <div class="choice-desc">https://guitu.alwaysdata.net/ · 不走第三方 CDN，防额外流量扣费。</div>
            </div>
          </label>
          <label class="choice-card ${s.preferred_source === "github" ? "selected" : ""}">
            <input type="radio" name="pref-source" value="github" ${s.preferred_source === "github" ? "checked" : ""}>
            <div>
              <div class="choice-title">GitHub Releases / Raw</div>
              <div class="choice-desc">适合不限 CDN 流量或国内/国际直连 GitHub 较快的服务器。</div>
            </div>
          </label>
        </div>
        <button type="button" class="btn btn-primary" id="btn-save-source">保存首选下载源</button>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">面板绑定域名与关闭原 IP 访问</h2>
            <p class="card-sub">M2 阶段将支持从「网站管理」一键套用面板反代模板；这里可登记域名并控制是否关闭原 IP+自签端口公网访问。</p>
          </div>
          <span class="badge ${s.domain_login_verified ? "ok" : "warn"}">
            ${s.bound_domain ? (s.domain_login_verified ? "已通过域名登录验证" : "待通过新域名登录一次") : "未绑定域名"}
          </span>
        </div>
        <form id="form-domain" class="form-inline" style="margin-bottom:14px;">
          <div class="field" style="flex:1;min-width:220px;margin-bottom:0;">
            <label for="set-domain">面板自有域名（留空可解除绑定）</label>
            <input id="set-domain" type="text" value="${esc(s.bound_domain)}" placeholder="例如 panel.example.com">
          </div>
          <button type="submit" class="btn btn-primary">保存绑定域名</button>
        </form>

        <div class="switch-row">
          <div>
            <div class="switch-label">关闭原 IP + 自签端口公网访问</div>
            <div class="switch-desc">
              ${
                canDisableIP
                  ? `已检测到你成功通过 ${esc(s.bound_domain)} 登录过面板，当前可以安全切换。`
                  : "为防止 DNS 未生效把自己反锁在门外，必须先通过新绑定域名成功登录一次面板，此开关才会解锁。"
              }
            </div>
          </div>
          <button type="button" class="btn ${s.disable_ip_access ? "btn-danger" : "btn-accent"}" id="btn-toggle-ip-access" ${!s.disable_ip_access && !canDisableIP ? "disabled" : ""}>
            ${s.disable_ip_access ? "恢复允许 IP 访问" : "关闭原 IP 访问"}
          </button>
        </div>
      </div>
    `;

    body.querySelectorAll("#source-choices .choice-card").forEach((card) => {
      card.addEventListener("click", () => {
        body.querySelectorAll("#source-choices .choice-card").forEach((c) => c.classList.remove("selected"));
        card.classList.add("selected");
        card.querySelector("input").checked = true;
      });
    });

    body.querySelector("#btn-save-source")?.addEventListener("click", async () => {
      const checked = body.querySelector('input[name="pref-source"]:checked')?.value;
      try {
        await apiPut("/api/settings/source", { preferred_source: checked });
        toast("首选下载源已保存", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "保存失败", "danger");
      }
    });

    body.querySelector("#form-domain")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await apiPut("/api/settings/domain", { domain: body.querySelector("#set-domain").value.trim() });
        toast("绑定域名设置已更新", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "保存域名失败", "danger");
      }
    });

    body.querySelector("#btn-toggle-ip-access")?.addEventListener("click", async () => {
      const next = !s.disable_ip_access;
      const ok = await confirmDialog({
        title: next ? "确认关闭原 IP 访问" : "恢复原 IP 访问",
        message: next
          ? `关闭后仅允许通过 ${s.bound_domain} 和本机反代访问面板；如域名异常可在终端运行 vps_reset --reopen-ip 恢复。`
          : "恢复后可再次通过原 IP + 自签端口访问面板。",
        confirmLabel: next ? "确认关闭" : "确认恢复",
        danger: next,
      });
      if (!ok) return;
      try {
        const res = await apiPut("/api/settings/ip-access", { disable_ip_access: next });
        toast(res.message || "已更新", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "更新失败", "danger");
      }
    });

    body.querySelector("#form-endpoint")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const port = parseInt(body.querySelector("#set-port").value, 10);
      const entryPath = body.querySelector("#set-path").value.trim();
      const btn = body.querySelector("#btn-endpoint-preview");
      btn.disabled = true;
      try {
        const preview = await apiPost("/api/settings/endpoint/preview", { port, entry_path: entryPath });
        openModal({
          title: "确认修改面板入口（防迷路提示）",
          bodyHTML: `
            <p style="margin:0 0 10px;">预检已通过！请先记住并复制下面新的完整访问地址，确认后将倒计时 <strong>${esc(preview.countdown_seconds || 5)} 秒</strong> 跳转：</p>
            <div class="url-highlight">
              <span id="modal-new-url">${esc(preview.preview_url)}</span>
              <button type="button" class="btn btn-sm" id="modal-copy-url">复制地址</button>
            </div>
            ${
              preview.firewall_sync_need
                ? `<div class="alert warn" style="margin-top:12px;margin-bottom:0;">端口将从 <code>${esc(s.port)}</code> 变为 <code>${esc(preview.port)}</code>：后台会<strong>先联动防火墙放行新端口</strong>；如在真机更改端口，需重启 <code>vpshub</code> 服务使新端口开始监听。</div>`
                : `<div class="alert info" style="margin-top:12px;margin-bottom:0;">仅修改入口路径，无需重启服务，倒计时结束后可直接跳转新路径。</div>`
            }
          `,
          footerButtons: [
            { label: "取消" },
            {
              label: "确认修改并开始倒计时",
              className: "btn-primary",
              onClick: async () => {
                try {
                  const updated = await apiPut("/api/settings/endpoint", { port, entry_path: entryPath });
                  startRedirectCountdown(updated);
                } catch (err) {
                  closeModal();
                  toast(err.message || "修改入口失败", "danger", 5500);
                }
              },
            },
          ],
        });
        document.getElementById("modal-copy-url")?.addEventListener("click", () => {
          copyText(preview.preview_url, "已复制新入口地址，请妥善保存");
        });
      } catch (err) {
        toast(err.message || "预检失败", "danger", 5000);
      } finally {
        btn.disabled = false;
      }
    });
  }

  function startRedirectCountdown(updated) {
    let left = Number(updated.countdown_seconds || 5);
    const targetUrl = updated.new_url;
    const notice = updated.firewall_notice ? `<div class="alert warn" style="margin-top:10px;margin-bottom:0;">${esc(updated.firewall_notice)}</div>` : "";
    const box = openModal({
      title: "新入口已保存！即将跳转",
      closeOnBackdrop: false,
      bodyHTML: `
        <p style="margin:0 0 10px;">请立即复制保存你的新面板地址，防止迷路：</p>
        <div class="url-highlight">
          <span>${esc(targetUrl)}</span>
          <button type="button" class="btn btn-sm" id="cd-copy-btn">一键复制</button>
        </div>
        ${notice}
        <p style="margin:12px 0 0;color:var(--text-muted);" id="cd-timer-text">将在 <strong style="color:var(--accent)">${left}</strong> 秒后跳转至新地址...</p>
      `,
      footerButtons: [
        { label: "留在本页手动访问", onClick: (close) => { clearInterval(cdTimer); close(); loadSettings(); } },
        { label: "立即前往新地址", className: "btn-primary", onClick: () => { clearInterval(cdTimer); window.location.href = targetUrl; } },
      ],
    });
    box?.querySelector("#cd-copy-btn")?.addEventListener("click", () => copyText(targetUrl, "已复制新访问地址"));

    const cdTimer = window.setInterval(() => {
      left -= 1;
      const el = document.getElementById("cd-timer-text");
      if (left <= 0) {
        window.clearInterval(cdTimer);
        if (updated.restart_required) {
          if (el) el.innerHTML = `端口已更改，请先在终端执行 <code>systemctl restart vpshub</code> 或点击「立即前往新地址」。`;
        } else {
          window.location.href = targetUrl;
        }
        return;
      }
      if (el) el.innerHTML = `将在 <strong style="color:var(--accent)">${left}</strong> 秒后跳转至新地址...`;
    }, 1000);
  }

  function renderAccountSection(body) {
    const s = curSettings;
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">修改管理员用户名与密码</h2>
            <p class="card-sub">修改密码后会自动清空所有旧会话并要求重新登录，确保账号安全。</p>
          </div>
        </div>
        <form id="form-creds">
          <div class="field">
            <label for="cred-cur-pw">当前密码（必填校验）</label>
            <input id="cred-cur-pw" type="password" required autocomplete="current-password">
          </div>
          <div class="form-row">
            <div class="field">
              <label for="cred-new-user">新用户名（留空表示不改）</label>
              <input id="cred-new-user" type="text" placeholder="当前：${esc(s.admin_username)}">
            </div>
            <div class="field">
              <label for="cred-new-pw">新密码（至少 8 位，留空表示不改）</label>
              <input id="cred-new-pw" type="password" autocomplete="new-password">
            </div>
          </div>
          <button type="submit" class="btn btn-primary">保存新账密</button>
        </form>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">会话超时与防爆破策略</h2>
            <p class="card-sub">长时间无操作自动退出登录；同一来源 IP 连续输错密码达上限后临时锁定。</p>
          </div>
        </div>
        <form id="form-sec-policy">
          <div class="form-row-3">
            <div class="field">
              <label for="pol-idle">无操作自动退出（分钟）</label>
              <input id="pol-idle" type="number" min="5" max="1440" value="${esc(s.session_idle_minutes)}" required>
            </div>
            <div class="field">
              <label for="pol-fail">允许连续失败次数</label>
              <input id="pol-fail" type="number" min="3" max="20" value="${esc(s.max_login_failures)}" required>
            </div>
            <div class="field">
              <label for="pol-lock">临时锁定时长（分钟）</label>
              <input id="pol-lock" type="number" min="1" max="1440" value="${esc(s.lockout_minutes)}" required>
            </div>
          </div>
          <button type="submit" class="btn btn-primary">保存安全策略</button>
        </form>
      </div>
    `;

    body.querySelector("#form-creds")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiPut("/api/settings/credentials", {
          current_password: body.querySelector("#cred-cur-pw").value,
          new_username: body.querySelector("#cred-new-user").value.trim(),
          new_password: body.querySelector("#cred-new-pw").value,
        });
        if (res.username && onUsernameChanged) onUsernameChanged(res.username);
        if (res.relogin_required) {
          toast("密码已更新，请使用新密码重新登录", "ok");
          onForceRelogin();
          return;
        }
        toast("用户名已更新", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "更新账密失败", "danger");
      }
    });

    body.querySelector("#form-sec-policy")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await apiPut("/api/settings/security", {
          session_idle_minutes: parseInt(body.querySelector("#pol-idle").value, 10),
          max_login_failures: parseInt(body.querySelector("#pol-fail").value, 10),
          lockout_minutes: parseInt(body.querySelector("#pol-lock").value, 10),
        });
        toast("会话与防爆破策略已保存", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "保存失败", "danger");
      }
    });
  }

  function renderTOTPSection(body) {
    const s = curSettings;
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">移动动态码二次验证（TOTP 2FA）</h2>
            <p class="card-sub">绑定 Google / Microsoft Authenticator / Authy 等验证器。必须扫码后验证一次 6 位动态码通过才会正式生效。</p>
          </div>
          <span class="badge ${s.totp_enabled ? "ok" : "warn"}">${s.totp_enabled ? `已启用（剩余恢复码 ${recoveryRemaining} 个）` : "未启用"}</span>
        </div>

        <div id="totp-area">
          ${
            s.totp_enabled
              ? `
            <div class="alert ok">2FA 已开启，登录时需要提供 6 位动态码或一次性应急恢复码。若手机丢失可在终端执行 <code>vps_reset --disable-2fa</code>。</div>
            <form id="form-totp-disable">
              <div class="form-row-3">
                <div class="field">
                  <label for="totp-dis-pw">当前管理员密码</label>
                  <input id="totp-dis-pw" type="password" required>
                </div>
                <div class="field">
                  <label for="totp-dis-code">6 位动态码（或留空改填恢复码）</label>
                  <input id="totp-dis-code" type="text" maxlength="6" placeholder="6 位数字">
                </div>
                <div class="field">
                  <label for="totp-dis-rec">一次性应急恢复码</label>
                  <input id="totp-dis-rec" type="text" placeholder="ABCDE-12345">
                </div>
              </div>
              <button type="submit" class="btn btn-danger">验证并关闭 2FA</button>
            </form>
          `
              : `
            <p class="td-muted" style="margin-top:0;">点击下方按钮会在服务端离线生成二维码与密钥（纯本地生成，不请求任何外部二维码接口）。</p>
            <button type="button" class="btn btn-primary" id="btn-totp-setup">生成绑定二维码</button>
            <div id="totp-setup-box" style="margin-top:14px;"></div>
          `
          }
        </div>
        <div id="totp-recovery-box"></div>
      </div>
    `;

    body.querySelector("#btn-totp-setup")?.addEventListener("click", async () => {
      try {
        const res = await apiPost("/api/security/totp/setup", {});
        const box = body.querySelector("#totp-setup-box");
        box.innerHTML = `
          <div class="qr-panel">
            <img class="qr-img" src="${esc(res.qr_data_url)}" alt="2FA 二维码">
            <div style="flex:1;min-width:220px;">
              <div style="font-weight:600;margin-bottom:6px;">第一步：用手机验证器扫左边二维码</div>
              <div class="field">
                <label>无法扫码时手动输入密钥（Base32）</label>
                <div class="url-highlight" style="font-size:12.5px;">
                  <span>${esc(res.secret)}</span>
                  <button type="button" class="btn btn-sm" id="btn-copy-secret">复制</button>
                </div>
              </div>
              <div class="field">
                <label>otpauth:// 链接备用</label>
                <div class="btn-group">
                  <input type="text" readonly value="${esc(res.otpauth_uri)}" style="flex:1;">
                  <button type="button" class="btn btn-sm" id="btn-copy-uri">复制链接</button>
                </div>
              </div>
            </div>
          </div>
          <form id="form-totp-verify" class="form-inline">
            <div class="field" style="width:220px;margin-bottom:0;">
              <label for="totp-verify-code">第二步：输入验证器显示的 6 位动态码</label>
              <input id="totp-verify-code" type="text" inputmode="numeric" maxlength="6" placeholder="例如 123456" required>
            </div>
            <button type="submit" class="btn btn-primary">验证并正式启用 2FA</button>
          </form>
        `;
        box.querySelector("#btn-copy-secret")?.addEventListener("click", () => copyText(res.secret, "已复制 2FA 密钥"));
        box.querySelector("#btn-copy-uri")?.addEventListener("click", () => copyText(res.otpauth_uri, "已复制 otpauth 链接"));
        box.querySelector("#form-totp-verify")?.addEventListener("submit", async (ev) => {
          ev.preventDefault();
          try {
            const en = await apiPost("/api/security/totp/verify-enable", {
              code: box.querySelector("#totp-verify-code").value.trim(),
            });
            toast("2FA 已正式启用！请立即保存一次性恢复码", "ok", 5000);
            const codes = en.recovery_codes || [];
            openModal({
              title: "2FA 已启用 — 请立即抄录应急恢复码",
              closeOnBackdrop: false,
              bodyHTML: `
                <div class="alert warn">以下 8 个恢复码<strong>仅显示这一次</strong>，每个只能使用一次。手机丢失时可用它们救急登录！</div>
                <div class="code-grid">${codes.map((c) => `<div class="recovery-chip">${esc(c)}</div>`).join("")}</div>
              `,
              footerButtons: [
                { label: "一键复制全部恢复码", onClick: () => copyText(codes.join("\n"), "已复制全部 8 个恢复码") },
                { label: "我已妥善保存", className: "btn-primary", onClick: (close) => { close(); loadSettings(); } },
              ],
            });
          } catch (err) {
            toast(err.message || "动态码校验失败", "danger");
          }
        });
      } catch (err) {
        toast(err.message || "生成 2FA 二维码失败", "danger");
      }
    });

    body.querySelector("#form-totp-disable")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await apiPost("/api/security/totp/disable", {
          current_password: body.querySelector("#totp-dis-pw").value,
          code: body.querySelector("#totp-dis-code").value.trim(),
          recovery_code: body.querySelector("#totp-dis-rec").value.trim(),
        });
        toast("已关闭 TOTP 2FA", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "关闭 2FA 失败", "danger");
      }
    });
  }

  function renderCaptchaSection(body) {
    const s = curSettings;
    let testToken = "";
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">人机验证（先测后启，防填错密钥锁死自己）</h2>
            <p class="card-sub">平时面板 100% 离线零外部依赖；仅在你保存并主动点击测试/启用时才按需加载对应官方组件。</p>
          </div>
          <span class="badge ${s.captcha_enabled ? "ok" : s.captcha_tested ? "accent" : "warn"}">
            ${s.captcha_enabled ? "已启用" : s.captcha_tested ? "已测试可启用" : "未测试 / 未启用"}
          </span>
        </div>

        <form id="form-cap-cfg">
          <div class="form-row-3">
            <div class="field">
              <label for="cap-provider">验证服务商</label>
              <select id="cap-provider">
                <option value="" ${!s.captcha_provider ? "selected" : ""}>不使用</option>
                <option value="turnstile" ${s.captcha_provider === "turnstile" ? "selected" : ""}>Cloudflare Turnstile（推荐）</option>
                <option value="recaptcha" ${s.captcha_provider === "recaptcha" ? "selected" : ""}>Google reCAPTCHA</option>
              </select>
            </div>
            <div class="field">
              <label for="cap-site">Site Key（公钥）</label>
              <input id="cap-site" type="text" value="${esc(s.captcha_site_key)}" placeholder="从 Cloudflare / Google 后台复制">
            </div>
            <div class="field">
              <label for="cap-secret">Secret Key（私钥）</label>
              <input id="cap-secret" type="password" placeholder="${s.captcha_has_secret ? "已保存（如需更改请重新填写）" : "必填"}">
            </div>
          </div>
          <button type="submit" class="btn btn-primary">第一步：保存配置</button>
        </form>

        <hr style="border:none;border-top:1px solid var(--border);margin:18px 0;">

        <div class="field">
          <label>第二步：加载组件完成一次测试验证</label>
          <div class="btn-group" style="margin-bottom:8px;">
            <button type="button" class="btn btn-sm" id="btn-cap-load-widget" ${!s.captcha_provider || !s.captcha_site_key ? "disabled" : ""}>加载官方验证组件</button>
            <button type="button" class="btn btn-sm btn-accent" id="btn-cap-test" ${!s.captcha_provider || !s.captcha_has_secret ? "disabled" : ""}>提交测试验证</button>
          </div>
          <div id="cap-widget-box" class="td-muted" style="margin-bottom:8px;">点击“加载官方验证组件”后再提交测试。</div>
          <input id="cap-manual-token" type="text" placeholder="或手动输入测试 Token（离线调试用）">
        </div>

        <div class="switch-row" style="margin-top:14px;margin-bottom:0;">
          <div>
            <div class="switch-label">第三步：正式启用登录页人机验证</div>
            <div class="switch-desc">
              ${s.captcha_tested ? "已通过测试验证，可安全启用。" : "必须先通过第二步测试验证后，才能开启此开关。"}
            </div>
          </div>
          <button type="button" class="btn ${s.captcha_enabled ? "btn-danger" : "btn-primary"}" id="btn-cap-toggle" ${!s.captcha_enabled && !s.captcha_tested ? "disabled" : ""}>
            ${s.captcha_enabled ? "关闭人机验证" : "正式启用"}
          </button>
        </div>
      </div>
    `;

    body.querySelector("#form-cap-cfg")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await apiPut("/api/security/captcha/config", {
          provider: body.querySelector("#cap-provider").value,
          site_key: body.querySelector("#cap-site").value.trim(),
          secret_key: body.querySelector("#cap-secret").value.trim(),
        });
        toast(res.message || "已保存", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "保存失败", "danger");
      }
    });

    body.querySelector("#btn-cap-load-widget")?.addEventListener("click", async () => {
      const box = body.querySelector("#cap-widget-box");
      box.textContent = "正在加载官方组件...";
      try {
        if (s.captcha_provider === "turnstile") {
          await loadScriptOnce("https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit");
          box.innerHTML = "";
          window.turnstile.render(box, {
            sitekey: s.captcha_site_key,
            theme: "dark",
            callback: (t) => { testToken = t; toast("已取得测试令牌，请点「提交测试验证」", "ok"); },
          });
        } else {
          await loadScriptOnce("https://www.google.com/recaptcha/api.js?render=explicit");
          box.innerHTML = "";
          window.grecaptcha.ready(() => {
            window.grecaptcha.render(box, {
              sitekey: s.captcha_site_key,
              theme: "dark",
              callback: (t) => { testToken = t; toast("已取得测试令牌，请点「提交测试验证」", "ok"); },
            });
          });
        }
      } catch (err) {
        box.textContent = err.message;
      }
    });

    body.querySelector("#btn-cap-test")?.addEventListener("click", async () => {
      const manual = body.querySelector("#cap-manual-token").value.trim();
      const token = testToken || manual;
      if (!token) {
        toast("请先完成验证组件操作或填入测试 Token", "warn");
        return;
      }
      try {
        const res = await apiPost("/api/security/captcha/test", { token });
        toast(res.message || "测试通过", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "测试失败", "danger", 5000);
      }
    });

    body.querySelector("#btn-cap-toggle")?.addEventListener("click", async () => {
      try {
        await apiPut("/api/security/captcha/enable", { enabled: !s.captcha_enabled });
        toast(!s.captcha_enabled ? "已正式启用人机验证" : "已关闭人机验证", "ok");
        await loadSettings();
      } catch (err) {
        toast(err.message || "切换失败", "danger");
      }
    });
  }

  function renderAuditSection(body) {
    body.innerHTML = `
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">操作审计日志</h2>
            <p class="card-sub">完整记录面板登录、设置修改、防火墙变更、BBR/Swap 与服务启停操作，支持按模块、日期与关键词检索。</p>
          </div>
        </div>
        <form id="form-audit-filter" class="form-inline" style="margin-bottom:14px;">
          <div class="field" style="width:150px;margin-bottom:0;">
            <label for="aud-module">所属模块</label>
            <select id="aud-module">
              <option value="">全部模块</option>
              <option value="auth">登录认证 (auth)</option>
              <option value="dashboard">首页仪表盘 (dashboard)</option>
              <option value="firewall">防火墙 (firewall)</option>
              <option value="settings">面板设置 (settings)</option>
              <option value="security">安全策略 (security)</option>
            </select>
          </div>
          <div class="field" style="width:150px;margin-bottom:0;">
            <label for="aud-from">开始日期</label>
            <input id="aud-from" type="date">
          </div>
          <div class="field" style="width:150px;margin-bottom:0;">
            <label for="aud-to">结束日期</label>
            <input id="aud-to" type="date">
          </div>
          <div class="field" style="flex:1;min-width:180px;margin-bottom:0;">
            <label for="aud-q">关键词</label>
            <input id="aud-q" type="search" placeholder="动作 / 详情关键词">
          </div>
          <button type="submit" class="btn btn-primary">检索</button>
        </form>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>时间</th>
                <th>操作人</th>
                <th>来源 IP</th>
                <th>模块</th>
                <th>动作</th>
                <th>详细说明</th>
              </tr>
            </thead>
            <tbody id="aud-tbody">
              <tr><td colspan="6" class="td-muted">正在加载...</td></tr>
            </tbody>
          </table>
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-top:12px;">
          <span class="td-muted" id="aud-total">共 0 条</span>
          <div class="btn-group">
            <button type="button" class="btn btn-sm" id="aud-prev">上一页</button>
            <button type="button" class="btn btn-sm" id="aud-next">下一页</button>
          </div>
        </div>
      </div>
    `;

    async function fetchLogs() {
      const qs = new URLSearchParams();
      const mod = body.querySelector("#aud-module").value;
      const from = body.querySelector("#aud-from").value;
      const to = body.querySelector("#aud-to").value;
      const q = body.querySelector("#aud-q").value.trim();
      if (mod) qs.set("module", mod);
      if (from) qs.set("from", `${from}T00:00:00Z`);
      if (to) qs.set("to", `${to}T23:59:59Z`);
      if (q) qs.set("q", q);
      qs.set("limit", String(auditLimit));
      qs.set("offset", String(auditOffset));

      try {
        const res = await apiGet(`/api/audit?${qs.toString()}`);
        if (stopped) return;
        const items = res.items || [];
        const total = Number(res.total || 0);
        body.querySelector("#aud-total").textContent = `共 ${total} 条（当前第 ${Math.floor(auditOffset / auditLimit) + 1} 页）`;
        body.querySelector("#aud-prev").disabled = auditOffset <= 0;
        body.querySelector("#aud-next").disabled = auditOffset + auditLimit >= total;

        const tbody = body.querySelector("#aud-tbody");
        if (items.length === 0) {
          tbody.innerHTML = `<tr><td colspan="6" class="td-muted">没有匹配的审计记录</td></tr>`;
          return;
        }
        tbody.innerHTML = items
          .map(
            (it) => `
          <tr>
            <td class="td-muted" style="white-space:nowrap;">${esc(formatTime(it.created_at))}</td>
            <td class="mono">${esc(it.actor)}</td>
            <td class="mono td-muted">${esc(it.client_ip)}</td>
            <td><span class="badge">${esc(it.module)}</span></td>
            <td class="mono" style="font-size:12px;">${esc(it.action)}</td>
            <td class="td-muted">${esc(it.detail)}</td>
          </tr>`
          )
          .join("");
      } catch (err) {
        if (!stopped) toast(err.message || "查询审计日志失败", "danger");
      }
    }

    body.querySelector("#form-audit-filter")?.addEventListener("submit", (e) => {
      e.preventDefault();
      auditOffset = 0;
      fetchLogs();
    });
    body.querySelector("#aud-prev")?.addEventListener("click", () => {
      auditOffset = Math.max(0, auditOffset - auditLimit);
      fetchLogs();
    });
    body.querySelector("#aud-next")?.addEventListener("click", () => {
      auditOffset += auditLimit;
      fetchLogs();
    });

    fetchLogs();
  }

  loadSettings();
  return () => {
    stopped = true;
  };
}
