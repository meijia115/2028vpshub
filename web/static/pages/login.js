import { apiPost } from "../api.js";
import { esc } from "../ui.js";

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
    s.onerror = () => reject(new Error("无法加载官方人机验证组件（请检查网络是否可访问）"));
    document.head.appendChild(s);
  });
}

export function renderLoginPage(root, authStatus, onSuccess) {
  const totpRequired = Boolean(authStatus.totp_required);
  const captchaEnabled = Boolean(authStatus.captcha_enabled);
  const captchaProvider = authStatus.captcha_provider || "";
  const captchaSiteKey = authStatus.captcha_site_key || "";

  let useRecovery = false;
  let captchaToken = "";

  root.innerHTML = `
    <div class="login-shell">
      <div class="login-card">
        <div class="login-brand">
          <div class="brand-logo">VH</div>
          <div>
            <h1>VPS Hub 控制台</h1>
            <p>零代码轻量 VPS 运维 · GitHub Dark 深色面板</p>
          </div>
        </div>

        <div id="login-error" class="alert danger hidden"></div>

        <form id="login-form" autocomplete="off">
          <div class="field">
            <label for="login-user">管理员用户名</label>
            <input id="login-user" type="text" placeholder="默认 admin" required autocomplete="username">
          </div>

          <div class="field">
            <label for="login-pass">管理员密码</label>
            <input id="login-pass" type="password" placeholder="请输入登录密码" required autocomplete="current-password">
          </div>

          ${
            totpRequired
              ? `
          <div class="field" id="totp-box">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <label for="login-totp" id="totp-label">6 位动态码（2FA 二次验证）</label>
              <button type="button" class="btn btn-ghost btn-sm" id="btn-toggle-recovery">改用应急恢复码</button>
            </div>
            <input id="login-totp" type="text" inputmode="numeric" maxlength="6" placeholder="打开手机验证器输入 6 位数字">
            <input id="login-recovery" class="hidden" type="text" placeholder="例如 ABCDE-12345（每码仅限一次）">
            <span class="field-hint">手机丢失时可点右上角切换使用一次性应急恢复码；如全部丢失可在服务器终端执行 <code>vps_reset</code> 解除。</span>
          </div>`
              : ""
          }

          ${
            captchaEnabled
              ? `
          <div class="field">
            <label>人机验证（${esc(captchaProvider === "turnstile" ? "Cloudflare Turnstile" : "Google reCAPTCHA")}）</label>
            <div id="login-captcha-widget" style="min-height:66px;display:flex;align-items:center;color:var(--text-muted);font-size:12.5px;">
              正在按需加载官方验证组件...
            </div>
            <input id="login-captcha-manual" class="hidden" type="text" placeholder="组件无法加载时，可手动粘贴验证 Token">
          </div>`
              : ""
          }

          <button type="submit" class="btn btn-primary btn-block" id="btn-login-submit" style="margin-top:8px;padding:10px 14px;">
            安全登录
          </button>
        </form>

        <div class="login-foot">
          提示：首次使用 IP + 自签证书访问时，浏览器提示“连接不是私密连接”属正常现象，点击“高级 → 继续前往”即可。若被锁在门外，可在服务器终端运行 <code>vps_reset</code> 一键自救。
        </div>
      </div>
    </div>
  `;

  const errBox = root.querySelector("#login-error");
  const showError = (msg) => {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  };

  if (totpRequired) {
    const toggleBtn = root.querySelector("#btn-toggle-recovery");
    const totpInput = root.querySelector("#login-totp");
    const recInput = root.querySelector("#login-recovery");
    const label = root.querySelector("#totp-label");
    toggleBtn?.addEventListener("click", () => {
      useRecovery = !useRecovery;
      totpInput.classList.toggle("hidden", useRecovery);
      recInput.classList.toggle("hidden", !useRecovery);
      label.textContent = useRecovery ? "一次性应急恢复码" : "6 位动态码（2FA 二次验证）";
      toggleBtn.textContent = useRecovery ? "改用 6 位动态码" : "改用应急恢复码";
    });
  }

  if (captchaEnabled && captchaSiteKey) {
    const box = root.querySelector("#login-captcha-widget");
    const manual = root.querySelector("#login-captcha-manual");
    (async () => {
      try {
        if (captchaProvider === "turnstile") {
          await loadScriptOnce("https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit");
          box.innerHTML = "";
          window.turnstile.render(box, {
            sitekey: captchaSiteKey,
            theme: "dark",
            callback: (t) => { captchaToken = t; },
          });
        } else if (captchaProvider === "recaptcha") {
          await loadScriptOnce("https://www.google.com/recaptcha/api.js?render=explicit");
          box.innerHTML = "";
          window.grecaptcha.ready(() => {
            window.grecaptcha.render(box, {
              sitekey: captchaSiteKey,
              theme: "dark",
              callback: (t) => { captchaToken = t; },
            });
          });
        }
      } catch (err) {
        box.textContent = `${err.message}；你也可以在下方手动粘贴令牌，或通过 vps_reset 关闭人机验证。`;
        manual?.classList.remove("hidden");
      }
    })();
  }

  root.querySelector("#login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    errBox.classList.add("hidden");
    const btn = root.querySelector("#btn-login-submit");
    const username = root.querySelector("#login-user").value.trim();
    const password = root.querySelector("#login-pass").value;
    const manualCap = root.querySelector("#login-captcha-manual")?.value.trim() || "";

    const payload = {
      username,
      password,
      totp_code: totpRequired && !useRecovery ? (root.querySelector("#login-totp")?.value.trim() || "") : "",
      recovery_code: totpRequired && useRecovery ? (root.querySelector("#login-recovery")?.value.trim() || "") : "",
      captcha_token: captchaEnabled ? (captchaToken || manualCap) : "",
    };

    btn.disabled = true;
    btn.textContent = "正在验证...";
    try {
      const res = await apiPost("/api/auth/login", payload, { skipAuthRedirect: true });
      onSuccess(res);
    } catch (err) {
      showError(err.message || "登录失败");
    } finally {
      btn.disabled = false;
      btn.textContent = "安全登录";
    }
  });
}
