import { apiDelete, apiGet, apiPost } from "../api.js";
import { bindAdvPanels, confirmDialog, copyText, esc, formatTime, openModal, toast } from "../ui.js";

function statusBadge(cert) {
  const x = cert.x509 || {};
  if (cert.status === "valid") {
    return `<span class="badge ok"><i class="dot"></i>有效 · 剩 ${esc(x.days_remaining)} 天</span>`;
  }
  if (cert.status === "expiring") {
    return `<span class="badge warn"><i class="dot"></i>即将到期 · 剩 ${esc(x.days_remaining)} 天</span>`;
  }
  if (cert.status === "expired") {
    return `<span class="badge danger"><i class="dot"></i>已过期</span>`;
  }
  if (cert.status === "error") {
    return `<span class="badge danger"><i class="dot"></i>操作失败</span>`;
  }
  return `<span class="badge warn"><i class="dot"></i>文件缺失</span>`;
}

export function mountCertsSection(container, { navigate, mode = "certs", onSwitchTab, onRegisterActions } = {}) {
  let disposed = false;
  let snap = null;
  let issueMethod = "webroot";
  let matchedCred = null;
  let matchedRoot = "";

  container.innerHTML = `
    <div id="cert-acme-banner"></div>
    <div id="cert-content-root">
      <div class="card"><span class="td-muted">正在加载证书与 DNS 凭证信息...</span></div>
    </div>
    <div id="cert-drawer-root"></div>
  `;

  function registerHeaderActions() {
    if (typeof onRegisterActions !== "function") return;
    if (mode === "dns") {
      onRegisterActions([
        { label: "刷新", onClick: () => loadData(true) },
        { label: "+ 新增 DNS 凭证", className: "btn-primary", onClick: () => openCredentialModal(null) },
      ]);
    } else {
      onRegisterActions([
        { label: "刷新", onClick: () => loadData(true) },
        {
          label: "+ 申请新证书",
          className: "btn-primary",
          disabled: Boolean(snap && !snap.acme_installed),
          onClick: () => openIssueModal(),
        },
      ]);
    }
  }

  registerHeaderActions();

  async function loadData(showToast = false) {
    try {
      const res = await apiGet("/api/certs");
      if (disposed) return;
      snap = res.data || {};
      registerHeaderActions();
      renderAll();
      if (showToast) toast("已刷新证书与 DNS 凭证状态", "ok", 2200);
    } catch (err) {
      if (disposed) return;
      const root = container.querySelector("#cert-content-root");
      if (root) {
        root.innerHTML = `<div class="alert danger">加载 SSL 证书失败：${esc(err.message)}</div>`;
      }
    }
  }

  function renderAll() {
    if (!snap) return;
    const banner = container.querySelector("#cert-acme-banner");
    if (banner) {
      if (!snap.acme_installed && mode === "certs") {
        banner.innerHTML = `
          <div class="alert warn m2-banner">
            <div>
              <strong>尚未安装 acme.sh 证书工具</strong>
              <div class="field-hint" style="margin-top:4px">为保持低内存占用，acme.sh 已放入「软件商城」按需安装。装好后将自动切换默认 CA 为 Let's Encrypt，配合 Caddy 80 端口验证目录零停机续签。</div>
            </div>
            <button type="button" class="btn btn-sm btn-primary" id="cert-goto-store">前往软件商城安装</button>
          </div>
        `;
        banner.querySelector("#cert-goto-store")?.addEventListener("click", () => {
          if (typeof navigate === "function") navigate("appstore");
        });
      } else {
        banner.innerHTML = "";
      }
    }

    if (mode === "dns") {
      renderDnsTab();
    } else {
      renderCertsTab();
    }
  }

  function renderDnsTab() {
    const root = container.querySelector("#cert-content-root");
    if (!root) return;
    const creds = snap.credentials || [];
    const providers = snap.providers || [];

    root.innerHTML = `
      <div class="grid-2-1">
        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">DNS API 凭证库（按根域名归档）</h2>
              <p class="card-sub">同一根域名（如 example.com）下的任意子域名签发证书时可自动下拉复用；列表严格脱敏，绝不显示明文密钥。</p>
            </div>
            <span class="badge accent">${creds.length} 组凭证</span>
          </div>
          ${
            creds.length === 0
              ? `<div class="empty-box">暂未保存 DNS API 凭证。如仅用单域名 80 端口验证可跳过此步，直接点击「2. 证书管理」申请证书；如需泛域名（*.example.com）请先点右上角「+ 新增 DNS 凭证」。</div>`
              : `<div class="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>根域名</th>
                        <th>DNS 服务商</th>
                        <th>脱敏密钥预览</th>
                        <th>备注</th>
                        <th>更新时间</th>
                        <th>操作</th>
                      </tr>
                    </thead>
                    <tbody>
                      ${creds
                        .map((c) => {
                          const fieldText = (c.fields || [])
                            .filter((f) => f.configured)
                            .map((f) => `${esc(f.env_key)}: ${esc(f.masked_value)}`)
                            .join(" · ");
                          return `
                            <tr>
                              <td><strong>${esc(c.root_domain)}</strong></td>
                              <td><span class="badge accent">${esc(c.provider_name)}</span></td>
                              <td class="mono" style="font-size:12px">${fieldText || "-"}</td>
                              <td class="td-muted">${esc(c.label || "-")}</td>
                              <td class="td-muted">${esc(formatTime(c.updated_at))}</td>
                              <td>
                                <div class="btn-group">
                                  <button type="button" class="btn btn-sm" data-cred-edit="${c.id}">更新</button>
                                  <button type="button" class="btn btn-sm btn-danger" data-cred-del="${c.id}">删除</button>
                                </div>
                              </td>
                            </tr>
                          `;
                        })
                        .join("")}
                    </tbody>
                  </table>
                </div>`
          }
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">配置指引与环境状态</h2>
              <p class="card-sub">按根域名保存一次，后续签发泛域名或子域名证书自动识别复用。</p>
            </div>
          </div>
          <div class="status-list" style="margin-bottom:12px">
            <div class="status-kv">
              <span class="k">acme.sh 工具</span>
              <span class="v">${snap.acme_installed ? `<span class="badge ok"><i class="dot"></i>已就绪</span>` : `<span class="badge warn">未安装</span>`}</span>
            </div>
            <div class="status-kv">
              <span class="k">已托管证书数</span>
              <span class="v">${(snap.certificates || []).length} 张</span>
            </div>
            <div class="status-kv">
              <span class="k">支持 DNS 服务商</span>
              <span class="v">${providers.length} 家</span>
            </div>
          </div>
          <div class="btn-row" style="margin-bottom:12px">
            <button type="button" class="btn btn-sm btn-accent" id="dns-goto-certs">下一步：2. 证书管理 →</button>
            ${!snap.acme_installed ? `<button type="button" class="btn btn-sm" id="dns-goto-store">去软件商城装 acme.sh</button>` : ""}
          </div>
          <div class="adv-panel is-compact" data-adv-panel>
            <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
              <span class="adv-panel-arrow" aria-hidden="true">▸</span>
              <span class="adv-panel-label">支持的 DNS 服务商与密钥说明</span>
            </button>
            <div class="adv-panel-body">
              <ul style="margin:0 0 8px 16px;padding:0;font-size:12px;color:var(--text-muted);line-height:1.6">
                ${providers.map((p) => `<li><strong>${esc(p.name)}</strong>（<code class="mono">${esc(p.id)}</code>）</li>`).join("") || "<li>暂无服务商列表</li>"}
              </ul>
              <p class="field-hint" style="margin:0 0 8px">凭证加密归档存储于面板数据库，列表与导出均脱敏处理，仅在调用 acme.sh 签发/续签时通过环境变量注入。</p>
            </div>
          </div>
        </div>
      </div>
    `;

    bindAdvPanels(root);
    root.querySelector("#dns-goto-certs")?.addEventListener("click", () => {
      if (typeof onSwitchTab === "function") onSwitchTab("certs");
    });
    root.querySelector("#dns-goto-store")?.addEventListener("click", () => {
      if (typeof navigate === "function") navigate("appstore");
    });
    root.querySelectorAll("[data-cred-edit]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const c = (snap.credentials || []).find((x) => String(x.id) === String(btn.dataset.credEdit));
        if (c) openCredentialModal(c);
      });
    });
    root.querySelectorAll("[data-cred-del]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.credDel;
        const ok = await confirmDialog({
          title: "删除 DNS API 凭证",
          message: "删除后，使用该凭证的泛域名证书下次手动续签时需要重新提供 API 密钥。确定删除吗？",
          confirmLabel: "删除凭证",
          danger: true,
        });
        if (!ok) return;
        btn.disabled = true;
        try {
          await apiDelete(`/api/certs/credentials/${id}`);
          toast("已删除 DNS API 凭证", "ok");
          await loadData(false);
        } catch (err) {
          toast(`删除失败：${err.message}`, "danger");
          btn.disabled = false;
        }
      });
    });
  }

  function renderCertsTab() {
    const root = container.querySelector("#cert-content-root");
    if (!root) return;
    const certs = snap.certificates || [];

    const tableHTML = !certs.length
      ? `<div class="empty-box">还没有任何 SSL 证书。点击右上角「+ 申请新证书」即可为你的域名快速签发。</div>`
      : `<div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>域名</th>
                <th>验证方式</th>
                <th>状态 / 剩余天数</th>
                <th>到期时间</th>
                <th>引用站点</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody>
              ${certs
                .map((c) => {
                  const x = c.x509 || {};
                  const methodText = c.method === "dns" ? `DNS API（${c.provider_name || c.dns_provider}）` : "80 webroot";
                  const caLabel = c.ca_server === "google" ? "Google Public CA" : (x.issuer || "Let's Encrypt");
                  const alts = (c.alt_domains || []).length ? `<div class="td-muted" style="font-size:11.5px">附加：${esc(c.alt_domains.join(", "))}</div>` : "";
                  const pathInfo = `<div class="td-muted mono" style="font-size:11px;margin-top:2px">${esc(c.cert_path)}</div>`;
                  return `
                    <tr>
                      <td>
                        <strong>${esc(c.domain)}</strong>
                        ${alts}
                        ${pathInfo}
                      </td>
                      <td>
                        <span class="badge">${esc(methodText)}</span>
                        <div class="td-muted" style="font-size:11.5px;margin-top:2px">${esc(c.key_type || "ec-384")} · ${esc(caLabel)}</div>
                      </td>
                      <td>${statusBadge(c)}</td>
                      <td class="td-muted" style="white-space:nowrap">${x.not_after ? esc(formatTime(x.not_after)) : "-"}</td>
                      <td>${c.used_by_sites > 0 ? `<span class="badge accent">${c.used_by_sites} 个站点</span>` : `<span class="td-muted">未使用</span>`}</td>
                      <td>
                        <div class="btn-group">
                          <button type="button" class="btn btn-sm" data-cert-renew="${c.id}" ${snap.acme_installed ? "" : "disabled"}>立即续签</button>
                          <button type="button" class="btn btn-sm" data-cert-log="${c.id}">日志</button>
                          <button type="button" class="btn btn-sm btn-danger" data-cert-del="${c.id}">删除</button>
                        </div>
                      </td>
                    </tr>
                  `;
                })
                .join("")}
            </tbody>
          </table>
        </div>`;

    root.innerHTML = `
      <div class="grid-2-1">
        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">已托管 SSL 证书</h2>
              <p class="card-sub">到期时间与剩余天数由面板直接读取证书文件实时解析。</p>
            </div>
            <span class="badge accent">${certs.length} 张</span>
          </div>
          ${tableHTML}
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <h2 class="card-title">acme.sh 运行摘要</h2>
              <p class="card-sub">证书由 acme.sh 独立签发并部署到统一证书目录，自动完成续签与服务重载。</p>
            </div>
          </div>
          <div class="status-list" style="margin-bottom:12px">
            <div class="status-kv">
              <span class="k">acme.sh 状态</span>
              <span class="v">${snap.acme_installed ? `<span class="badge ok"><i class="dot"></i>${esc(snap.acme_version || "已就绪")}</span>` : `<span class="badge warn">未安装</span>`}</span>
            </div>
            <div class="status-kv">
              <span class="k">80 验证目录</span>
              <span class="v">${esc(snap.webroot_dir || "/var/www/_acme")}</span>
            </div>
            <div class="status-kv">
              <span class="k">独立证书目录</span>
              <span class="v">${esc(snap.cert_dir || "/etc/ssl/vpshub")}</span>
            </div>
            <div class="status-kv">
              <span class="k">DNS API 凭证</span>
              <span class="v">${(snap.credentials || []).length} 组</span>
            </div>
            <div class="status-kv">
              <span class="k">Google Public CA</span>
              <span class="v">${snap.google_ca?.registered ? `<span class="badge ok"><i class="dot"></i>已绑定 Google CA 账户</span>` : `<span class="badge">未绑定</span>`}</span>
            </div>
          </div>
          <div class="btn-row" style="margin-bottom:12px">
            <button type="button" class="btn btn-sm" id="cert-cfg-google-ca">${snap.google_ca?.registered ? "查看/更新 Google CA" : "绑定 Google CA"}</button>
            <button type="button" class="btn btn-sm" id="cert-goto-dns">管理 DNS 凭证</button>
            <button type="button" class="btn btn-sm btn-accent" id="cert-goto-sites">下一步：3. 网站管理 →</button>
          </div>
          <div class="adv-panel is-compact" data-adv-panel>
            <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
              <span class="adv-panel-arrow" aria-hidden="true">▸</span>
              <span class="adv-panel-label">密钥算法与自动续签机制说明</span>
            </button>
            <div class="adv-panel-body">
              <p class="field-hint" style="margin:0 0 8px">• <strong>默认算法：</strong>使用 EC-384 椭圆曲线密钥签发证书，兼顾安全性与握手性能。</p>
              <p class="field-hint" style="margin:0 0 8px">• <strong>目录隔离：</strong>证书统一部署至 <code class="mono">${esc(snap.cert_dir || "/etc/ssl/vpshub")}</code>，Web 与代理服务不直接引用 acme.sh 内部目录。</p>
              <p class="field-hint" style="margin:0 0 8px">• <strong>零停机续签：</strong>80 端口统一承接 HTTP-01 验证请求，续签完成后自动平滑重载关联服务。</p>
            </div>
          </div>
        </div>
      </div>
    `;

    bindAdvPanels(root);
    root.querySelector("#cert-cfg-google-ca")?.addEventListener("click", () => {
      openGoogleCAModal();
    });
    root.querySelector("#cert-goto-dns")?.addEventListener("click", () => {
      if (typeof onSwitchTab === "function") onSwitchTab("dns");
    });
    root.querySelector("#cert-goto-sites")?.addEventListener("click", () => {
      if (typeof onSwitchTab === "function") onSwitchTab("list");
    });

    root.querySelectorAll("[data-cert-renew]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.certRenew;
        const ok = await confirmDialog({
          title: "手动强制续签证书",
          message: "系统将强制续签该证书并重新部署到统一证书目录，成功后自动重载关联服务。是否继续？",
          confirmLabel: "开始续签",
        });
        if (!ok) return;
        btn.disabled = true;
        try {
          await apiPost(`/api/certs/${id}/renew`, {}, { timeoutMs: 240000 });
          toast("证书续签并部署成功，已触发服务重载", "ok");
          await loadData(false);
        } catch (err) {
          toast(`续签失败：${err.message}`, "danger", 5500);
          btn.disabled = false;
        }
      });
    });

    root.querySelectorAll("[data-cert-log]").forEach((btn) => {
      btn.addEventListener("click", () => openLogDrawer(btn.dataset.certLog));
    });

    root.querySelectorAll("[data-cert-del]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.certDel;
        const ok = await confirmDialog({
          title: "删除 SSL 证书记录",
          message: "若该证书正被网站使用，系统会自动拦截防止网站报错。确定删除该证书记录及独立目录下的 PEM 文件吗？",
          confirmLabel: "确认删除",
          danger: true,
        });
        if (!ok) return;
        btn.disabled = true;
        try {
          await apiDelete(`/api/certs/${id}?delete_files=true`);
          toast("已删除证书记录", "ok");
          await loadData(false);
        } catch (err) {
          toast(`删除失败：${err.message}`, "danger", 5000);
          btn.disabled = false;
        }
      });
    });
  }

  function providerFieldsHTML(providerId, prefix = "cf-", { hasExistingSA = false } = {}) {
    const prov = (snap.providers || []).find((p) => p.id === providerId);
    if (!prov) return "";
    const fieldsHTML = prov.fields
      .map((f) => {
        const fid = `${prefix}${esc(f.env_key)}`;
        if (f.input_type === "textarea") {
          const uploadRow =
            f.env_key === "GCLOUD_SA_KEY_JSON"
              ? `<div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap">
                  <label class="btn btn-sm" style="cursor:pointer;margin:0">
                    上传 JSON 密钥文件
                    <input type="file" accept=".json,application/json" data-json-upload="${fid}" style="display:none" />
                  </label>
                  <span class="field-hint" data-json-status="${fid}" style="margin:0">${hasExistingSA ? "已存在 0600 密钥文件（留空则保留原密钥）" : "也可直接粘贴 JSON 内容，留空则复用系统 gcloud 认证"}</span>
                </div>`
              : "";
          return `
            <div class="field">
              <label for="${fid}">${esc(f.label)} ${f.required ? `<span style="color:var(--danger)">*</span>` : ""}</label>
              ${uploadRow}
              <textarea id="${fid}" data-env-key="${esc(f.env_key)}" class="mono" rows="5" autocomplete="off" spellcheck="false" placeholder="${esc(f.placeholder)}" style="font-size:12px;resize:vertical"></textarea>
              <div class="field-hint">${esc(f.hint)}</div>
            </div>`;
        }
        return `
          <div class="field">
            <label for="${fid}">${esc(f.label)} ${f.required ? `<span style="color:var(--danger)">*</span>` : ""}</label>
            <input id="${fid}" data-env-key="${esc(f.env_key)}" type="${f.secret ? "password" : "text"}" autocomplete="off" placeholder="${esc(f.placeholder)}" />
            <div class="field-hint">${esc(f.hint)}</div>
          </div>`;
      })
      .join("");

    const gcloudGuide =
      providerId === "dns_gcloud"
        ? `<div class="adv-panel is-compact" data-adv-panel style="margin:8px 0 10px">
            <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
              <span class="adv-panel-arrow" aria-hidden="true">▸</span>
              <span class="adv-panel-label">Google Cloud DNS 使用指引（GCP 免费机直连推荐）</span>
            </button>
            <div class="adv-panel-body">
              <p class="field-hint" style="margin:0 0 6px">• <strong>适用场景：</strong>GCP VPC 封锁 CDN 出站时，可直接走 Google Cloud DNS API 完成 DNS-01 验证与自动续签。</p>
              <p class="field-hint" style="margin:0 0 6px">• <strong>前置要求：</strong>服务器需安装 <code class="mono">gcloud</code> CLI（<code class="mono">google-cloud-cli</code>），项目已启用 Cloud DNS API，账号拥有 <code class="mono">roles/dns.admin</code> 权限。</p>
              <p class="field-hint" style="margin:0 0 6px">• <strong>认证方式：</strong>若 GCP VM 已自带 <code class="mono">gcloud</code> 登录，所有选填项留空即可（默认使用 <code class="mono">CLOUDSDK_ACTIVE_CONFIG_NAME=default</code>）。</p>
              <p class="field-hint" style="margin:0">• <strong>密钥安全：</strong>上传或粘贴的 Service Account JSON 将以 <code class="mono">0600</code> 权限落盘至 <code class="mono">~/.acme.sh/</code>（随备份/还原自动同步），界面与日志绝不回显完整私钥。</p>
            </div>
          </div>`
        : "";

    return `
      <div class="field-hint" style="margin-bottom:8px">${esc(prov.tip)}</div>
      ${fieldsHTML}
      ${gcloudGuide}
    `;
  }

  function bindProviderFieldEvents(scope) {
    if (!scope) return;
    bindAdvPanels(scope);
    scope.querySelectorAll("[data-json-upload]").forEach((fileInp) => {
      fileInp.addEventListener("change", () => {
        const targetId = fileInp.dataset.jsonUpload;
        const targetArea = scope.querySelector(`#${targetId}`);
        const statusEl = scope.querySelector(`[data-json-status="${targetId}"]`);
        const file = fileInp.files && fileInp.files[0];
        if (!file || !targetArea) return;
        const reader = new FileReader();
        reader.onload = () => {
          const text = String(reader.result || "").trim();
          try {
            const parsed = JSON.parse(text);
            if (!parsed || parsed.type !== "service_account" || !parsed.private_key || !parsed.client_email) {
              toast("该 JSON 不是有效的 Service Account 密钥文件", "danger", 4500);
              if (statusEl) statusEl.textContent = "密钥格式无效：需包含 type=service_account、client_email 与 private_key";
              fileInp.value = "";
              return;
            }
            targetArea.value = text;
            if (statusEl) statusEl.textContent = `已读取 ${file.name}（保存时将以 0600 落盘并脱敏展示）`;
            toast("已读取 Service Account JSON，保存后将自动脱敏", "ok", 2800);
          } catch {
            toast("JSON 文件解析失败，请确认文件内容完整", "danger", 4500);
            if (statusEl) statusEl.textContent = "JSON 解析失败，请重新选择或手动粘贴";
          }
          fileInp.value = "";
        };
        reader.onerror = () => {
          toast("读取密钥文件失败", "danger", 4000);
          fileInp.value = "";
        };
        reader.readAsText(file, "utf-8");
      });
    });
  }

  function openCredentialModal(existing) {
    const providers = (snap && snap.providers) || [];
    const defaultProv = existing ? existing.provider : (providers[0]?.id || "dns_cf");
    const existingHasSA = Boolean(
      existing &&
      existing.provider === "dns_gcloud" &&
      (existing.fields || []).some((f) => f.env_key === "GCLOUD_SA_KEY_JSON" && f.configured)
    );
    const box = openModal({
      title: existing ? `更新 DNS API 凭证（${existing.root_domain}）` : "新增根域名 DNS API 凭证",
      bodyHTML: `
        <div class="field">
          <label for="cm-root">根域名</label>
          <input id="cm-root" type="text" placeholder="例如 example.com" value="${esc(existing ? existing.root_domain : "")}" ${existing ? "readonly" : ""} />
          <div class="field-hint">只需填写根域名（不带前缀和 *.），该域名下所有子域名均可自动复用。</div>
        </div>
        <div class="field">
          <label for="cm-prov">DNS 服务商</label>
          <select id="cm-prov">
            ${providers.map((p) => `<option value="${esc(p.id)}" ${p.id === defaultProv ? "selected" : ""}>${esc(p.name)}（${esc(p.id)}）</option>`).join("")}
          </select>
        </div>
        <div id="cm-fields">${providerFieldsHTML(defaultProv, "cm-f-", { hasExistingSA: existingHasSA })}</div>
        ${existing ? `<div class="field-hint" style="margin-bottom:8px">提示：编辑时留空的密钥字段将保留原值不变。</div>` : ""}
        <div class="field">
          <label for="cm-label">备注名称（选填）</label>
          <input id="cm-label" type="text" placeholder="例如：主站 Cloudflare / GCP Cloud DNS" value="${esc(existing ? existing.label : "")}" />
        </div>
      `,
      footerButtons: [
        { label: "取消", onClick: (close) => close() },
        {
          label: "保存凭证",
          className: "btn-primary",
          onClick: async (close, submitBtn, btnRefs) => {
            const rootDomain = box.querySelector("#cm-root").value.trim();
            const provider = box.querySelector("#cm-prov").value;
            const label = box.querySelector("#cm-label").value.trim();
            const secrets = {};
            box.querySelectorAll("#cm-fields [data-env-key]").forEach((inp) => {
              if (inp.value.trim()) secrets[inp.dataset.envKey] = inp.value.trim();
            });
            submitBtn.disabled = true;
            if (btnRefs?.[0]) btnRefs[0].disabled = true;
            try {
              await apiPost("/api/certs/credentials", { root_domain: rootDomain, provider, label, secrets });
              toast("DNS API 凭证已加密归档保存", "ok");
              close();
              await loadData(false);
            } catch (err) {
              toast(`保存失败：${err.message}`, "danger", 5000);
              submitBtn.disabled = false;
              if (btnRefs?.[0]) btnRefs[0].disabled = false;
            }
          },
        },
      ],
    });

    bindProviderFieldEvents(box.querySelector("#cm-fields"));
    box.querySelector("#cm-prov")?.addEventListener("change", (e) => {
      const fieldsRoot = box.querySelector("#cm-fields");
      fieldsRoot.innerHTML = providerFieldsHTML(e.target.value, "cm-f-", {
        hasExistingSA: existingHasSA && e.target.value === existing?.provider,
      });
      bindProviderFieldEvents(fieldsRoot);
    });
  }

  function googleCAFieldsHTML(prefix = "gca-", gca = null) {
    const reg = Boolean(gca && gca.registered);
    const cmdsHint = `
      <div class="alert info" style="margin:8px 0 10px;font-size:12px;line-height:1.6">
        <div><strong>获取一次性 EAB 密钥（在 GCP Cloud Shell 或已登录 gcloud 的终端执行）：</strong></div>
        <div class="mono" style="margin-top:4px;user-select:all">gcloud services enable publicca.googleapis.com</div>
        <div class="mono" style="user-select:all">gcloud publicca external-account-keys create</div>
      </div>
    `;
    const inputsHTML = `
      ${cmdsHint}
      <div class="field">
        <label for="${prefix}email">联系邮箱 <span style="color:var(--danger)">*</span></label>
        <input id="${prefix}email" type="email" autocomplete="off" placeholder="例如 you@example.com" value="${esc(gca?.email || "")}" />
        <div class="field-hint">用于向 Google Trust Services 注册 ACME 账户（非必须为 Gmail）。</div>
      </div>
      <div class="field">
        <label for="${prefix}kid">EAB keyId <span style="color:var(--danger)">*</span></label>
        <input id="${prefix}kid" type="password" autocomplete="off" placeholder="${reg ? `已绑定（${esc(gca?.eab_kid_masked || "****")}），留空免重复填写` : "粘贴 keyId 值"}" />
      </div>
      <div class="field">
        <label for="${prefix}hmac">EAB b64MacKey <span style="color:var(--danger)">*</span></label>
        <input id="${prefix}hmac" type="password" autocomplete="off" placeholder="${reg ? "已绑定一次性 EAB，仅更换账户时重新填写" : "粘贴 b64MacKey 值"}" />
        <div class="field-hint">EAB 仅用于首次注册账户（一次性有效），注册成功后界面与日志严禁回显完整密钥。</div>
      </div>
    `;
    if (reg) {
      return `
        <div class="alert ok" style="margin:8px 0">
          <span class="badge ok" style="margin-right:6px"><i class="dot"></i>已绑定 Google CA 账户</span>
          <span>${esc(gca.email || "")}${gca.eab_kid_masked ? ` · KID ${esc(gca.eab_kid_masked)}` : ""} — 新签与续签证书均免重复填写 EAB。</span>
        </div>
        <div class="adv-panel is-compact" data-adv-panel style="margin-bottom:8px">
          <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
            <span class="adv-panel-arrow" aria-hidden="true">▸</span>
            <span class="adv-panel-label">更换 / 重新注册 Google CA 账户（选填）</span>
          </button>
          <div class="adv-panel-body">${inputsHTML}</div>
        </div>
      `;
    }
    return inputsHTML;
  }

  function openGoogleCAModal() {
    const gca = (snap && snap.google_ca) || {};
    const box = openModal({
      title: "Google Public CA（Google Trust Services）账户配置",
      closeOnBackdrop: false,
      bodyHTML: `
        <p class="field-hint" style="margin:0 0 10px">使用 Google Public CA 签发免费证书，支持 80 端口 HTTP 验证或任意 DNS 服务商验证，<strong>无需将域名托管到 Google Cloud DNS</strong>。</p>
        ${googleCAFieldsHTML("gm-", gca)}
        <div id="gm-log-wrap" class="hidden" style="margin-top:10px">
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:4px">注册日志（脱敏输出）：</div>
          <pre id="gm-log" class="as-log-pre" style="max-height:180px;overflow-y:auto;margin:0"></pre>
        </div>
      `,
      footerButtons: [
        { label: "关闭", onClick: (close) => close() },
        {
          label: gca.registered ? "重新注册绑定" : "保存并注册 Google CA 账户",
          className: "btn-primary",
          disabled: Boolean(snap && !snap.acme_installed),
          onClick: async (close, submitBtn, btnRefs) => {
            const google_email = box.querySelector("#gm-email")?.value.trim() || "";
            const google_eab_kid = box.querySelector("#gm-kid")?.value.trim() || "";
            const google_eab_hmac_key = box.querySelector("#gm-hmac")?.value.trim() || "";
            const logWrap = box.querySelector("#gm-log-wrap");
            const logPre = box.querySelector("#gm-log");
            if (logWrap) logWrap.classList.remove("hidden");
            if (logPre) logPre.textContent = "[准备中] 正在向 Google Public CA 注册 ACME 账户（EAB 已脱敏）...";
            submitBtn.disabled = true;
            if (btnRefs?.[0]) btnRefs[0].disabled = true;
            try {
              const res = await apiPost("/api/certs/ca/google", {
                google_email,
                google_eab_kid,
                google_eab_hmac_key,
                register_now: true,
              }, { timeoutMs: 120000 });
              if (logPre) logPre.textContent = res.log || "[完成] 已成功绑定 Google Public CA 账户。";
              toast("已绑定 Google Public CA 账户，后续签发免填 EAB", "ok", 4000);
              await loadData(false);
              close();
            } catch (err) {
              if (logPre) {
                logPre.textContent = err.data?.log ? `${err.data.log}\n\n[错误] ${err.message}` : `[失败] ${err.message}`;
              }
              toast(`绑定失败：${err.message}`, "danger", 6000);
              submitBtn.disabled = false;
              if (btnRefs?.[0]) btnRefs[0].disabled = false;
            }
          },
        },
      ],
    });
    bindAdvPanels(box);
  }

  function openIssueModal() {
    matchedCred = null;
    matchedRoot = "";
    issueMethod = "webroot";
    const providers = (snap && snap.providers) || [];
    const creds = (snap && snap.credentials) || [];
    const gca = (snap && snap.google_ca) || {};
    let debounceTimer = null;
    let matchSeq = 0;

    const box = openModal({
      title: "申请新的 SSL 证书",
      size: "lg",
      closeOnBackdrop: false,
      bodyHTML: `
        <div class="field">
          <label for="im-domain">申请域名</label>
          <input id="im-domain" type="text" placeholder="单域名如 blog.example.com；泛域名如 *.example.com（仅限 DNS API）" />
          <div class="field-hint" id="im-match-hint">输入域名后会自动检查是否存在可复用的同根域名 DNS 凭证。</div>
        </div>

        <div class="field">
          <label for="im-ca">签发机构（CA）</label>
          <select id="im-ca">
            <option value="letsencrypt" selected>Let's Encrypt（默认）</option>
            <option value="google">Google Public CA（免费 · Google Trust Services）</option>
          </select>
          <div class="field-hint">支持搭配 80 端口 HTTP 验证或任意 DNS 服务商使用，无需将域名托管到 Google Cloud DNS。</div>
        </div>

        <div id="im-google-ca-section" class="hidden">
          ${googleCAFieldsHTML("im-gca-", gca)}
        </div>

        <div class="field">
          <label>验证方式</label>
          <div class="m2-radio-row">
            <label class="m2-radio-card active" data-method="webroot">
              <input type="radio" name="im-method" value="webroot" checked />
              <div>
                <strong>80 端口 HTTP 验证 <span class="badge ok">推荐</span></strong>
                <div class="field-hint">使用 80 端口完成验证，不影响已配置站点</div>
              </div>
            </label>
            <label class="m2-radio-card" data-method="dns">
              <input type="radio" name="im-method" value="dns" />
              <div>
                <strong>DNS API 验证（支持泛域名）</strong>
                <div class="field-hint">支持 *.example.com，无需开放 80 端口连通性</div>
              </div>
            </label>
          </div>
        </div>

        <div id="im-dns-section" class="hidden">
          <label class="as-checkbox-row hidden" id="im-inc-root-wrap" style="margin-bottom:10px">
            <input type="checkbox" id="im-inc-root" checked />
            <span>同时包含根域名（例如签发 <code class="mono">*.example.com</code> 时一并覆盖 <code class="mono">example.com</code>）</span>
          </label>

          <div class="field">
            <label for="im-cred-select">选择 DNS API 凭证来源</label>
            <select id="im-cred-select">
              <option value="new">临时填写 / 新增 DNS API 凭证</option>
              ${creds.map((c) => `<option value="${c.id}">复用：${esc(c.root_domain)}（${esc(c.provider_name)}${c.label ? " · " + esc(c.label) : ""}）</option>`).join("")}
            </select>
          </div>

          <div id="im-new-cred-box">
            <div class="field">
              <label for="im-prov">DNS 服务商</label>
              <select id="im-prov">
                ${providers.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}（${esc(p.id)}）</option>`).join("")}
              </select>
            </div>
            <div id="im-prov-fields">${providerFieldsHTML(providers[0]?.id || "dns_cf", "im-f-")}</div>
            <label class="as-checkbox-row" style="margin-bottom:8px">
              <input type="checkbox" id="im-save-cred" checked />
              <span>按根域名保存到「DNS API 凭证库」，方便以后同根域名下的子域名直接下拉复用</span>
            </label>
            <div class="field">
              <label for="im-cred-label">凭证备注（选填）</label>
              <input id="im-cred-label" type="text" placeholder="例如：主域 Cloudflare" />
            </div>
          </div>
        </div>

        <div class="adv-panel is-compact" data-adv-panel style="margin-top:8px">
          <button type="button" class="adv-panel-head" data-adv-toggle aria-expanded="false">
            <span class="adv-panel-arrow" aria-hidden="true">▸</span>
            <span class="adv-panel-label">查看证书部署路径与算法说明</span>
          </button>
          <div class="adv-panel-body">
            <p class="field-hint" style="margin:0 0 8px">签发完成后自动将 EC-384 证书部署至 <code class="mono">${esc(snap.cert_dir || "/etc/ssl/vpshub")}/</code> 并配置续签后自动平滑重载关联服务。</p>
          </div>
        </div>

        <div id="im-issue-log-wrap" class="hidden" style="margin-top:12px">
          <div style="font-size:12px;color:var(--text-muted);margin-bottom:4px">签发执行日志（脱敏输出）：</div>
          <pre id="im-issue-log" class="as-log-pre" style="max-height:220px;overflow-y:auto;margin:0"></pre>
        </div>
      `,
      footerButtons: [
        {
          label: "取消",
          onClick: (close) => {
            window.clearTimeout(debounceTimer);
            close();
          },
        },
        {
          label: "立即申请并安装",
          className: "btn-primary",
          onClick: async (close, submitBtn, btnRefs) => {
            const domain = box.querySelector("#im-domain").value.trim();
            if (!domain) {
              toast("请输入要申请的域名", "warn");
              return;
            }
            const caServer = box.querySelector("#im-ca")?.value || "letsencrypt";
            const payload = {
              domain,
              method: issueMethod,
              ca_server: caServer,
              include_root: Boolean(box.querySelector("#im-inc-root")?.checked),
            };
            if (caServer === "google") {
              const gEmail = box.querySelector("#im-gca-email")?.value.trim() || "";
              const gKID = box.querySelector("#im-gca-kid")?.value.trim() || "";
              const gHMAC = box.querySelector("#im-gca-hmac")?.value.trim() || "";
              if (gEmail) payload.google_email = gEmail;
              if (gKID) payload.google_eab_kid = gKID;
              if (gHMAC) payload.google_eab_hmac_key = gHMAC;
            }
            if (issueMethod === "dns") {
              const sel = box.querySelector("#im-cred-select").value;
              if (sel !== "new") {
                payload.dns_credential_id = Number(sel);
              } else {
                payload.dns_provider = box.querySelector("#im-prov").value;
                payload.dns_secrets = {};
                box.querySelectorAll("#im-prov-fields [data-env-key]").forEach((inp) => {
                  if (inp.value.trim()) payload.dns_secrets[inp.dataset.envKey] = inp.value.trim();
                });
                payload.save_dns_credential = Boolean(box.querySelector("#im-save-cred")?.checked);
                payload.dns_credential_label = box.querySelector("#im-cred-label")?.value.trim() || "";
              }
            }
            if (submitBtn && submitBtn.dataset.done === "1") {
              window.clearTimeout(debounceTimer);
              close();
              return;
            }
            const cancelBtn = btnRefs?.[0];
            const logWrap = box.querySelector("#im-issue-log-wrap");
            const logPre = box.querySelector("#im-issue-log");
            if (logWrap) logWrap.classList.remove("hidden");
            if (logPre) {
              const modeDesc = issueMethod === "dns" ? "DNS API 验证" : "80 端口 HTTP 验证";
              logPre.textContent = `[准备中] 正在调用 acme.sh 执行 ${modeDesc} 签发（域名：${domain}）...\n[提示] 签发与校验通常需要 15–60 秒，请勿关闭弹窗。`;
              logPre.scrollTop = logPre.scrollHeight;
            }
            if (cancelBtn) cancelBtn.disabled = true;
            if (submitBtn) {
              submitBtn.disabled = true;
              submitBtn.textContent = "正在签发中...";
            }
            try {
              const res = await apiPost("/api/certs/issue", payload, { timeoutMs: 240000 });
              if (logPre) {
                logPre.textContent = res.log || res.certificate?.last_log || "[完成] 证书签发并部署成功。";
                logPre.scrollTop = logPre.scrollHeight;
              }
              toast(`证书 ${domain} 签发并部署成功！`, "ok", 4500);
              if (cancelBtn) cancelBtn.disabled = false;
              if (submitBtn) {
                submitBtn.disabled = false;
                submitBtn.dataset.done = "1";
                submitBtn.textContent = "完成并关闭";
              }
              await loadData(false);
            } catch (err) {
              const msg = String(err.message || "");
              const maybeReloaded = /无法连接|超时|Failed to fetch|NetworkError/i.test(msg);
              const refreshHint = maybeReloaded
                ? "\n[提示] 若后端已完成签发或触发服务重载导致连接中断，请先关闭弹窗并刷新证书列表核对，再决定是否重试。"
                : "";
              if (logPre) {
                const detailLog = err.data?.log || "";
                logPre.textContent = detailLog
                  ? `${detailLog}\n\n[错误摘要] ${msg}${refreshHint}`
                  : `[签发失败] ${msg}${refreshHint}`;
                logPre.scrollTop = logPre.scrollHeight;
              }
              toast(`签发失败：${msg}`, "danger", 6000);
              if (cancelBtn) cancelBtn.disabled = false;
              if (submitBtn) {
                submitBtn.disabled = false;
                submitBtn.textContent = "重新申请并安装";
              }
            }
          },
        },
      ],
    });

    const syncMethodUI = () => {
      const dnsSec = box.querySelector("#im-dns-section");
      dnsSec.classList.toggle("hidden", issueMethod !== "dns");

      box.querySelectorAll(".m2-radio-card").forEach((card) => {
        const active = card.dataset.method === issueMethod;
        card.classList.toggle("active", active);
        const r = card.querySelector("input[type=radio]");
        if (r) r.checked = active;
      });
    };

    box.querySelector("#im-ca")?.addEventListener("change", (e) => {
      box.querySelector("#im-google-ca-section")?.classList.toggle("hidden", e.target.value !== "google");
    });

    box.querySelector("#im-ca")?.addEventListener("change", (e) => {
      box.querySelector("#im-google-ca-section")?.classList.toggle("hidden", e.target.value !== "google");
    });

    box.querySelectorAll(".m2-radio-card").forEach((card) => {
      card.addEventListener("click", () => {
        issueMethod = card.dataset.method;
        syncMethodUI();
      });
    });

    box.querySelector("#im-cred-select")?.addEventListener("change", (e) => {
      box.querySelector("#im-new-cred-box")?.classList.toggle("hidden", e.target.value !== "new");
    });

    bindAdvPanels(box);
    bindProviderFieldEvents(box.querySelector("#im-prov-fields"));
    box.querySelector("#im-prov")?.addEventListener("change", (e) => {
      const fieldsRoot = box.querySelector("#im-prov-fields");
      fieldsRoot.innerHTML = providerFieldsHTML(e.target.value, "im-f-");
      bindProviderFieldEvents(fieldsRoot);
    });

    box.querySelector("#im-domain")?.addEventListener("input", (e) => {
      const val = e.target.value.trim();
      const incWrap = box.querySelector("#im-inc-root-wrap");
      incWrap?.classList.toggle("hidden", !val.startsWith("*."));
      if (val.startsWith("*.") && issueMethod !== "dns") {
        issueMethod = "dns";
        syncMethodUI();
      }
      window.clearTimeout(debounceTimer);
      const seq = ++matchSeq;
      debounceTimer = window.setTimeout(async () => {
        if (!val || !val.includes(".")) return;
        try {
          const res = await apiGet(`/api/certs/credentials/match?domain=${encodeURIComponent(val)}`);
          if (!box.isConnected || seq !== matchSeq) return;
          const hintEl = box.querySelector("#im-match-hint");
          if (res.credential) {
            matchedCred = res.credential;
            matchedRoot = res.root_domain;
            hintEl.innerHTML = `<span style="color:var(--ok)">已自动识别到根域名 <strong>${esc(matchedRoot)}</strong> 的 ${esc(matchedCred.provider_name)} 凭证，切换到 DNS API 模式即可直接复用。</span>`;
            const sel = box.querySelector("#im-cred-select");
            if (sel && [...sel.options].some((o) => String(o.value) === String(matchedCred.id))) {
              sel.value = String(matchedCred.id);
              box.querySelector("#im-new-cred-box")?.classList.add("hidden");
            }
          } else {
            matchedCred = null;
            hintEl.textContent = `未找到根域名 ${res.root_domain} 的已存 DNS 凭证；单域名推荐直接使用 80 端口 webroot 模式。`;
          }
        } catch {
          // ignore invalid partial input
        }
      }, 320);
    });
  }

  async function openLogDrawer(id) {
    const drawerRoot = container.querySelector("#cert-drawer-root");
    if (!drawerRoot) return;
    drawerRoot.innerHTML = `
      <div class="as-drawer-backdrop" id="cert-dr-bg"></div>
      <div class="as-drawer">
        <div class="as-drawer-head">
          <h3>证书签发 / 续签日志</h3>
          <div class="btn-group">
            <button type="button" class="btn btn-sm" id="cert-dr-copy">复制日志</button>
            <button type="button" class="btn btn-sm" id="cert-dr-close">关闭</button>
          </div>
        </div>
        <pre class="as-log-pre" id="cert-dr-pre">正在读取日志...</pre>
      </div>
    `;
    const close = () => { drawerRoot.innerHTML = ""; };
    drawerRoot.querySelector("#cert-dr-bg")?.addEventListener("click", close);
    drawerRoot.querySelector("#cert-dr-close")?.addEventListener("click", close);
    try {
      const res = await apiGet(`/api/certs/${id}/log`);
      const text = res.log || "（暂无日志记录）";
      const pre = drawerRoot.querySelector("#cert-dr-pre");
      if (pre) pre.textContent = text;
      drawerRoot.querySelector("#cert-dr-copy")?.addEventListener("click", () => copyText(text, "已复制证书日志"));
    } catch (err) {
      const pre = drawerRoot.querySelector("#cert-dr-pre");
      if (pre) pre.textContent = `读取日志失败：${err.message}`;
    }
  }

  loadData(false);

  return () => {
    disposed = true;
  };
}

export function renderCertsPage(container, { navigate } = {}) {
  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>SSL 证书管理</h1>
        <p class="page-desc">由 acme.sh 统一申请、部署至独立证书目录并自动续签，Web 服务器不直接参与证书签发。</p>
      </div>
      <div class="header-actions" id="cert-standalone-actions"></div>
    </div>
    <div id="cert-standalone-slot"></div>
  `;
  const actionsEl = container.querySelector("#cert-standalone-actions");
  return mountCertsSection(container.querySelector("#cert-standalone-slot"), {
    navigate,
    mode: "certs",
    onRegisterActions: (actions) => {
      if (!actionsEl) return;
      actionsEl.innerHTML = "";
      actions.forEach((a) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `btn btn-sm ${a.className || ""}`.trim();
        btn.textContent = a.label;
        btn.disabled = Boolean(a.disabled);
        btn.addEventListener("click", a.onClick);
        actionsEl.appendChild(btn);
      });
    },
  });
}
