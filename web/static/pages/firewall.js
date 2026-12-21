import { apiDelete, apiGet, apiPost } from "../api.js";
import { confirmDialog, esc, formatTime, toast } from "../ui.js";

export function mountFirewallSection(container, { onRegisterActions } = {}) {
  let stopped = false;

  container.innerHTML = `
    <div id="fw-notice"></div>

    <div class="grid-2-1">
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">当前入站规则列表</h2>
            <p class="card-sub" id="fw-protected-summary">带锁图标的 SSH 端口与面板端口由系统双重硬锁定，严禁删除或封禁。</p>
          </div>
          <span class="badge" id="fw-nft-badge">检测中</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>状态</th>
                <th>协议</th>
                <th>端口 / 端口段</th>
                <th>动作</th>
                <th>用途备注</th>
                <th>添加时间</th>
                <th>操作</th>
              </tr>
            </thead>
            <tbody id="fw-tbody">
              <tr><td colspan="7" class="td-muted">正在加载规则...</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">快速新增端口规则</h2>
            <p class="card-sub">独立管理 <code>table inet vpshub</code>，支持单端口（<code>443</code>）或端口段（<code>20000-50000</code>），保存前自动 <code>nft -c -f</code> 校验。</p>
          </div>
        </div>
        <form id="fw-add-form">
          <div class="form-2">
            <div class="field">
              <label for="fw-proto">协议类型</label>
              <select id="fw-proto">
                <option value="tcp">TCP（网页 / SSH）</option>
                <option value="udp">UDP（Hy2 / 跳跃）</option>
              </select>
            </div>
            <div class="field">
              <label for="fw-action">规则动作</label>
              <select id="fw-action">
                <option value="accept">放行（允许入站）</option>
                <option value="drop">封禁（拦截入站）</option>
              </select>
            </div>
          </div>
          <div class="field">
            <label for="fw-port">端口或端口段</label>
            <input id="fw-port" type="text" placeholder="例如 443 或 20000-50000" required>
          </div>
          <div class="field">
            <label for="fw-comment">用途备注（方便日后看懂）</label>
            <input id="fw-comment" type="text" maxlength="80" placeholder="例如：Xray 443、Hysteria 2 端口跳跃">
          </div>
          <button type="submit" class="btn btn-primary btn-block" id="btn-fw-add">添加并校验生效</button>
        </form>
      </div>
    </div>
  `;

  if (typeof onRegisterActions === "function") {
    onRegisterActions([{ label: "↻ 刷新规则", onClick: () => loadRules() }]);
  }

  async function loadRules() {
    try {
      const res = await apiGet("/api/firewall/rules");
      if (stopped) return;

      const nftBadge = container.querySelector("#fw-nft-badge");
      const noticeEl = container.querySelector("#fw-notice");
      if (res.nft_available) {
        if (nftBadge) {
          nftBadge.className = "badge ok";
          nftBadge.innerHTML = `<span class="dot"></span>nftables 可用`;
        }
        if (noticeEl) noticeEl.innerHTML = "";
      } else {
        if (nftBadge) {
          nftBadge.className = "badge warn";
          nftBadge.innerHTML = `<span class="dot"></span>未检测到 nft`;
        }
        if (noticeEl) {
          noticeEl.innerHTML = `
            <div class="alert warn">
              当前主机未检测到 <code>nft</code> 命令（本地开发机或未安装 nftables 的环境）。规则增删会执行真实 <code>nft -c -f</code> 校验并诚实报错回滚，不会伪造成功。配置文件路径：<code>${esc(res.nft_path || "/etc/nftables.d/vpshub.nft")}</code>。
            </div>`;
        }
      }

      const pp = res.protected || {};
      const sshStr = (pp.ssh_ports || [22]).join(", ");
      const sumEl = container.querySelector("#fw-protected-summary");
      if (sumEl) {
        sumEl.textContent = `受保护 SSH 端口：${sshStr} ｜ 受保护面板端口：${pp.panel_port || "-"}（API 层与规则生成层双重锁死，绝不断联）。`;
      }

      const tbody = container.querySelector("#fw-tbody");
      const rules = res.rules || [];
      if (!tbody) return;
      if (rules.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="td-muted">暂无规则</td></tr>`;
        return;
      }
      tbody.innerHTML = rules
        .map(
          (r) => `
        <tr>
          <td>
            ${
              r.locked
                ? `<span class="badge accent" title="防锁死硬保护">🔒 已锁定</span>`
                : `<span class="badge">自定义</span>`
            }
          </td>
          <td class="mono">${esc(String(r.protocol || "").toUpperCase())}</td>
          <td class="mono" style="font-weight:600;">${esc(r.port_spec)}</td>
          <td>
            ${
              r.action === "drop"
                ? `<span class="badge danger">封禁</span>`
                : `<span class="badge ok">放行</span>`
            }
          </td>
          <td class="td-muted">${esc(r.comment || "-")}</td>
          <td class="td-muted" style="white-space:nowrap">${r.locked && r.source !== "user" ? "系统内置" : esc(formatTime(r.created_at))}</td>
          <td>
            ${
              r.locked
                ? `<span class="td-muted" style="font-size:12px;">不可删除</span>`
                : `<button type="button" class="btn btn-sm btn-danger fw-del" data-id="${esc(r.id)}" data-label="${esc(r.protocol)}/${esc(r.port_spec)}">删除</button>`
            }
          </td>
        </tr>`
        )
        .join("");

      tbody.querySelectorAll(".fw-del").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const ok = await confirmDialog({
            title: "删除防火墙规则",
            message: `确定删除规则 ${btn.dataset.label} 吗？删除后将自动执行 nft -c -f 校验并重载防火墙。`,
            confirmLabel: "确定删除",
            danger: true,
          });
          if (!ok) return;
          btn.disabled = true;
          try {
            await apiDelete(`/api/firewall/rules/${encodeURIComponent(btn.dataset.id)}`);
            toast("规则已删除并重载 nftables", "ok");
            await loadRules();
          } catch (err) {
            toast(err.message || "删除失败", "danger", 5000);
          } finally {
            btn.disabled = false;
          }
        });
      });
    } catch (err) {
      if (!stopped) toast(err.message || "加载防火墙规则失败", "danger");
    }
  }

  container.querySelector("#fw-add-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = container.querySelector("#btn-fw-add");
    const payload = {
      protocol: container.querySelector("#fw-proto").value,
      port_spec: container.querySelector("#fw-port").value.trim(),
      action: container.querySelector("#fw-action").value,
      comment: container.querySelector("#fw-comment").value.trim(),
    };
    btn.disabled = true;
    try {
      await apiPost("/api/firewall/rules", payload);
      toast(`已添加 ${payload.protocol.toUpperCase()}/${payload.port_spec} 并生效`, "ok");
      container.querySelector("#fw-port").value = "";
      container.querySelector("#fw-comment").value = "";
      await loadRules();
    } catch (err) {
      toast(err.message || "添加规则失败", "danger", 5500);
    } finally {
      btn.disabled = false;
    }
  });

  loadRules();
  return () => {
    stopped = true;
  };
}

export function renderFirewallPage(container) {
  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>防火墙管理</h1>
        <p class="page-desc">统一使用独立的 <code>nftables</code> 表（<code>table inet vpshub</code>）管理入站端口规则。</p>
      </div>
      <div class="header-actions" id="fw-standalone-actions"></div>
    </div>
    <div id="fw-standalone-slot"></div>
  `;
  const actionsEl = container.querySelector("#fw-standalone-actions");
  return mountFirewallSection(container.querySelector("#fw-standalone-slot"), {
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
