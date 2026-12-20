import { apiGet, apiPost, apiPut } from "../api.js";
import { confirmDialog, esc, formatBytes, toast } from "../ui.js";

function sourceLabel(src) {
  if (src === "alwaysdata") return "Alwaysdata 主源";
  if (src === "github") return "GitHub 备源";
  return src || "未知源";
}

function actionLabel(action) {
  if (action === "block_outbound") return "自动阻断非 SSH 与面板出站";
  if (action === "shutdown") return "自动关机";
  return "仅发邮件告警";
}

export function renderRoutingPage(container, { navigate } = {}) {
  let disposed = false;
  let daeSnap = null;
  let trafficSnap = null;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>分流与防超额</h1>
        <p class="page-desc">模块 6.1：dae 固定 v1.1.0 精准白名单 CDN 分流（零外部 geoip.dat 依赖） · 模块 6.2：月度出站流量统计与防超额保护（重启不丢计数）。任意 VPS 均可按需启用。</p>
      </div>
      <div class="header-actions">
        <button type="button" class="btn btn-sm" id="rt-refresh">↻ 刷新状态</button>
      </div>
    </div>
    <div id="rt-root">
      <div class="card"><span class="td-muted">正在检测内核 eBPF/BTF 支持与月流量状态...</span></div>
    </div>
  `;

  document.getElementById("rt-refresh")?.addEventListener("click", () => loadAll(true));

  async function loadAll(showToast = false) {
    try {
      const [daeRes, trRes] = await Promise.all([
        apiGet("/api/routing/dae"),
        apiGet("/api/routing/traffic"),
      ]);
      if (disposed) return;
      daeSnap = daeRes.data || {};
      trafficSnap = trRes.data || {};
      render();
      if (showToast) toast("已刷新分流与流量保护状态", "ok", 2000);
    } catch (err) {
      if (disposed) return;
      const root = document.getElementById("rt-root");
      if (root) {
        root.innerHTML = `<div class="alert danger">加载分流与防超额状态失败：${esc(err.message)}</div>`;
      }
    }
  }

  function render() {
    const root = document.getElementById("rt-root");
    if (!root || !daeSnap || !trafficSnap) return;

    const pre = daeSnap.precheck || {};
    const preBlocked = pre.status === "block";
    const meta = daeSnap.meta || {};
    const hy = daeSnap.hysteria || {};
    const listMeta = daeSnap.cdn_list_meta || {};
    const counts = listMeta.group_counts || {};
    const customList = Array.isArray(daeSnap.custom_cidrs) ? daeSnap.custom_cidrs : [];
    const coreProcs = Array.isArray(daeSnap.core_processes) ? daeSnap.core_processes : [];
    const directTCPPorts = Array.isArray(daeSnap.direct_tcp_ports) ? daeSnap.direct_tcp_ports : [80, 443];

    const hyDesc = hy.configured
      ? hy.port_hopping
        ? `UDP ${hy.main_port}, ${hy.hop_start}-${hy.hop_end} → must_direct`
        : `UDP ${hy.main_port} → must_direct`
      : "当前未配置 Hysteria 2（配置后自动联动放行 UDP 源端口）";

    const trCfg = trafficSnap.config || {};
    const usedPct = Math.min(100, Math.max(0, Number(trafficSnap.percent) || 0));
    const rawPct = Number(trafficSnap.percent) || 0;
    const barColor = rawPct >= 90 ? "var(--danger, #f85149)" : rawPct >= 80 ? "var(--warn, #d29922)" : "var(--ok, #3fb950)";
    const alerted = Array.isArray(trafficSnap.alerted_thresholds) ? trafficSnap.alerted_thresholds : [];
    const sshPorts = Array.isArray(trafficSnap.protected_ssh_ports) ? trafficSnap.protected_ssh_ports : [];
    const history = Array.isArray(trafficSnap.history) ? trafficSnap.history : [];

    root.innerHTML = `
      ${trafficSnap.guard_active ? `
        <div class="alert danger" style="margin-bottom:16px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
          <div>
            <strong>⚠ 防超额出站阻断已生效：</strong>已通过独立 nftables 表 <span class="mono">inet vpshub_traffic_guard</span> 阻断非 SSH 与面板的出站流量。
            直连面板端口（<span class="mono">${esc(String(trafficSnap.protected_panel_port || ""))}</span>）与 SSH（<span class="mono">${esc(sshPorts.join(", ") || "22")}</span>）已强制放行。
          </div>
          <button type="button" class="btn btn-sm btn-danger" id="tr-release-top">立即解除限流保护</button>
        </div>
      ` : ""}

      <!-- 专区一：dae v1.1.0 CDN 白名单分流 -->
      <div class="card" style="margin-bottom:16px">
        <div class="card-head">
          <div>
            <h2 class="card-title">一、dae CDN 白名单透明分流（固定 ${esc(daeSnap.version || "v1.1.0")}）</h2>
            <p class="card-sub">将 VPS 访问 Cloudflare / Fastly / Akamai 及自定义 CDN 网段的出站流量分流至外部前置节点，其余全部直连（<span class="mono">fallback: direct</span>），零依赖外部 <span class="mono">geoip.dat</span>。</p>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <span class="badge ${daeSnap.installed ? "ok" : "warn"}">${daeSnap.installed ? "已安装" : "未安装"}</span>
            <span class="badge ${daeSnap.service_active ? "ok" : "muted"}">${daeSnap.service_active ? "运行中" : esc(daeSnap.service_status || "未运行")}</span>
            ${daeSnap.config_perm ? `<span class="badge ${daeSnap.config_perm_ok ? "ok" : "danger"}">权限 ${esc(daeSnap.config_perm)}</span>` : ""}
          </div>
        </div>

        <div class="alert ${preBlocked ? "danger" : "ok"}" style="margin-bottom:14px">
          <div style="font-weight:600;margin-bottom:4px">${esc(pre.summary || (preBlocked ? "当前内核不支持 dae" : "内核与 eBPF/BTF 检测通过"))}</div>
          <div style="display:flex;gap:12px;flex-wrap:wrap;font-size:12.5px">
            ${(pre.items || []).map((it) => `<span>${esc(it.label)}：<strong>${esc(it.value)}</strong></span>`).join("")}
          </div>
        </div>

        ${!daeSnap.installed ? `
          <div class="alert warn" style="margin-bottom:14px;display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">
            <span>尚未检测到 <span class="mono">${esc(daeSnap.binary_path || "/usr/local/bin/dae")}</span>，请先前往软件商城安装固定版 <strong>dae v1.1.0</strong>。</span>
            <button type="button" class="btn btn-sm btn-primary" id="rt-goto-store">前往软件商城安装</button>
          </div>
        ` : ""}

        <form id="dae-form">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;margin-bottom:14px;flex-wrap:wrap">
            <div>
              <div style="font-weight:600">启用 dae 透明分流</div>
              <div class="td-muted" style="font-size:12px">开启时：服务运行中则热重载（<span class="mono">dae reload</span>），未运行则 <span class="mono">systemctl enable --now dae</span>；关闭时执行 <span class="mono">systemctl disable --now dae</span>。</div>
            </div>
            <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-weight:600">
              <input type="checkbox" id="dae-enabled" ${meta.enabled ? "checked" : ""} ${preBlocked ? "disabled" : ""} />
              <span>${meta.enabled ? "已开启" : "已关闭"}</span>
            </label>
          </div>

          <div class="field" style="margin-bottom:12px">
            <label>外部前置节点链接（单条）</label>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <input id="dae-node-link" class="input mono" style="flex:1;min-width:260px" value="${esc(meta.node_link || "")}" placeholder="支持 socks5://user:pass@host:1080、http://、vless://、vmess://、ss://、trojan://、hysteria2:// 等" ${preBlocked ? "disabled" : ""} />
              <button type="button" class="btn btn-sm" id="dae-test-node" ${preBlocked ? "disabled" : ""}>前置节点连通性测试</button>
            </div>
            <div class="field-hint">严禁包含单引号或换行；测试将校验格式并检测 TCP 目标地址握手延迟（UDP/QUIC 协议仅做域名解析与端口校验）。</div>
            <div id="dae-test-result" style="margin-top:8px"></div>
          </div>

          <div class="field" style="margin-bottom:12px">
            <label>日志级别</label>
            <select id="dae-log-level" class="input" style="max-width:180px" ${preBlocked ? "disabled" : ""}>
              ${["info", "warn", "error", "debug"].map((lvl) => `<option value="${lvl}" ${(meta.log_level || "info") === lvl ? "selected" : ""}>${lvl}</option>`).join("")}
            </select>
          </div>

          <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;margin-bottom:12px;flex-wrap:wrap">
            <div style="flex:1;min-width:220px">
              <div style="font-weight:600">上游前置节点支持 IPv6</div>
              <div class="td-muted" style="font-size:12px">GCP 等多数前置节点仅支持 IPv4 出口，保持关闭可防止访问双栈 CDN 网站时触发 IPv6 超时黑洞，同时绝不直连泄漏 CDN 流量（非空 <span class="mono">*_v6</span> CDN 分组设为 <span class="mono">block</span>，促成应用层瞬间回退 IPv4）。非 CDN 网站仍走 <span class="mono">fallback: direct</span>，原生 IPv6 不受影响。</div>
            </div>
            <label style="display:flex;align-items:center;gap:8px;cursor:pointer;font-weight:600">
              <input type="checkbox" id="dae-upstream-v6" ${meta.upstream_supports_ipv6 ? "checked" : ""} ${preBlocked ? "disabled" : ""} />
              <span>${meta.upstream_supports_ipv6 ? "已开启" : "已关闭（推荐）"}</span>
            </label>
          </div>

          <div class="alert" style="margin-bottom:14px;font-size:12.5px">
            <div><strong>自动防环路白名单（只读联动）：</strong></div>
            <div class="td-muted" style="margin-top:4px">• 系统/管理进程直连：<span class="mono">${esc(coreProcs.join(", "))}</span> → <span class="mono">must_direct</span>（不含 Xray / Hysteria 2，使代理访问 CDN 的出站流量正常命中 <span class="mono">cdn_out</span>）</div>
            <div class="td-muted">• 入站 TCP 源端口防环路：<span class="mono">l4proto(tcp) &amp;&amp; sport(${esc(directTCPPorts.join(", "))})</span> → <span class="mono">must_direct</span>（80 / 443 / 面板端口 / SSH）</div>
            <div class="td-muted">• Hysteria 2 UDP 联动：<span class="mono">${esc(hyDesc)}</span></div>
            <div class="td-muted">• 私有/保留/回环/组播：显式标准 CIDR 直连，<strong>无外部 geoip.dat 依赖</strong>；DNS <span class="mono">dport(53) → must_direct</span>；其余流量 <span class="mono">fallback: direct</span>。</div>
          </div>

          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <button type="submit" class="btn btn-primary" id="dae-save-btn" ${preBlocked ? "disabled" : ""}>保存并校验生效</button>
            <span class="td-muted" style="font-size:12px">写入前自动 <span class="mono">chmod 600</span> 并执行 <span class="mono">dae validate</span>，失败自动回滚。</span>
          </div>
        </form>

        <hr style="border:none;border-top:1px solid var(--border);margin:18px 0" />

        <div class="card-head" style="margin-bottom:10px">
          <div>
            <h3 style="margin:0;font-size:14.5px">CDN IP 清单与自定义网段（编译 <span class="mono">cdn.dat</span>）</h3>
            <p class="card-sub">当前首选拉取源：<strong>${esc(sourceLabel(daeSnap.preferred_source))}</strong>${listMeta.updated_at ? ` · 上次更新：${esc(listMeta.updated_at.replace("T", " ").slice(0, 19))} UTC（来源：${esc(sourceLabel(listMeta.source))}）` : " · 尚未从远端拉取"}</p>
          </div>
          <button type="button" class="btn btn-sm" id="cdn-update-btn">立即更新 CDN IP 列表</button>
        </div>

        <div class="grid-4" style="margin-bottom:12px">
          <div class="metric-card"><div class="metric-label">Cloudflare</div><div class="metric-val">${esc(String(counts.cloudflare || 0))}</div><div class="metric-sub">自动维护 CIDR</div></div>
          <div class="metric-card"><div class="metric-label">Fastly</div><div class="metric-val">${esc(String(counts.fastly || 0))}</div><div class="metric-sub">自动维护 CIDR</div></div>
          <div class="metric-card"><div class="metric-label">Akamai</div><div class="metric-val">${esc(String(counts.akamai || 0))}</div><div class="metric-sub">仓库手动维护区</div></div>
          <div class="metric-card"><div class="metric-label">自定义网段</div><div class="metric-val">${esc(String(counts.custom || customList.length))}</div><div class="metric-sub">更新官方列表时保留</div></div>
        </div>

        <div class="field" style="margin-bottom:10px">
          <label>本机自定义追加 CIDR（每行一个 IPv4/IPv6 网段或 IP，更新官方清单时严格保留）</label>
          <textarea id="cdn-custom-text" class="input mono" rows="3" placeholder="例如：&#10;23.0.0.0/12&#10;2600:1400::/24">${esc(customList.join("\n"))}</textarea>
          <div style="display:flex;gap:10px;align-items:center;margin-top:8px;flex-wrap:wrap">
            <button type="button" class="btn btn-sm" id="cdn-save-custom">保存并重编 cdn.dat</button>
            <span class="td-muted" style="font-size:12px">cdn.dat 状态：${daeSnap.cdn_dat_exists ? `已生成（${formatBytes(daeSnap.cdn_dat_size_bytes)}）` : "尚未生成"}</span>
          </div>
        </div>

        ${daeSnap.config_preview ? `
          <details style="margin-top:10px">
            <summary style="cursor:pointer;font-size:12.5px;color:var(--text-muted)">查看当前 <span class="mono">/etc/dae/config.dae</span> 生效内容</summary>
            <pre class="as-log-pre" style="margin-top:8px;max-height:260px">${esc(daeSnap.config_preview)}</pre>
          </details>
        ` : ""}
      </div>

      <!-- 专区二：月流量统计与防超额保护 -->
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">二、月流量统计与防超额保护</h2>
            <p class="card-sub">持续采集默认公网网卡出站（TX）字节并写入 SQLite，<strong>VPS 重启归零不丢当月计数</strong>；次月重置日自动清零并解除阻断。</p>
          </div>
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
            <span class="badge ${trafficSnap.guard_active ? "danger" : rawPct >= 90 ? "danger" : rawPct >= 80 ? "warn" : "ok"}">
              ${trafficSnap.guard_active ? "已触发出站阻断" : `已用 ${rawPct.toFixed(1)}%`}
            </span>
            <button type="button" class="btn btn-sm" id="tr-sample-btn">立即采样一次</button>
            ${trafficSnap.guard_active ? `<button type="button" class="btn btn-sm btn-danger" id="tr-release-btn">解除限流保护</button>` : ""}
          </div>
        </div>

        <div class="grid-4" style="margin-bottom:14px">
          <div class="metric-card">
            <div class="metric-label">本周期已出站</div>
            <div class="metric-val">${Number(trafficSnap.used_gib || 0).toFixed(2)} GiB</div>
            <div class="metric-sub">${esc(formatBytes(trafficSnap.accumulated_tx_bytes || 0))}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">月度上限</div>
            <div class="metric-val">${Number(trCfg.limit_gib || 180).toFixed(0)} GiB</div>
            <div class="metric-sub">已触发告警：${alerted.length ? esc(alerted.map((x) => `${x}%`).join(", ")) : "无"}</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">计费周期</div>
            <div class="metric-val" style="font-size:15px">${esc(trafficSnap.cycle_start || "-")}</div>
            <div class="metric-sub">至 ${esc(trafficSnap.cycle_end || "-")}（剩 ${esc(String(trafficSnap.days_remaining ?? "-"))} 天）</div>
          </div>
          <div class="metric-card">
            <div class="metric-label">监测网卡</div>
            <div class="metric-val mono" style="font-size:16px">${esc(trafficSnap.active_interface || "未探测")}</div>
            <div class="metric-sub">${trafficSnap.last_sampled_at ? `更新：${esc(trafficSnap.last_sampled_at.replace("T", " ").slice(0, 19))}` : "等待首次采样"}</div>
          </div>
        </div>

        <div class="progress" style="height:12px;margin-bottom:16px">
          <div style="width:${usedPct.toFixed(1)}%;height:100%;background:${barColor};border-radius:6px;transition:width .25s ease"></div>
        </div>

        <form id="tr-form">
          <div class="form-row">
            <div class="field">
              <label>每月重置日（1–28）</label>
              <input id="tr-reset-day" type="number" min="1" max="28" class="input mono" value="${esc(String(trCfg.reset_day || 1))}" />
            </div>
            <div class="field">
              <label>月流量上限（GiB）</label>
              <input id="tr-limit-gib" type="number" min="1" max="102400" step="1" class="input mono" value="${esc(String(trCfg.limit_gib || 180))}" />
            </div>
          </div>
          <div class="form-row" style="margin-top:10px">
            <div class="field">
              <label>分级预警线（%，逗号分隔，同周期每档只告警一次）</label>
              <input id="tr-thresholds" class="input mono" value="${esc((trCfg.warning_thresholds || [80, 90]).join(", "))}" placeholder="80, 90" />
            </div>
            <div class="field">
              <label>监测网卡（留空自动探测默认公网网卡）</label>
              <input id="tr-iface" class="input mono" value="${esc(trCfg.interface || "")}" placeholder="自动探测：${esc(trafficSnap.detected_interface || "eth0")}" />
            </div>
          </div>
          <div class="field" style="margin-top:10px">
            <label>达到 100% 时自动执行动作</label>
            <select id="tr-action" class="input" style="max-width:360px">
              <option value="alert_only" ${(trCfg.over_limit_action || "alert_only") === "alert_only" ? "selected" : ""}>仅发邮件告警（默认，安全保守）</option>
              <option value="block_outbound" ${trCfg.over_limit_action === "block_outbound" ? "selected" : ""}>自动阻断非 SSH 与面板的出站流量（nftables 独立表）</option>
              <option value="shutdown" ${trCfg.over_limit_action === "shutdown" ? "selected" : ""}>自动关机（先发邮件后执行 poweroff）</option>
            </select>
            <div class="field-hint">防锁死说明：自动阻断表仅管理 <span class="mono">inet vpshub_traffic_guard</span>，强制放行回环、SSH（<span class="mono">${esc(sshPorts.join(", ") || "22")}</span>）与面板端口（<span class="mono">${esc(String(trafficSnap.protected_panel_port || ""))}</span>）；若触发阻断后通过 443 域名打不开面板，请直接访问 <span class="mono">IP:面板端口</span> 手动解除。</div>
          </div>
          <div style="margin-top:12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <button type="submit" class="btn btn-primary">保存策略</button>
            <span class="td-muted" style="font-size:12px">告警邮件复用「邮件通知」中的 SMTP 配置与「月流量预警」开关。</span>
          </div>
        </form>

        <hr style="border:none;border-top:1px solid var(--border);margin:18px 0" />
        <h3 style="margin:0 0 10px;font-size:14.5px">历史计费周期记录</h3>
        ${history.length === 0 ? `<div class="td-muted" style="font-size:12.5px">暂无历史周期记录，首次采样后自动生成。</div>` : `
          <div class="table-wrap">
            <table class="table">
              <thead>
                <tr>
                  <th>周期起始日</th>
                  <th>网卡</th>
                  <th>累计出站</th>
                  <th>已触发阈值</th>
                  <th>100% 保护状态</th>
                </tr>
              </thead>
              <tbody>
                ${history.map((h) => `
                  <tr>
                    <td class="mono">${esc(h.cycle_key)}</td>
                    <td class="mono">${esc(h.iface || "-")}</td>
                    <td class="mono">${Number(h.used_gib || 0).toFixed(2)} GiB</td>
                    <td>${(h.alerted_thresholds || []).length ? esc(h.alerted_thresholds.map((v) => `${v}%`).join(", ")) : "—"}</td>
                    <td>${h.guard_triggered ? `<span class="badge warn">${esc(actionLabel(h.guard_action))}</span>` : `<span class="td-muted">未触发</span>`}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        `}
      </div>
    `;

    document.getElementById("rt-goto-store")?.addEventListener("click", () => {
      if (typeof navigate === "function") navigate("appstore");
    });

    document.getElementById("dae-enabled")?.addEventListener("change", (e) => {
      const span = e.target.nextElementSibling;
      if (span) span.textContent = e.target.checked ? "已开启" : "已关闭";
    });
    document.getElementById("dae-upstream-v6")?.addEventListener("change", (e) => {
      const span = e.target.nextElementSibling;
      if (span) span.textContent = e.target.checked ? "已开启" : "已关闭（推荐）";
    });

    document.getElementById("dae-test-node")?.addEventListener("click", async () => {
      const link = document.getElementById("dae-node-link")?.value.trim() || "";
      const box = document.getElementById("dae-test-result");
      if (!link) {
        toast("请先粘贴前置节点链接", "warn");
        return;
      }
      if (box) box.innerHTML = `<span class="td-muted" style="font-size:12.5px">正在检测节点连通性...</span>`;
      try {
        const res = await apiPost("/api/routing/dae/test-node", { node_link: link });
        const d = res.data || {};
        if (box) {
          box.innerHTML = `<div class="alert ${d.ok ? "ok" : "danger"}" style="font-size:12.5px">${esc(d.message || "")}</div>`;
        }
      } catch (err) {
        if (box) {
          box.innerHTML = `<div class="alert danger" style="font-size:12.5px">${esc(err.message)}</div>`;
        }
      }
    });

    document.getElementById("dae-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("dae-save-btn");
      const enabled = Boolean(document.getElementById("dae-enabled")?.checked);
      const nodeLink = document.getElementById("dae-node-link")?.value.trim() || "";
      const logLevel = document.getElementById("dae-log-level")?.value || "info";
      const upstreamSupportsIPv6 = Boolean(document.getElementById("dae-upstream-v6")?.checked);
      if (btn) btn.disabled = true;
      try {
        const res = await apiPost("/api/routing/dae/save", {
          enabled,
          node_link: nodeLink,
          log_level: logLevel,
          upstream_supports_ipv6: upstreamSupportsIPv6,
        });
        daeSnap = res.data || daeSnap;
        render();
        toast(res.message || "已保存 dae 分流配置", "ok");
      } catch (err) {
        toast(`保存失败：${err.message}`, "danger", 5500);
        if (btn) btn.disabled = false;
      }
    });

    document.getElementById("cdn-update-btn")?.addEventListener("click", () => updateCDNLists(""));

    document.getElementById("cdn-save-custom")?.addEventListener("click", async () => {
      const text = document.getElementById("cdn-custom-text")?.value || "";
      try {
        const res = await apiPost("/api/routing/dae/custom-cidrs", { text });
        daeSnap = res.data || daeSnap;
        render();
        toast(res.message || "已保存自定义 CIDR 并重编 cdn.dat", "ok");
      } catch (err) {
        toast(`保存自定义 CIDR 失败：${err.message}`, "danger", 5500);
      }
    });

    document.getElementById("tr-sample-btn")?.addEventListener("click", async () => {
      try {
        const res = await apiPost("/api/routing/traffic/sample", {});
        trafficSnap = res.data || trafficSnap;
        render();
        toast(res.message || "已采集最新流量", "ok", 2200);
      } catch (err) {
        toast(`采样失败：${err.message}`, "danger", 4500);
      }
    });

    const handleRelease = async () => {
      const ok = await confirmDialog({
        title: "解除限流保护",
        message: "确认立即删除独立 nftables 表 inet vpshub_traffic_guard 并恢复全部出站流量吗？",
        confirmLabel: "确认解除",
      });
      if (!ok) return;
      try {
        const res = await apiPost("/api/routing/traffic/release", {});
        trafficSnap = res.data || trafficSnap;
        render();
        toast(res.message || "已解除限流保护", "ok");
      } catch (err) {
        toast(`解除失败：${err.message}`, "danger", 5000);
      }
    };
    document.getElementById("tr-release-btn")?.addEventListener("click", handleRelease);
    document.getElementById("tr-release-top")?.addEventListener("click", handleRelease);

    document.getElementById("tr-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const resetDay = Number(document.getElementById("tr-reset-day")?.value) || 1;
      const limitGiB = Number(document.getElementById("tr-limit-gib")?.value) || 180;
      const thRaw = document.getElementById("tr-thresholds")?.value || "";
      const warningThresholds = thRaw
        .split(/[,，\s]+/)
        .map((s) => Number(s.trim()))
        .filter((n) => Number.isFinite(n) && n > 0);
      const iface = document.getElementById("tr-iface")?.value.trim() || "";
      const overLimitAction = document.getElementById("tr-action")?.value || "alert_only";

      try {
        const res = await apiPut("/api/routing/traffic/config", {
          reset_day: resetDay,
          limit_gib: limitGiB,
          warning_thresholds: warningThresholds,
          over_limit_action: overLimitAction,
          interface: iface,
        });
        trafficSnap = res.data || trafficSnap;
        render();
        toast(res.message || "已保存流量策略", "ok");
      } catch (err) {
        toast(`保存失败：${err.message}`, "danger", 5000);
      }
    });
  }

  async function updateCDNLists(sourceOverride) {
    const btn = document.getElementById("cdn-update-btn");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "正在更新...";
    }
    try {
      const payload = sourceOverride ? { source: sourceOverride } : {};
      const res = await apiPost("/api/routing/dae/update-lists", payload);
      daeSnap = res.data || daeSnap;
      render();
      toast(res.message || "CDN IP 清单更新成功", "ok");
    } catch (err) {
      const d = err.data || {};
      if (d.code === "SOURCE_UNREACHABLE" && d.suggested_fallback) {
        const fallback = d.suggested_fallback;
        const confirmed = await confirmDialog({
          title: "首选下载源请求失败",
          message: `从【${sourceLabel(d.failed_source)}】拉取失败：${err.message}\n\n面板不会静默切源。是否临时改用【${sourceLabel(fallback)}】重试本次更新？（不会修改全局首选源设置）`,
          confirmLabel: `临时改用 ${sourceLabel(fallback)} 重试`,
        });
        if (confirmed && !disposed) {
          await updateCDNLists(fallback);
          return;
        }
      } else {
        toast(`更新 CDN IP 列表失败：${err.message}`, "danger", 5500);
      }
      if (btn && !disposed) {
        btn.disabled = false;
        btn.textContent = "立即更新 CDN IP 列表";
      }
    }
  }

  loadAll(false);
  return () => {
    disposed = true;
  };
}
