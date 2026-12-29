import { apiGet, apiPost, apiPut } from "../api.js";
import { confirmDialog, esc, formatBytes, formatRate, formatUptime, svgIcon, toast } from "../ui.js";

const REFRESH_MS = 3000;

export function renderDashboardPage(container, { navigate }) {
  let stopped = false;
  let timer = null;
  let latestSnap = null;
  let latestServices = [];

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1>首页仪表盘</h1>
        <p class="page-desc">实时掌握服务器健康状态、快速开启 BBR 与 Swap，并管理底座服务（每 3 秒自动刷新）。</p>
      </div>
      <div class="header-actions">
        <span class="badge accent" id="dash-refresh-badge"><span class="dot"></span>实时刷新中</span>
        <button type="button" class="btn btn-sm hidden" id="btn-reopen-onboarding">显示开箱引导</button>
        <button type="button" class="btn btn-sm" id="btn-dash-refresh">${svgIcon("refresh")} 立即刷新</button>
      </div>
    </div>

    <div id="dash-warnings"></div>
    <div id="dash-onboarding"></div>

    <div class="grid-4" id="dash-metrics">
      <div class="metric-card"><div class="metric-label">CPU 使用率</div><div class="metric-val">--</div><div class="metric-sub">正在采集...</div></div>
      <div class="metric-card"><div class="metric-label">物理内存</div><div class="metric-val">--</div><div class="metric-sub">正在采集...</div></div>
      <div class="metric-card"><div class="metric-label">硬盘空间（/）</div><div class="metric-val">--</div><div class="metric-sub">正在采集...</div></div>
      <div class="metric-card"><div class="metric-label">实时网速</div><div class="metric-val" style="font-size:16px;">--</div><div class="metric-sub">正在采集...</div></div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">服务器基础信息</h2>
          <p class="card-sub">公网 IP 自动缓存 30 分钟；负载（Load）越接近 CPU 核数说明越繁忙。</p>
        </div>
        <span class="badge" id="dash-arch-badge">--</span>
      </div>
      <div class="kv-grid" id="dash-host-kv">
        <div><div class="kv-k">公网 IP</div><div class="kv-v">-</div></div>
        <div><div class="kv-k">主机名 / 内核</div><div class="kv-v">-</div></div>
        <div><div class="kv-k">系统负载 (1/5/15m)</div><div class="kv-v">-</div></div>
        <div><div class="kv-k">连续运行时间</div><div class="kv-v">-</div></div>
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">一键开启 BBR 网络加速</h2>
            <p class="card-sub">BBR 是 Linux 内核自带的网络加速算法，可显著改善跨国连接与晚高峰吞吐速度。</p>
          </div>
          <span class="badge" id="bbr-status-badge">检测中</span>
        </div>
        <div id="bbr-detail" class="td-muted" style="margin-bottom:12px;">正在检测内核版本与当前拥塞控制算法...</div>
        <button type="button" class="btn btn-primary" id="btn-enable-bbr">一键开启 BBR</button>
      </div>

      <div class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">一键设置 Swap 虚拟内存</h2>
            <p class="card-sub">Swap 用硬盘空间充当“应急内存”，能防止 1G 小内存服务器在高负载下卡死或被系统杀进程。</p>
          </div>
          <span class="badge" id="swap-status-badge">检测中</span>
        </div>
        <div id="swap-detail" class="td-muted" style="margin-bottom:12px;">正在读取当前物理内存与 /proc/swaps...</div>
        <div class="btn-group" style="margin-bottom:10px;">
          <button type="button" class="btn btn-sm swap-preset" data-preset="1G">1 GB</button>
          <button type="button" class="btn btn-sm btn-primary swap-preset" data-preset="2G">2 GB（推荐）</button>
          <button type="button" class="btn btn-sm swap-preset" data-preset="4G">4 GB</button>
          <button type="button" class="btn btn-sm btn-danger swap-preset" data-preset="off">关闭 Swap</button>
        </div>
        <div class="form-inline">
          <div style="width:160px;">
            <input type="number" id="swap-custom-mb" min="256" max="16384" placeholder="自定义 MB（如 3072）">
          </div>
          <button type="button" class="btn btn-sm" id="btn-swap-custom">按自定义大小设置</button>
        </div>
      </div>
    </div>

    <div class="card" id="dash-traffic-card">
      <div class="card-head">
        <div>
          <h2 class="card-title">本月出站流量与防超额</h2>
          <p class="card-sub">持续采集默认公网网卡出站（TX）字节并写入数据库，服务器重启后不丢当月计数。</p>
        </div>
        <div class="header-actions">
          <span class="badge" id="dash-traffic-badge">读取中</span>
          <button type="button" class="btn btn-sm" id="btn-dash-traffic-manage">管理策略</button>
        </div>
      </div>
      <div id="dash-traffic-body">
        <div class="td-muted">正在读取本周期出站流量...</div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h2 class="card-title">底座核心服务状态</h2>
          <p class="card-sub">展示当前已纳管的底座服务（VPS Hub 面板、Xray 443、Caddy 80/8443）；所有操作都会记入审计日志。</p>
        </div>
        <button type="button" class="btn btn-sm" id="btn-services-refresh">${svgIcon("refresh")} 刷新状态</button>
      </div>
      <div class="grid-3" id="dash-services" style="margin-bottom:0">
        <div class="service-card"><div class="td-muted">正在查询服务状态...</div></div>
      </div>
    </div>
  `;

  function progressLevel(pct) {
    if (pct >= 90) return "danger";
    if (pct >= 80) return "warn";
    return "ok";
  }

  function renderSnapshot(snap) {
    latestSnap = snap;
    const warnEl = container.querySelector("#dash-warnings");
    if (snap.warnings && snap.warnings.length > 0) {
      warnEl.innerHTML = snap.warnings
        .map(
          (w) => `
        <div class="alert ${w.level === "danger" ? "danger" : "warn"}">
          <strong>${esc(w.title)}：</strong>${esc(w.message)}
        </div>`
        )
        .join("");
    } else {
      warnEl.innerHTML = "";
    }

    const onboardEl = container.querySelector("#dash-onboarding");
    const reopenBtn = container.querySelector("#btn-reopen-onboarding");
    if (snap.onboarding_open) {
      reopenBtn.classList.add("hidden");
      onboardEl.innerHTML = `
        <div class="card onboarding-card">
          <div class="card-head" style="margin-bottom:10px;">
            <div>
              <h2 class="card-title">新机 4 步开箱引导（推荐顺序）</h2>
              <p class="card-sub">按顺序做完这 4 步，新服务器最稳、最省心；熟悉后可随时关闭。</p>
            </div>
            <button type="button" class="btn btn-sm" id="btn-dismiss-onboarding">不再提示</button>
          </div>
          <div class="steps-grid">
            <div class="step-item">
              <div class="step-title"><span class="step-num">1</span>开 2GB Swap + BBR</div>
              <div class="step-desc">直接在下方点一下，防止低配小机内存爆掉死机，并提升网络速度。</div>
            </div>
            <div class="step-item">
              <div class="step-title"><span class="step-num">2</span>确认防火墙与 2FA 安全</div>
              <div class="step-desc">先到「系统与安全」核对放行端口、配置 SMTP 通知并绑定 2FA 二次验证。</div>
            </div>
            <div class="step-item">
              <div class="step-title"><span class="step-num">3</span>建站、签证书与代理</div>
              <div class="step-desc">在「网站与证书」配置 DNS、签发 SSL 证书并建站，再前往「代理与分流」开启自偷。</div>
            </div>
            <div class="step-item">
              <div class="step-title"><span class="step-num">4</span>按需扩展网盘与备份</div>
              <div class="step-desc">在软件商城按需安装组件，启用网盘下载、网站自动保活与定时加密备份。</div>
            </div>
          </div>
        </div>
      `;
      onboardEl.querySelector("#btn-dismiss-onboarding")?.addEventListener("click", () => toggleOnboarding(false));
    } else {
      onboardEl.innerHTML = "";
      reopenBtn.classList.remove("hidden");
    }

    const memPct = Number(snap.memory?.used_percent || 0);
    const memClass = memPct > 85 ? "is-warn" : "";
    const lowNoSwap = (snap.memory?.total_bytes || 0) <= 1024 * 1024 * 1024 && (snap.memory?.swap_total_bytes || 0) === 0;
    const diskPct = Number(snap.disk_root?.used_percent || 0);
    const diskClass = diskPct >= 90 ? "is-danger" : "";
    const swapSummary =
      snap.memory?.swap_total_bytes > 0
        ? `Swap ${formatBytes(snap.memory.swap_used_bytes)} / ${formatBytes(snap.memory.swap_total_bytes)}`
        : "Swap 未开启";

    container.querySelector("#dash-metrics").innerHTML = `
      <div class="metric-card">
        <div class="metric-label"><span>CPU 使用率</span><span>${esc(snap.cpu_cores)} 核</span></div>
        <div class="metric-val">${Number(snap.cpu_percent || 0).toFixed(1)}%</div>
        <div class="progress ${progressLevel(snap.cpu_percent || 0)}"><i style="width:${Math.min(100, snap.cpu_percent || 0)}%"></i></div>
        <div class="metric-sub">架构 ${esc(snap.arch)}</div>
      </div>

      <div class="metric-card ${memClass || (lowNoSwap ? "is-warn" : "")}">
        <div class="metric-label"><span>物理内存</span>${lowNoSwap ? '<span class="badge warn">缺 Swap</span>' : memPct > 85 ? '<span class="badge warn">偏高</span>' : ""}</div>
        <div class="metric-val">${memPct.toFixed(1)}%</div>
        <div class="progress ${memPct > 85 ? "warn" : progressLevel(memPct)}"><i style="width:${Math.min(100, memPct)}%"></i></div>
        <div class="metric-sub">${formatBytes(snap.memory?.used_bytes)} / ${formatBytes(snap.memory?.total_bytes)} · ${esc(swapSummary)}</div>
      </div>

      <div class="metric-card ${diskClass}">
        <div class="metric-label"><span>硬盘空间（/）</span>${snap.disk_www ? `<span title="/var/www 可用 ${formatBytes(snap.disk_www.avail_bytes)}">含 /var/www</span>` : ""}</div>
        <div class="metric-val">${diskPct.toFixed(1)}%</div>
        <div class="progress ${progressLevel(diskPct)}"><i style="width:${Math.min(100, diskPct)}%"></i></div>
        <div class="metric-sub">已用 ${formatBytes(snap.disk_root?.used_bytes)} · 剩余 ${formatBytes(snap.disk_root?.avail_bytes)}</div>
      </div>

      <div class="metric-card">
        <div class="metric-label"><span>实时网速</span><span>不含回环 lo</span></div>
        <div class="metric-val" style="font-size:15.5px;line-height:1.45;">
          ↓ ${formatRate(snap.network?.rx_bytes_per_sec)}<br>
          ↑ ${formatRate(snap.network?.tx_bytes_per_sec)}
        </div>
        <div class="metric-sub">累计 ↓ ${formatBytes(snap.network?.total_rx_bytes)} · ↑ ${formatBytes(snap.network?.total_tx_bytes)}</div>
      </div>
    `;

    container.querySelector("#dash-arch-badge").textContent = `${snap.os} / ${snap.arch}`;
    container.querySelector("#dash-host-kv").innerHTML = `
      <div><div class="kv-k">公网 IP（缓存）</div><div class="kv-v">${esc(snap.public_ip || "暂未获取（离线环境正常）")}</div></div>
      <div><div class="kv-k">主机名 / 内核</div><div class="kv-v">${esc(snap.hostname || "-")} · ${esc(snap.kernel_version || "-")}</div></div>
      <div><div class="kv-k">系统负载（1 / 5 / 15m）</div><div class="kv-v">${Number(snap.load?.one || 0).toFixed(2)} / ${Number(snap.load?.five || 0).toFixed(2)} / ${Number(snap.load?.fifteen || 0).toFixed(2)}</div></div>
      <div><div class="kv-k">已持续运行</div><div class="kv-v">${esc(formatUptime(snap.uptime_seconds))}</div></div>
    `;

    const bbr = snap.bbr || {};
    const bbrBadge = container.querySelector("#bbr-status-badge");
    const bbrBtn = container.querySelector("#btn-enable-bbr");
    if (bbr.enabled) {
      bbrBadge.className = "badge ok";
      bbrBadge.innerHTML = `<span class="dot"></span>已开启`;
      bbrBtn.textContent = "重新写入并确认 BBR";
    } else if (!bbr.supported) {
      bbrBadge.className = "badge danger";
      bbrBadge.innerHTML = `<span class="dot"></span>内核不支持`;
      bbrBtn.disabled = true;
    } else {
      bbrBadge.className = "badge warn";
      bbrBadge.innerHTML = `<span class="dot"></span>未开启`;
      bbrBtn.textContent = "一键开启 BBR";
    }
    container.querySelector("#bbr-detail").innerHTML = `
      当前拥塞控制：<code style="color:var(--accent)">${esc(bbr.congestion_control || "未知")}</code> ·
      队列算法：<code>${esc(bbr.default_qdisc || "未知")}</code> ·
      内核：<code>${esc(bbr.kernel_version || "未知")}</code>
    `;

    const sw = snap.swap || {};
    const swapBadge = container.querySelector("#swap-status-badge");
    if ((sw.swap_total_bytes || 0) > 0) {
      swapBadge.className = "badge ok";
      swapBadge.innerHTML = `<span class="dot"></span>已启用 ${formatBytes(sw.swap_total_bytes)}`;
    } else {
      swapBadge.className = "badge warn";
      swapBadge.innerHTML = `<span class="dot"></span>未开启`;
    }
    container.querySelector("#swap-detail").innerHTML = `
      物理内存：<code>${formatBytes(sw.mem_total_bytes)}</code> ·
      当前 Swap：<code>${formatBytes(sw.swap_used_bytes)} / ${formatBytes(sw.swap_total_bytes)}</code>
      ${sw.has_swapfile ? " · 已挂载 <code>/swapfile</code>" : ""}
    `;
  }

  function renderServices(list) {
    latestServices = list || [];
    const root = container.querySelector("#dash-services");
    if (!root) return;
    root.innerHTML = latestServices
      .map((s) => {
        const active = s.status?.active_state === "active";
        const badgeCls = !s.available ? "" : active ? "ok" : s.status?.active_state === "failed" ? "danger" : "warn";
        const badgeText = !s.available ? "未安装/不可用" : active ? "运行中" : s.status?.active_state === "failed" ? "异常" : "已停止";
        return `
        <div class="service-card">
          <div class="service-top">
            <span class="service-name">${esc(s.display_name)}</span>
            <span class="badge ${badgeCls}"><span class="dot"></span>${esc(badgeText)}</span>
          </div>
          <div class="service-desc">${esc(s.description)}</div>
          <div class="td-muted mono">${esc(s.unit)}${s.status?.main_pid > 0 ? ` · PID ${s.status.main_pid}` : ""}</div>
          ${s.message ? `<div class="td-muted" style="font-size:11.5px;color:#e3b341;">${esc(s.message)}</div>` : ""}
          <div class="btn-group" style="margin-top:auto;">
            ${s.can_stop ? `<button type="button" class="btn btn-sm svc-act" data-id="${esc(s.id)}" data-action="start" ${!s.available || active ? "disabled" : ""}>启动</button>` : ""}
            ${s.can_stop ? `<button type="button" class="btn btn-sm svc-act" data-id="${esc(s.id)}" data-action="stop" ${!s.available || !active ? "disabled" : ""}>停止</button>` : ""}
            <button type="button" class="btn btn-sm svc-act" data-id="${esc(s.id)}" data-action="restart" ${!s.available ? "disabled" : ""}>重启</button>
          </div>
        </div>`;
      })
      .join("");

    root.querySelectorAll(".svc-act").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.dataset.id;
        const action = btn.dataset.action;
        if (id === "vpshub" && action === "restart") {
          const ok = await confirmDialog({
            title: "重启 VPS Hub 面板",
            message: "面板重启期间网页会短暂断开几秒钟，之后刷新即可恢复。确定要重启吗？",
            confirmLabel: "确定重启",
          });
          if (!ok) return;
        }
        btn.disabled = true;
        try {
          const res = await apiPost(`/api/dashboard/services/${encodeURIComponent(id)}/action`, { action });
          toast(res.message || "操作完成", "ok");
          await loadServices();
        } catch (err) {
          toast(err.message || "操作失败", "danger");
        } finally {
          btn.disabled = false;
        }
      });
    });
  }

  async function loadSnapshot() {
    const badge = container.querySelector("#dash-refresh-badge");
    try {
      const res = await apiGet("/api/dashboard/snapshot");
      if (!stopped && res?.snapshot) {
        if (badge) {
          badge.className = "badge accent";
          badge.innerHTML = `<span class="dot"></span>实时刷新中`;
        }
        renderSnapshot(res.snapshot);
      }
    } catch (err) {
      if (!stopped && badge) {
        badge.className = "badge danger";
        badge.textContent = "刷新失败";
      }
    }
  }

  async function loadServices() {
    try {
      const res = await apiGet("/api/dashboard/services");
      if (!stopped && res?.services) renderServices(res.services);
    } catch (err) {
      if (!stopped) toast(err.message || "查询服务状态失败", "danger");
    }
  }

  function renderTraffic(tr) {
    const badge = container.querySelector("#dash-traffic-badge");
    const body = container.querySelector("#dash-traffic-body");
    if (!badge || !body) return;

    const cfg = tr.config || {};
    const usedGiB = Number(tr.used_gib || 0);
    const limitGiB = Number(cfg.limit_gib || 180);
    const rawPct = Number(tr.percent || 0);
    const pct = Math.min(100, Math.max(0, rawPct));
    const level = tr.guard_active || rawPct >= 90 ? "danger" : rawPct >= 80 ? "warn" : "ok";

    badge.className = `badge ${level}`;
    badge.innerHTML = tr.guard_active
      ? `<span class="dot"></span>已触发出站阻断`
      : `<span class="dot"></span>已用 ${rawPct.toFixed(1)}%`;

    body.innerHTML = `
      <div style="display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:8px;">
        <div style="font-size:20px;font-weight:700;" class="mono">
          ${usedGiB.toFixed(2)} GiB <span class="td-muted" style="font-size:13.5px;font-weight:500;">/ ${limitGiB.toFixed(0)} GiB</span>
        </div>
        <div class="td-muted" style="font-size:12.5px;">
          周期：${esc(tr.cycle_start || "-")} 至 ${esc(tr.cycle_end || "-")}（剩 ${esc(String(tr.days_remaining ?? "-"))} 天）
          · 网卡：<code class="mono">${esc(tr.active_interface || "未探测")}</code>
        </div>
      </div>
      <div class="progress ${level}" style="height:10px;margin-bottom:8px;">
        <i style="width:${pct.toFixed(1)}%"></i>
      </div>
      <div class="td-muted" style="font-size:12px;">
        累计字节：${esc(formatBytes(tr.accumulated_tx_bytes || 0))}
        ${tr.last_sampled_at ? ` · 上次采样：${esc(tr.last_sampled_at.replace("T", " ").slice(0, 19))}` : " · 等待首次采样"}
        ${tr.guard_active ? ` · <strong style="color:var(--danger)">防超额出站阻断已生效，请前往「代理与分流 → 防超额保护」处理。</strong>` : ""}
      </div>
    `;
  }

  async function loadTraffic() {
    const badge = container.querySelector("#dash-traffic-badge");
    const body = container.querySelector("#dash-traffic-body");
    try {
      const res = await apiGet("/api/routing/traffic");
      if (stopped) return;
      if (res?.data) {
        renderTraffic(res.data);
      } else if (badge && body) {
        badge.className = "badge";
        badge.textContent = "暂无数据";
        body.innerHTML = `<div class="td-muted">尚未生成本周期流量统计记录，可前往「代理与分流 → 防超额保护」手动采样或调整上限。</div>`;
      }
    } catch {
      if (stopped) return;
      if (badge) {
        badge.className = "badge";
        badge.textContent = "暂不可用";
      }
      if (body) {
        body.innerHTML = `<div class="td-muted">当前暂无法读取本月出站流量数据（不影响仪表盘其他功能），可点击右上角「管理策略」查看详情。</div>`;
      }
    }
  }

  async function toggleOnboarding(open) {
    try {
      await apiPut("/api/dashboard/onboarding", { open });
      toast(open ? "已重新展开新机 4 步开箱引导" : "已关闭引导条（随时可点右上角重新显示）", "ok");
      await loadSnapshot();
    } catch (err) {
      toast(err.message || "保存引导状态失败", "danger");
    }
  }

  async function applySwap(preset, customMB = 0, triggerBtn = null) {
    const label = preset === "off" ? "关闭并删除 /swapfile" : `将 Swap 设置为 ${preset === "custom" ? `${customMB} MB` : preset}`;
    const ok = await confirmDialog({
      title: "确认调整 Swap 虚拟内存",
      message: `即将${label}，并自动更新 /etc/fstab 开机挂载配置。此操作在非 root 本地环境可能会提示权限不足。确定继续吗？`,
      confirmLabel: "确定执行",
      danger: preset === "off",
    });
    if (!ok) return;
    if (triggerBtn) triggerBtn.disabled = true;
    try {
      const res = await apiPost("/api/dashboard/swap", { preset, custom_mb: customMB });
      toast(res.message || "Swap 已更新", "ok");
      await loadSnapshot();
    } catch (err) {
      toast(err.message || "调整 Swap 失败", "danger", 5000);
    } finally {
      if (triggerBtn) triggerBtn.disabled = false;
    }
  }

  container.querySelector("#btn-reopen-onboarding")?.addEventListener("click", () => toggleOnboarding(true));
  container.querySelector("#btn-dash-refresh")?.addEventListener("click", () => {
    loadSnapshot();
    loadServices();
    loadTraffic();
  });
  container.querySelector("#btn-services-refresh")?.addEventListener("click", () => loadServices());
  container.querySelector("#btn-dash-traffic-manage")?.addEventListener("click", () => navigate("proxy/traffic"));

  container.querySelector("#btn-enable-bbr")?.addEventListener("click", async () => {
    const btn = container.querySelector("#btn-enable-bbr");
    btn.disabled = true;
    try {
      const res = await apiPost("/api/dashboard/bbr/enable", {});
      toast(res.message || "BBR 已开启", "ok");
      await loadSnapshot();
    } catch (err) {
      toast(err.message || "开启 BBR 失败", "danger", 5000);
    } finally {
      btn.disabled = false;
    }
  });

  container.querySelectorAll(".swap-preset").forEach((btn) => {
    btn.addEventListener("click", () => applySwap(btn.dataset.preset, 0, btn));
  });
  container.querySelector("#btn-swap-custom")?.addEventListener("click", (ev) => {
    const val = parseInt(container.querySelector("#swap-custom-mb").value, 10);
    if (!Number.isFinite(val) || val < 256 || val > 16384) {
      toast("请输入 256–16384 之间的整数（单位 MB）", "warn");
      return;
    }
    applySwap("custom", val, ev.currentTarget);
  });

  loadSnapshot();
  loadServices();
  loadTraffic();
  timer = window.setInterval(() => {
    if (!stopped && !document.hidden) loadSnapshot();
  }, REFRESH_MS);

  return () => {
    stopped = true;
    if (timer) window.clearInterval(timer);
  };
}
