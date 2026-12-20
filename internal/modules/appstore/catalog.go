package appstore

import (
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/sysops"
)

// InstallKind 定义软件获取方式。
const (
	InstallKindManifest = "manifest" // 来自 deps-manifest.json（Ed25519 验签 + SHA-256 校验）
	InstallKindAPT      = "apt"      // 来自系统 APT 官方源（按需安装）
)

// Category 定义软件商城分类分组。
type Category struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Order       int    `json:"order"`
}

// AppSpec 定义单个软件商城条目的元数据与策略（严格对齐 v1.8 锁死版本表）。
type AppSpec struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      string   `json:"category"`
	Description   string   `json:"description"`
	PlainTip      string   `json:"plain_tip"`
	TargetVersion string   `json:"target_version"`
	Pinned        bool     `json:"pinned"`
	Flavor        string   `json:"flavor,omitempty"`
	InstallKind   string   `json:"install_kind"`
	IsBase        bool     `json:"is_base"`
	AllowUpgrade  bool     `json:"allow_upgrade"`
	HasService    bool     `json:"has_service"`
	Unit          string   `json:"unit,omitempty"`
	BinaryPath    string   `json:"binary_path"`
	BinaryNames   []string `json:"binary_names,omitempty"`
	ExtraBinaries []string `json:"extra_binaries,omitempty"`
	InstallDir    string   `json:"install_dir,omitempty"`
	ConfigPaths   []string `json:"config_paths,omitempty"`
	DataDirs      []string `json:"data_dirs,omitempty"`
	ShareDir      string   `json:"share_dir,omitempty"`
	APTPackages   []string `json:"apt_packages,omitempty"`
	OOMScore      int      `json:"oom_score"`
	PrecheckType  string   `json:"precheck_type,omitempty"`
	MinDiskMB     int64    `json:"min_disk_mb"`
	RelatedModule string   `json:"related_module,omitempty"`
	NextPhaseHint string   `json:"next_phase_hint,omitempty"`
}

// Categories 定义前端软件商城展示顺序与分类大白话说明。
var Categories = []Category{
	{
		ID:          "core",
		Label:       "底座组件（已随安装脚本部署）",
		Description: "面板依赖的核心基础程序；仅 Xray 允许受控升级，Caddy 随仓库快照统一维护。",
		Order:       1,
	},
	{
		ID:          "cert",
		Label:       "证书工具",
		Description: "负责零停机申请与自动续签 SSL 证书，Caddy 不参与任何证书申请。",
		Order:       2,
	},
	{
		ID:          "web",
		Label:       "建站运行环境",
		Description: "静态编译 PHP 8.3 FPM，默认套用 1C1G 低内存防爆参数并支持 WebP 直转。",
		Order:       3,
	},
	{
		ID:          "proxy",
		Label:       "代理与分流",
		Description: "按需安装 Hysteria 2 与固定版 dae 透明分流，dae 安装前强制检测内核与 BTF。",
		Order:       4,
	},
	{
		ID:          "drive",
		Label:       "网盘与离线下载",
		Description: "Telegram 网盘底座、专版 Rclone、OpenList 静态版、Aria2 与可选本机数据库。",
		Order:       5,
	},
	{
		ID:          "keepalive",
		Label:       "保活依赖",
		Description: "定时无头浏览器保活所需依赖；低内存主机必须先开启 ≥2GB Swap。",
		Order:       6,
	},
}

// Catalog 为模块 2 完整应用清单（版本与 M0 build-deps.yml / 配置手册第 1 节严格一致）。
var Catalog = []AppSpec{
	// 底座组件
	{
		ID:            "xray",
		Name:          "Xray-core",
		Category:      "core",
		Description:   "独占 TCP 443 端口的核心代理底座",
		PlainTip:      "负责代理连接与把普通网站流量携带真实访客 IP 回落给 Caddy 8443；初始安装无任何默认节点。",
		TargetVersion: "v26.11.9",
		Pinned:        false,
		Flavor:        "native",
		InstallKind:   InstallKindManifest,
		IsBase:        true,
		AllowUpgrade:  true,
		HasService:    true,
		Unit:          "xray.service",
		BinaryPath:    "/usr/local/bin/xray",
		BinaryNames:   []string{"xray"},
		ConfigPaths:   []string{"/usr/local/etc/xray/config.json"},
		DataDirs:      []string{"/usr/local/etc/xray", "/usr/local/share/xray"},
		ShareDir:      "/usr/local/share/xray",
		OOMScore:      sysops.OOMScoreCoreProxy,
		MinDiskMB:     150,
		RelatedModule: "代理服务",
		NextPhaseHint: "代理节点可视化配置将在 M2.3 开放",
	},
	{
		ID:            "caddy",
		Name:          "Caddy",
		Category:      "core",
		Description:   "监听 80 与本机 127.0.0.1:8443 的 Web 底座",
		PlainTip:      "原生内置 Proxy Protocol 解析真实访客 IP；全局关闭自动申请证书，不争抢 80 验证目录。",
		TargetVersion: "v2.11.9",
		Pinned:        false,
		Flavor:        "native-proxy-protocol",
		InstallKind:   InstallKindManifest,
		IsBase:        true,
		AllowUpgrade:  false,
		HasService:    true,
		Unit:          "caddy.service",
		BinaryPath:    "/usr/local/bin/caddy",
		BinaryNames:   []string{"caddy"},
		ConfigPaths:   []string{"/etc/caddy/Caddyfile"},
		DataDirs:      []string{"/etc/caddy"},
		OOMScore:      -300,
		MinDiskMB:     150,
		RelatedModule: "网站管理",
		NextPhaseHint: "可视化建站将在 M2.2 开放",
	},
	// 证书工具
	{
		ID:            "acme",
		Name:          "acme.sh",
		Category:      "cert",
		Description:   "纯 Shell 自动 SSL 证书申请与续签工具",
		PlainTip:      "安装后自动将默认 CA 切换为 Let's Encrypt（免注册邮箱），配合 Caddy 80 webroot 零停机续签。",
		TargetVersion: "3.1.8",
		Pinned:        false,
		Flavor:        "shell",
		InstallKind:   InstallKindManifest,
		IsBase:        false,
		AllowUpgrade:  true,
		HasService:    false,
		BinaryPath:    "/root/.acme.sh/acme.sh",
		BinaryNames:   []string{"acme.sh"},
		InstallDir:    "/root/.acme.sh",
		ConfigPaths:   []string{"/root/.acme.sh/account.conf"},
		DataDirs:      []string{"/root/.acme.sh", "/etc/ssl/vpshub"},
		OOMScore:      0,
		MinDiskMB:     50,
		RelatedModule: "SSL 证书",
		NextPhaseHint: "证书申请向导将在 M2.2 开放",
	},
	// 建站运行环境
	{
		ID:            "php",
		Name:          "PHP 8.3 FPM",
		Category:      "web",
		Description:   "静态编译版 PHP 8.3（含 exif / WebP / SQLite / OPcache）",
		PlainTip:      "自动写入 1C1G 推荐参数（pm=ondemand、max_children=3、memory_limit=256M），防低配爆内存且支持高清照片转 WebP。",
		TargetVersion: "8.3.38",
		Pinned:        false,
		Flavor:        "spc-musl-static",
		InstallKind:   InstallKindManifest,
		IsBase:        false,
		AllowUpgrade:  false,
		HasService:    true,
		Unit:          "php8.3-fpm.service",
		BinaryPath:    "/usr/local/bin/php-fpm",
		BinaryNames:   []string{"php-fpm"},
		ExtraBinaries: []string{"php"},
		ConfigPaths:   []string{"/etc/php/8.3/php-fpm.conf", "/etc/php/8.3/php.ini"},
		DataDirs:      []string{"/etc/php/8.3"},
		OOMScore:      sysops.OOMScoreDrive,
		MinDiskMB:     200,
		RelatedModule: "网站管理",
		NextPhaseHint: "PHP 站点管理将在 M2.2 开放",
	},
	// 代理与分流
	{
		ID:            "hysteria",
		Name:          "Hysteria 2",
		Category:      "proxy",
		Description:   "基于 QUIC 的高速抗丢包代理服务",
		PlainTip:      "按需安装，后续可配合 acme.sh 证书开启混淆与端口跳跃；安装阶段不直接改动防火墙。",
		TargetVersion: "app/v2.14.1",
		Pinned:        false,
		Flavor:        "native",
		InstallKind:   InstallKindManifest,
		IsBase:        false,
		AllowUpgrade:  true,
		HasService:    true,
		Unit:          "hysteria-server.service",
		BinaryPath:    "/usr/local/bin/hysteria",
		BinaryNames:   []string{"hysteria", "hysteria-linux-amd64", "hysteria-linux-arm64"},
		ConfigPaths:   []string{"/etc/hysteria/config.yaml"},
		DataDirs:      []string{"/etc/hysteria"},
		OOMScore:      sysops.OOMScoreCoreProxy,
		MinDiskMB:     150,
		RelatedModule: "代理服务",
		NextPhaseHint: "Hysteria 2 可视化配置将在 M3 开放",
	},
	{
		ID:            "dae",
		Name:          "dae 透明分流",
		Category:      "proxy",
		Description:   "固定 v1.1.0，精准白名单 CDN 出站透明分流",
		PlainTip:      "适合对特定 CDN 计费的主机；要求 Linux 内核 ≥ 5.17 且支持 eBPF/BTF，配置文件强制锁定 0600 权限。",
		TargetVersion: "v1.1.0",
		Pinned:        true,
		Flavor:        "native-ebpf",
		InstallKind:   InstallKindManifest,
		IsBase:        false,
		AllowUpgrade:  false,
		HasService:    true,
		Unit:          "dae.service",
		BinaryPath:    "/usr/local/bin/dae",
		BinaryNames:   []string{"dae", "dae-linux-x86_64", "dae-linux-arm64"},
		ConfigPaths:   []string{"/etc/dae/config.dae"},
		DataDirs:      []string{"/etc/dae", "/usr/local/share/dae"},
		ShareDir:      "/usr/local/share/dae",
		OOMScore:      sysops.OOMScoreCoreProxy,
		PrecheckType:  "dae",
		MinDiskMB:     200,
		RelatedModule: "分流与防超额",
		NextPhaseHint: "分流白名单向导将在 M3 开放",
	},
	// 网盘与离线下载
	{
		ID:            "teldrive",
		Name:          "Teldrive 2.0",
		Category:      "drive",
		Description:   "固定 2.0.17（无 v 前缀），Telegram 无限网盘底座",
		PlainTip:      "2.0 版采用 PostgreSQL 与 [database]/[security]/[telegram]/[http] 新配置格式，绝不混用旧版 1.x 配置。",
		TargetVersion: "2.0.17",
		Pinned:        true,
		Flavor:        "native",
		InstallKind:   InstallKindManifest,
		IsBase:        false,
		AllowUpgrade:  false,
		HasService:    true,
		Unit:          "teldrive.service",
		BinaryPath:    "/usr/local/bin/teldrive",
		BinaryNames:   []string{"teldrive"},
		ConfigPaths:   []string{"/etc/teldrive/config.toml"},
		DataDirs:      []string{"/etc/teldrive", "/var/lib/teldrive", "/var/lib/teldrive/.cache"},
		OOMScore:      sysops.OOMScoreDrive,
		MinDiskMB:     150,
		RelatedModule: "网盘与离线下载",
		NextPhaseHint: "四步网盘向导将在 M4 开放",
	},
	{
		ID:            "rclone",
		Name:          "专版 Rclone",
		Category:      "drive",
		Description:   "固定 v1.76.1（tgdrive 专版），桥接 Teldrive 2.0 与 OpenList",
		PlainTip:      "1C1G 低配默认使用低内存分片（64Mi–128Mi）和低并发（1–2），使用新版 api_key 鉴权参数。",
		TargetVersion: "v1.76.1",
		Pinned:        true,
		Flavor:        "native",
		InstallKind:   InstallKindManifest,
		IsBase:        false,
		AllowUpgrade:  false,
		HasService:    true,
		Unit:          "rclone-webdav.service",
		BinaryPath:    "/usr/local/bin/rclone",
		BinaryNames:   []string{"rclone"},
		ConfigPaths:   []string{"/etc/rclone/rclone.conf"},
		DataDirs:      []string{"/etc/rclone", "/var/lib/rclone", "/var/lib/rclone/.cache"},
		OOMScore:      sysops.OOMScoreDrive,
		MinDiskMB:     150,
		RelatedModule: "网盘与离线下载",
		NextPhaseHint: "WebDAV 桥接向导将在 M4 开放",
	},
	{
		ID:            "openlist",
		Name:          "OpenList",
		Category:      "drive",
		Description:   "v4.2.10 musl 纯静态版，统一网盘聚合入口",
		PlainTip:      "杜绝 Debian 12 glibc 冲突；默认仅监听本机 127.0.0.1:5244，绑定域名后首次打开网页自助设置账号密码。",
		TargetVersion: "v4.2.10",
		Pinned:        false,
		Flavor:        "musl",
		InstallKind:   InstallKindManifest,
		IsBase:        false,
		AllowUpgrade:  false,
		HasService:    true,
		Unit:          "openlist.service",
		BinaryPath:    "/opt/openlist/openlist",
		BinaryNames:   []string{"openlist"},
		InstallDir:    "/opt/openlist",
		ConfigPaths:   []string{"/opt/openlist/data/config.json"},
		DataDirs:      []string{"/opt/openlist/data"},
		OOMScore:      sysops.OOMScoreDrive,
		MinDiskMB:     200,
		RelatedModule: "网盘与离线下载",
		NextPhaseHint: "OpenList 挂载向导将在 M4 开放",
	},
	{
		ID:            "aria2",
		Name:          "Aria2",
		Category:      "drive",
		Description:   "静态编译版 1.37.0，轻量级离线下载引擎",
		PlainTip:      "自动预建会话文件与随机 RPC 密钥，默认仅监听本机并关闭做种（seed-time=0）防止拖慢低配主机。",
		TargetVersion: "release-1.37.0",
		Pinned:        false,
		Flavor:        "alpine-musl-static",
		InstallKind:   InstallKindManifest,
		IsBase:        false,
		AllowUpgrade:  false,
		HasService:    true,
		Unit:          "aria2.service",
		BinaryPath:    "/usr/local/bin/aria2c",
		BinaryNames:   []string{"aria2c"},
		ConfigPaths:   []string{"/etc/aria2/aria2.conf"},
		DataDirs:      []string{"/etc/aria2", "/var/lib/aria2"},
		OOMScore:      sysops.OOMScoreHeavyJob,
		MinDiskMB:     100,
		RelatedModule: "网盘与离线下载",
		NextPhaseHint: "离线下载联动向导将在 M4 开放",
	},
	{
		ID:            "postgresql",
		Name:          "本机轻量 PostgreSQL",
		Category:      "drive",
		Description:   "系统 APT 官方源（Teldrive 2.0 可选本机数据库）",
		PlainTip:      "1GB 及以下内存主机建议优先使用外部免费云 PostgreSQL（如 Neon/Supabase），省内存且换机不怕丢索引。",
		TargetVersion: "APT 稳定源",
		Pinned:        false,
		InstallKind:   InstallKindAPT,
		IsBase:        false,
		AllowUpgrade:  false,
		HasService:    true,
		Unit:          "postgresql.service",
		BinaryPath:    "/usr/bin/psql",
		APTPackages:   []string{"postgresql", "postgresql-client"},
		DataDirs:      []string{"/var/lib/postgresql", "/etc/postgresql"},
		OOMScore:      -100,
		PrecheckType:  "postgresql",
		MinDiskMB:     800,
		RelatedModule: "网盘与离线下载",
		NextPhaseHint: "数据库对接向导将在 M4 开放",
	},
	// 保活依赖
	{
		ID:            "chromium",
		Name:          "Chromium 浏览器环境",
		Category:      "keepalive",
		Description:   "系统 APT 官方源（含中文字体与无头运行库）",
		PlainTip:      "网站自动保活专用；浏览器瞬时内存较高，1GB 及以下内存主机未开启 ≥2GB Swap 时强制拦截安装。",
		TargetVersion: "APT 稳定源",
		Pinned:        false,
		InstallKind:   InstallKindAPT,
		IsBase:        false,
		AllowUpgrade:  false,
		HasService:    false,
		BinaryPath:    "/usr/bin/chromium",
		APTPackages:   []string{"chromium", "fonts-noto-cjk", "libnss3", "libgbm1"},
		OOMScore:      sysops.OOMScoreHeavyJob,
		PrecheckType:  "chromium",
		MinDiskMB:     1500,
		RelatedModule: "网站自动保活",
		NextPhaseHint: "已可前往「网站自动保活」配置定时保活任务",
	},
}

// LookupApp 按 ID 查找应用定义（大小写不敏感）。
func LookupApp(id string) (AppSpec, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	for _, spec := range Catalog {
		if spec.ID == key {
			return spec, true
		}
	}
	return AppSpec{}, false
}

// CanUpgrade 判定指定应用是否处于受控升级白名单（仅 xray / hysteria / acme）。
func CanUpgrade(id string) bool {
	spec, ok := LookupApp(id)
	return ok && spec.AllowUpgrade
}
