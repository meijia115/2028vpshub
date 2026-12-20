package sites

import (
	"fmt"
	"strings"
)

const (
	ModeStatic = "static"
	ModePHP    = "php"
	ModeProxy  = "proxy"

	RewriteNone      = "none"
	RewriteWordPress = "wordpress"
	RewriteTypecho   = "typecho"
	RewriteLaravel   = "laravel"
	RewriteThinkPHP  = "thinkphp"
	RewriteSPA       = "spa"
	RewriteCustom    = "custom"

	ProxyTemplateCustom   = "custom"
	ProxyTemplateOpenList = "openlist"
	ProxyTemplateTeldrive = "teldrive"
	ProxyTemplateAria2    = "aria2"
	ProxyTemplatePanel    = "panel"
)

// RewriteTemplate 描述前端下拉可选的伪静态模板。
type RewriteTemplate struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
	Snippet     string `json:"snippet"`
}

// ProxyTemplate 描述内置的 4 大内部服务反代模板。
type ProxyTemplate struct {
	ID                 string `json:"id"`
	Label              string `json:"label"`
	Description        string `json:"description"`
	DefaultUpstream    string `json:"default_upstream"`
	FlushInterval      string `json:"flush_interval"`
	ReadTimeoutSec     int    `json:"read_timeout_sec"`
	WriteTimeoutSec    int    `json:"write_timeout_sec"`
	MaxBodyMB          int    `json:"max_body_mb"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	IsPanel            bool   `json:"is_panel"`
}

// RewriteTemplates 定义模块 3 全部伪静态下拉模板。
var RewriteTemplates = []RewriteTemplate{
	{
		ID:          RewriteNone,
		Label:       "无特殊伪静态（默认）",
		Description: "按真实文件路径访问，适合纯静态网页或首页。",
		Snippet:     "",
	},
	{
		ID:          RewriteWordPress,
		Label:       "WordPress 博客",
		Description: "支持固定链接、文章别名与 REST API。",
		Snippet: `try_files {path} {path}/ /index.php?{query}`,
	},
	{
		ID:          RewriteTypecho,
		Label:       "Typecho 博客",
		Description: "支持去掉 index.php 的简洁文章链接。",
		Snippet: `try_files {path} {path}/ /index.php/{path}?{query}`,
	},
	{
		ID:          RewriteLaravel,
		Label:       "Laravel 应用",
		Description: "将不存在的路径交由 index.php 路由分发（如使用 public 目录请自行确认入口）。",
		Snippet: `try_files {path} {path}/ /index.php?{query}`,
	},
	{
		ID:          RewriteThinkPHP,
		Label:       "ThinkPHP 应用",
		Description: "兼容 PATHINFO 伪静态路由。",
		Snippet: `try_files {path} {path}/ /index.php?s={path}&{query}`,
	},
	{
		ID:          RewriteSPA,
		Label:       "通用单页应用（SPA）",
		Description: "Vue/React 等前端单页应用刷新不报 404。",
		Snippet: `try_files {path} /index.html`,
	},
	{
		ID:          RewriteCustom,
		Label:       "自定义 Caddy 规则",
		Description: "进阶用户可手动填写站点块内的伪静态指令。",
		Snippet:     "",
	},
}

// BuildProxyTemplates 返回内置 4 大内部服务反代模板（面板模板动态带上当前面板端口）。
func BuildProxyTemplates(panelPort int) []ProxyTemplate {
	if panelPort <= 0 {
		panelPort = 18443
	}
	return []ProxyTemplate{
		{
			ID:              ProxyTemplateOpenList,
			Label:           "OpenList 网盘聚合",
			Description:     "转发到本机 127.0.0.1:5244，默认关闭响应缓冲以便大文件流式传输。",
			DefaultUpstream: "http://127.0.0.1:5244",
			FlushInterval:   "-1",
			ReadTimeoutSec:  3600,
			WriteTimeoutSec: 3600,
			MaxBodyMB:       0,
		},
		{
			ID:              ProxyTemplateTeldrive,
			Label:           "Teldrive 2.0 无限网盘",
			Description:     "转发到本机 127.0.0.1:8080，默认开启 flush_interval -1 防大文件流式与 SSE 缓冲。",
			DefaultUpstream: "http://127.0.0.1:8080",
			FlushInterval:   "-1",
			ReadTimeoutSec:  3600,
			WriteTimeoutSec: 3600,
			MaxBodyMB:       0,
		},
		{
			ID:              ProxyTemplateAria2,
			Label:           "Aria2 RPC 离线下载",
			Description:     "转发到本机 127.0.0.1:6800（JSON-RPC / WebSocket 接口）。",
			DefaultUpstream: "http://127.0.0.1:6800",
			FlushInterval:   "",
			ReadTimeoutSec:  120,
			WriteTimeoutSec: 120,
			MaxBodyMB:       32,
		},
		{
			ID:                 ProxyTemplatePanel,
			Label:              "VPS Hub 面板后台",
			Description:        fmt.Sprintf("转发到本机面板 HTTPS 端口 %d；绑定后自动同步面板绑定域名并标记禁止作为 Xray 伪装目标。", panelPort),
			DefaultUpstream:    fmt.Sprintf("https://127.0.0.1:%d", panelPort),
			FlushInterval:      "",
			ReadTimeoutSec:     120,
			WriteTimeoutSec:    120,
			MaxBodyMB:          512,
			InsecureSkipVerify: true,
			IsPanel:            true,
		},
		{
			ID:              ProxyTemplateCustom,
			Label:           "自定义反向代理",
			Description:     "转发到任意本机回环或外部 HTTP/HTTPS 服务地址。",
			DefaultUpstream: "http://127.0.0.1:3000",
			FlushInterval:   "",
			ReadTimeoutSec:  60,
			WriteTimeoutSec: 60,
			MaxBodyMB:       0,
		},
	}
}

// FindRewriteTemplate 查找伪静态模板。
func FindRewriteTemplate(id string) (RewriteTemplate, bool) {
	t := strings.ToLower(strings.TrimSpace(id))
	for _, item := range RewriteTemplates {
		if item.ID == t {
			return item, true
		}
	}
	return RewriteTemplate{}, false
}

// FindProxyTemplate 查找反代模板。
func FindProxyTemplate(id string, panelPort int) (ProxyTemplate, bool) {
	t := strings.ToLower(strings.TrimSpace(id))
	for _, item := range BuildProxyTemplates(panelPort) {
		if item.ID == t {
			return item, true
		}
	}
	return ProxyTemplate{}, false
}
