package sites

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

var (
	flushIntervalRe = regexp.MustCompile(`^(-1|[1-9][0-9]*(ms|s|m|h))$`)
	headerNameRe    = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
)

const (
	DefaultCaddyfilePath = "/etc/caddy/Caddyfile"
	DefaultCaddyBin      = "/usr/local/bin/caddy"
	DefaultAcmeWebroot   = "/var/www/_acme"
	DefaultPHPSock       = "/run/php/php8.3-fpm.sock"
)

// RenderOptions 配置 Caddyfile 确定性渲染参数。
type RenderOptions struct {
	WebrootDir string
	PHPSock    string
}

// RenderCaddyfile 全量生成严格遵守 v2.11.9 架构红线的 Caddyfile。
// 红线：
// 1. auto_https off（Caddy 严禁申请证书）
// 2. admin unix//run/caddy/admin.sock
// 3. servers 127.0.0.1:8443 与每个站点的 bind 127.0.0.1 精确匹配
// 4. protocols h1 h2
// 5. proxy_protocol 必须位于 tls 之前
// 6. :80 保留 /.well-known/acme-challenge/* -> /var/www/_acme + 308 跳转 HTTPS
func RenderCaddyfile(sites []store.SiteRecord, opts RenderOptions) (string, error) {
	webroot := strings.TrimSpace(opts.WebrootDir)
	if webroot == "" {
		webroot = DefaultAcmeWebroot
	}
	phpSock := strings.TrimSpace(opts.PHPSock)
	if phpSock == "" {
		phpSock = DefaultPHPSock
	}

	var b strings.Builder
	b.WriteString("# 由 VPS Hub 自动生成，请通过面板「网站管理」修改（避免手动改动被覆盖）\n")
	b.WriteString("{\n")
	b.WriteString("\tauto_https off\n")
	b.WriteString("\tadmin unix//run/caddy/admin.sock\n")
	b.WriteString("\tservers 127.0.0.1:8443 {\n")
	b.WriteString("\t\tprotocols h1 h2\n")
	b.WriteString("\t\tlistener_wrappers {\n")
	b.WriteString("\t\t\tproxy_protocol {\n")
	b.WriteString("\t\t\t\ttimeout 2s\n")
	b.WriteString("\t\t\t\tallow 127.0.0.1/32 ::1/128\n")
	b.WriteString("\t\t\t\tfallback_policy reject\n")
	b.WriteString("\t\t\t}\n")
	b.WriteString("\t\t\ttls\n")
	b.WriteString("\t\t}\n")
	b.WriteString("\t\ttrusted_proxies static 127.0.0.1/32 ::1/128\n")
	b.WriteString("\t\ttrusted_proxies_strict\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n\n")

	b.WriteString(":80 {\n")
	b.WriteString("\thandle /.well-known/acme-challenge/* {\n")
	fmt.Fprintf(&b, "\t\troot * %s\n", webroot)
	b.WriteString("\t\tfile_server\n")
	b.WriteString("\t}\n")
	b.WriteString("\thandle {\n")
	b.WriteString("\t\tredir https://{host}{uri} 308\n")
	b.WriteString("\t}\n")
	b.WriteString("}\n")

	// 按域名稳定排序，确保每次渲染输出完全确定且多站点互不干扰。
	sorted := make([]store.SiteRecord, 0, len(sites))
	for _, s := range sites {
		if !s.Enabled {
			continue
		}
		sorted = append(sorted, s)
	}
	sort.Slice(sorted, func(i, j int) bool {
		return strings.ToLower(sorted[i].Domain) < strings.ToLower(sorted[j].Domain)
	})

	for _, s := range sorted {
		if err := writeSiteBlock(&b, s, phpSock); err != nil {
			return "", fmt.Errorf("生成站点 %s 的 Caddy 配置失败: %w", s.Domain, err)
		}
	}

	return b.String(), nil
}

func writeSiteBlock(b *strings.Builder, s store.SiteRecord, phpSock string) error {
	if strings.ContainsAny(s.Domain, " \t\r\n{}") {
		return errors.New("域名包含非法字符")
	}
	if strings.TrimSpace(s.CertPath) == "" || strings.TrimSpace(s.KeyPath) == "" {
		return errors.New("站点必须绑定有效的 SSL 证书路径")
	}
	if strings.Contains(s.CertPath, ".acme.sh") || strings.Contains(s.KeyPath, ".acme.sh") {
		return errors.New("严禁让 Caddy 直接引用 ~/.acme.sh/ 内部路径")
	}

	fmt.Fprintf(b, "\n# mode=%s template=%s is_panel=%v\n", s.Mode, s.ProxyTemplate, s.IsPanel)
	fmt.Fprintf(b, "https://%s:8443 {\n", s.Domain)
	b.WriteString("\tbind 127.0.0.1\n")
	fmt.Fprintf(b, "\ttls %s %s\n", s.CertPath, s.KeyPath)

	switch s.Mode {
	case ModeStatic:
		if s.RootDir == "" {
			return errors.New("静态站点缺少根目录")
		}
		fmt.Fprintf(b, "\troot * %s\n", s.RootDir)
		b.WriteString("\tencode zstd gzip\n")
		if err := writeRewriteLines(b, s.RewriteTemplate, s.RewriteCustom); err != nil {
			return err
		}
		b.WriteString("\tfile_server\n")

	case ModePHP:
		if s.RootDir == "" {
			return errors.New("PHP 站点缺少根目录")
		}
		fmt.Fprintf(b, "\troot * %s\n", s.RootDir)
		b.WriteString("\tencode zstd gzip\n")
		if s.PHPUploadMB > 0 {
			// 为请求体留出表单开销余量（+4MB），避免与 PHP post_max_size 冲突。
			fmt.Fprintf(b, "\trequest_body {\n\t\tmax_size %dMB\n\t}\n", s.PHPUploadMB+4)
		}
		// 禁止外网直接下载站点目录中的 SQLite 数据库及其 WAL/SHM/Journal 附属文件。
		b.WriteString("\t@blocked_sqlite path *.db *.sqlite *.sqlite3 *.db-wal *.db-shm *.db-journal *.sqlite-wal *.sqlite-shm *.sqlite-journal *.sqlite3-wal *.sqlite3-shm *.sqlite3-journal\n")
		b.WriteString("\trespond @blocked_sqlite 403\n")
		// Caddy 不解析 .htaccess，显式拦截 PHP 站点敏感目录与配置文件。
		b.WriteString("\t@blocked_sensitive path /data/* /uploads/_private/* /uploads/backup/* /config.php /.user.ini /.env /.env.* /.git/* /wp-config.php\n")
		b.WriteString("\trespond @blocked_sensitive 403\n")
		if err := writeRewriteLines(b, s.RewriteTemplate, s.RewriteCustom); err != nil {
			return err
		}
		fmt.Fprintf(b, "\tphp_fastcgi unix/%s {\n", phpSock)
		b.WriteString("\t\tenv REMOTE_ADDR {client_ip}\n")
		b.WriteString("\t\tenv HTTP_X_FORWARDED_FOR {client_ip}\n")
		if s.PHPTimeoutSec > 0 {
			// php_fastcgi 已内置 fastcgi transport，嵌套 transport fastcgi 会触发
			// "transport already specified" 错误；超时参数须直接写在 php_fastcgi 块内。
			fmt.Fprintf(b, "\t\tread_timeout %ds\n", s.PHPTimeoutSec)
			fmt.Fprintf(b, "\t\twrite_timeout %ds\n", s.PHPTimeoutSec)
		}
		b.WriteString("\t}\n")
		b.WriteString("\tfile_server\n")

	case ModeProxy:
		upstream := strings.TrimSpace(s.ProxyUpstream)
		if upstream == "" {
			return errors.New("反向代理站点必须填写上游地址")
		}
		if strings.ContainsAny(upstream, " \t\r\n{}") {
			return errors.New("上游地址包含非法字符")
		}
		if s.ProxyMaxBodyMB > 0 {
			fmt.Fprintf(b, "\trequest_body {\n\t\tmax_size %dMB\n\t}\n", s.ProxyMaxBodyMB)
		}
		fmt.Fprintf(b, "\treverse_proxy %s {\n", upstream)
		if fi := strings.TrimSpace(s.ProxyFlushInterval); fi != "" {
			if !flushIntervalRe.MatchString(fi) {
				return fmt.Errorf("flush_interval 格式不合法：%q（仅允许 -1 或如 100ms / 1s）", fi)
			}
			fmt.Fprintf(b, "\t\tflush_interval %s\n", fi)
		}
		b.WriteString("\t\theader_up X-Real-IP {client_ip}\n")
		b.WriteString("\t\theader_up X-Forwarded-For {client_ip}\n")
		if len(s.ProxyHeaders) > 0 {
			keys := make([]string, 0, len(s.ProxyHeaders))
			for k := range s.ProxyHeaders {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				hk := strings.TrimSpace(k)
				hv := strings.TrimSpace(s.ProxyHeaders[k])
				if hk == "" || hv == "" {
					continue
				}
				if !headerNameRe.MatchString(hk) || strings.ContainsAny(hv, "\r\n\x00{}") {
					return fmt.Errorf("自定义请求头 %q 包含非法字符", hk)
				}
				switch strings.ToLower(hk) {
				case "host", "connection", "upgrade", "transfer-encoding", "content-length", "x-real-ip", "x-forwarded-for":
					return fmt.Errorf("禁止覆盖受保护的请求头：%s", hk)
				}
				fmt.Fprintf(b, "\t\theader_up %s %q\n", hk, hv)
			}
		}
		needTransport := s.ProxyInsecureSkipVerify || s.ProxyReadTimeoutSec > 0 || s.ProxyWriteTimeoutSec > 0
		if needTransport {
			b.WriteString("\t\ttransport http {\n")
			if s.ProxyInsecureSkipVerify {
				b.WriteString("\t\t\ttls_insecure_skip_verify\n")
			}
			if s.ProxyReadTimeoutSec > 0 {
				fmt.Fprintf(b, "\t\t\tread_timeout %ds\n", s.ProxyReadTimeoutSec)
			}
			if s.ProxyWriteTimeoutSec > 0 {
				fmt.Fprintf(b, "\t\t\twrite_timeout %ds\n", s.ProxyWriteTimeoutSec)
			}
			b.WriteString("\t\t}\n")
		}
		b.WriteString("\t}\n")

	default:
		return fmt.Errorf("不支持的建站模式：%q", s.Mode)
	}

	b.WriteString("}\n")
	return nil
}

func writeRewriteLines(b *strings.Builder, templateID, custom string) error {
	if templateID == RewriteCustom {
		for _, line := range strings.Split(custom, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if strings.ContainsAny(trimmed, "{}\r\x00;") {
				return errors.New("自定义伪静态规则不允许包含 { } ; 或控制字符")
			}
			fields := strings.Fields(trimmed)
			if len(fields) == 0 {
				continue
			}
			dir := strings.ToLower(fields[0])
			switch dir {
			case "try_files", "rewrite", "redir", "uri":
				// 仅放行安全路由/重写指令，严禁注入 root / tls / auto_https / reverse_proxy / import / exec 等指令。
			default:
				return fmt.Errorf("自定义伪静态规则不支持指令 %q（仅允许 try_files / rewrite / redir / uri）", fields[0])
			}
			fmt.Fprintf(b, "\t%s\n", trimmed)
		}
		return nil
	}
	if tpl, ok := FindRewriteTemplate(templateID); ok && tpl.Snippet != "" {
		for _, line := range strings.Split(tpl.Snippet, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			fmt.Fprintf(b, "\t%s\n", trimmed)
		}
	}
	return nil
}
