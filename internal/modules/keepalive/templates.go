package keepalive

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	DefaultPluginsDir    = "/etc/vpshub/keepalive-templates"
	MaxTemplateFileBytes = 256 * 1024 // 256 KB 单文件上限，防止异常文件耗尽内存
	MaxTemplateSteps     = 40
	MaxStepSleepSec      = 60
)

var templateIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,47}$`)

// TemplateField 描述声明式模板在创建任务时需要的表单输入项。
type TemplateField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder,omitempty"`
	Secret      bool   `json:"secret,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Step 定义单个声明式保活步骤（纯数据描述，绝不允许任意 Shell/JS 代码注入执行）。
type Step struct {
	Action       string `json:"action"`                  // goto | wait | fill | click | solve_captcha | assert | scroll | sleep
	URL          string `json:"url,omitempty"`           // goto 使用
	Selector     string `json:"selector,omitempty"`      // wait/fill/click/assert/solve_captcha(image) 使用
	Value        string `json:"value,omitempty"`         // fill 使用，支持 {{username}} / {{password}} / {{email}} / {{site_url}}
	CaptchaType  string `json:"captcha_type,omitempty"`  // solve_captcha: image | recaptcha | turnstile
	SiteKey      string `json:"site_key,omitempty"`      // 可选：显式指定 reCAPTCHA/Turnstile sitekey
	TargetInput  string `json:"target_input,omitempty"`  // solve_captcha(image): 验证码填入的目标输入框选择器
	URLContains    string `json:"url_contains,omitempty"`     // assert/wait 使用
	NotURLContains string `json:"not_url_contains,omitempty"` // assert/wait 使用：落地 URL 不得包含（如 /login）
	TextContains   string `json:"text_contains,omitempty"`    // assert 使用
	NotText      string `json:"not_text,omitempty"`      // assert 使用
	TimeoutSec   int    `json:"timeout_sec,omitempty"`   // wait / solve_captcha 超时秒数
	Seconds      int    `json:"seconds,omitempty"`       // sleep 秒数（上限 60s）
	Optional     bool   `json:"optional,omitempty"`      // true 时该步失败仅记日志不中断整个任务
	Note         string `json:"note,omitempty"`          // 中文大白话说明
}

// Template 描述完整声明式保活模板（内置与插件共用同一结构）。
type Template struct {
	ID                  string          `json:"id"`
	Name                string          `json:"name"`
	Description         string          `json:"description"`
	Provider            string          `json:"provider"`
	Source              string          `json:"source"` // builtin | plugin | custom
	CheckURL            string          `json:"check_url"`
	StartURL            string          `json:"start_url"`
	RecommendedLocale   string          `json:"recommended_locale,omitempty"`
	RecommendedTimezone string          `json:"recommended_timezone,omitempty"`
	Fields              []TemplateField `json:"fields"`
	LoggedInAssert      Step            `json:"logged_in_assert"`
	BrowseSteps         []Step          `json:"browse_steps"`
	LoginSteps          []Step          `json:"login_steps"`
}

// PluginError 记录热插拔模板目录中某个文件加载失败的原因（单文件异常绝不拖垮面板）。
type PluginError struct {
	File  string `json:"file"`
	Error string `json:"error"`
}

// BuiltinTemplates 返回内置声明式模板清单（Alwaysdata、x10hosting 与完全自定义占位）。
func BuiltinTemplates() []Template {
	return []Template{
		{
			ID:                  "alwaysdata",
			Name:                "Alwaysdata 免费主机",
			Description:         "优先检测 admin.alwaysdata.com 是否仍在登录态；仅在过期时填写账号密码登录并轻度浏览控制台。",
			Provider:            "alwaysdata",
			Source:              "builtin",
			CheckURL:            "https://admin.alwaysdata.com/",
			StartURL:            "https://admin.alwaysdata.com/login/",
			RecommendedLocale:   "en-US",
			RecommendedTimezone: "Europe/Paris",
			Fields: []TemplateField{
				{Key: "username", Label: "登录邮箱", Placeholder: "you@example.com", Required: true},
				{Key: "password", Label: "登录密码", Placeholder: "留空保持原密码不变", Secret: true, Required: true},
			},
			LoggedInAssert: Step{
				Action:         "assert",
				Selector:       "a[href*='logout'], .menu-user, form[action*='logout']",
				NotURLContains: "/login",
				NotText:        "Sign in to Alwaysdata",
				Note:           "确认不在登录页且存在退出链接或用户菜单，判定为已登录",
			},
			BrowseSteps: []Step{
				{Action: "scroll", Note: "模拟人类向下轻度浏览仪表盘"},
				{Action: "sleep", Seconds: 3, Note: "短暂停留保活"},
				{Action: "goto", URL: "https://admin.alwaysdata.com/site/", Optional: true, Note: "顺带访问站点概览页"},
				{Action: "sleep", Seconds: 2, Optional: true, Note: "停留完成浏览"},
			},
			LoginSteps: []Step{
				{Action: "goto", URL: "https://admin.alwaysdata.com/login/", Note: "打开 Alwaysdata 登录页"},
				{Action: "wait", Selector: "input[name='login'], input[type='email']", TimeoutSec: 15, Note: "等待账号输入框出现"},
				{Action: "fill", Selector: "input[name='login'], input[type='email']", Value: "{{username}}", Note: "填写登录邮箱"},
				{Action: "fill", Selector: "input[name='password'], input[type='password']", Value: "{{password}}", Note: "填写登录密码"},
				{Action: "solve_captcha", CaptchaType: "turnstile", Optional: true, TimeoutSec: 90, Note: "若出现 Turnstile 验证则自动求解"},
				{Action: "click", Selector: "button[type='submit'], input[type='submit']", Note: "点击登录按钮"},
				{Action: "wait", Selector: "a[href*='logout'], .menu-user, form[action*='logout']", TimeoutSec: 25, Note: "等待进入控制台"},
				{Action: "assert", Selector: "a[href*='logout'], .menu-user, form[action*='logout']", NotURLContains: "/login", Note: "断言登录成功且不在登录页"},
				{Action: "scroll", Note: "登录后轻度浏览页面"},
			},
		},
		{
			ID:                  "x10hosting",
			Name:                "x10hosting 免费主机",
			Description:         "优先检测 x10hosting 面板登录态；过期时自动登录并按需调用 2Captcha 求解 reCAPTCHA / Turnstile。",
			Provider:            "x10hosting",
			Source:              "builtin",
			CheckURL:            "https://x10hosting.com/panel",
			StartURL:            "https://x10hosting.com/login",
			RecommendedLocale:   "en-US",
			RecommendedTimezone: "America/New_York",
			Fields: []TemplateField{
				{Key: "username", Label: "登录邮箱", Placeholder: "you@example.com", Required: true},
				{Key: "password", Label: "登录密码", Placeholder: "留空保持原密码不变", Secret: true, Required: true},
			},
			LoggedInAssert: Step{
				Action:         "assert",
				Selector:       "a[href*='logout'], a[href*='/logout'], button[aria-label*='logout' i], .services, a[href*='/panel/services']",
				URLContains:    "/panel",
				NotURLContains: "/login",
				NotText:        "Sign In",
				Note:           "确认位于 /panel 控制台、不在登录页且包含控制台特征元素",
			},
			BrowseSteps: []Step{
				{Action: "scroll", Note: "轻度浏览控制台页面"},
				{Action: "sleep", Seconds: 3, Note: "短暂停留保活"},
				{Action: "goto", URL: "https://x10hosting.com/panel/services", Optional: true, Note: "访问服务列表页"},
				{Action: "sleep", Seconds: 2, Optional: true, Note: "停留完成浏览"},
			},
			LoginSteps: []Step{
				{Action: "goto", URL: "https://x10hosting.com/login", Note: "打开 x10hosting 登录页"},
				{Action: "wait", Selector: "input[name='email'], input[type='email']", TimeoutSec: 15, Note: "等待邮箱输入框"},
				{Action: "fill", Selector: "input[name='email'], input[type='email']", Value: "{{username}}", Note: "填写登录邮箱"},
				{Action: "fill", Selector: "input[name='password'], input[type='password']", Value: "{{password}}", Note: "填写登录密码"},
				{Action: "solve_captcha", CaptchaType: "recaptcha", Optional: true, TimeoutSec: 120, Note: "若出现 reCAPTCHA 则自动求解"},
				{Action: "solve_captcha", CaptchaType: "turnstile", Optional: true, TimeoutSec: 120, Note: "若出现 Turnstile 则自动求解"},
				{Action: "click", Selector: "button[type='submit'], input[type='submit']", Note: "点击登录"},
				{Action: "wait", TimeoutSec: 25, URLContains: "/panel", Note: "等待跳转到面板"},
				{Action: "assert", Selector: "a[href*='logout'], a[href*='/logout'], button[aria-label*='logout' i], .services, a[href*='/panel/services']", URLContains: "/panel", NotURLContains: "/login", NotText: "Sign In", Note: "断言登录成功且包含控制台特征元素"},
				{Action: "scroll", Note: "登录后模拟轻度浏览"},
			},
		},
		{
			ID:                  "custom",
			Name:                "自定义保活任务",
			Description:         "适用于任意免费主机或网站后台，可视化编排 goto / wait / fill / click / solve_captcha / assert 步骤。",
			Provider:            "custom",
			Source:              "custom",
			CheckURL:            "",
			StartURL:            "",
			RecommendedLocale:   "en-US",
			RecommendedTimezone: "UTC",
			Fields: []TemplateField{
				{Key: "site_url", Label: "目标站点 / 登录页 URL", Placeholder: "https://example.com/login", Required: true},
				{Key: "username", Label: "账号 / 邮箱（可选）", Placeholder: "按步骤中的 {{username}} 替换"},
				{Key: "password", Label: "密码（可选）", Placeholder: "留空保持原密码不变", Secret: true},
			},
			LoggedInAssert: Step{},
			BrowseSteps: []Step{
				{Action: "scroll", Note: "轻度浏览页面"},
				{Action: "sleep", Seconds: 3, Note: "短暂停留保活"},
			},
			LoginSteps: []Step{
				{Action: "goto", URL: "{{site_url}}", Note: "打开目标页面"},
				{Action: "sleep", Seconds: 3, Note: "等待页面稳定"},
			},
		},
	}
}

// ValidateStep 校验单步声明式动作合法性，杜绝非法动作与危险 URL scheme。
func ValidateStep(s Step) error {
	act := strings.ToLower(strings.TrimSpace(s.Action))
	switch act {
	case "goto":
		if strings.TrimSpace(s.URL) == "" {
			return errors.New("goto 步骤缺少 url")
		}
		if err := validateSafeURLTemplate(s.URL); err != nil {
			return err
		}
	case "wait":
		if strings.TrimSpace(s.Selector) == "" && strings.TrimSpace(s.URLContains) == "" &&
			strings.TrimSpace(s.NotURLContains) == "" && strings.TrimSpace(s.TextContains) == "" {
			return errors.New("wait 步骤至少需要 selector、url_contains、not_url_contains 或 text_contains 之一")
		}
	case "fill":
		if strings.TrimSpace(s.Selector) == "" {
			return errors.New("fill 步骤缺少 selector")
		}
	case "click":
		if strings.TrimSpace(s.Selector) == "" {
			return errors.New("click 步骤缺少 selector")
		}
	case "solve_captcha":
		ct := strings.ToLower(strings.TrimSpace(s.CaptchaType))
		switch ct {
		case "image":
			if strings.TrimSpace(s.Selector) == "" || strings.TrimSpace(s.TargetInput) == "" {
				return errors.New("image 验证码步骤必须同时指定 selector（图片元素）和 target_input（输入框）")
			}
		case "recaptcha", "turnstile":
		default:
			return fmt.Errorf("不支持的验证码类型 %q（仅允许 image / recaptcha / turnstile）", s.CaptchaType)
		}
	case "assert":
		if strings.TrimSpace(s.Selector) == "" && strings.TrimSpace(s.URLContains) == "" &&
			strings.TrimSpace(s.NotURLContains) == "" && strings.TrimSpace(s.TextContains) == "" && strings.TrimSpace(s.NotText) == "" {
			return errors.New("assert 步骤至少需要一项断言条件")
		}
	case "scroll":
	case "sleep":
		if s.Seconds < 0 || s.Seconds > MaxStepSleepSec {
			return fmt.Errorf("sleep 秒数必须在 0–%d 之间", MaxStepSleepSec)
		}
	default:
		return fmt.Errorf("不支持的保活步骤动作 %q", s.Action)
	}
	return nil
}

// ValidateConcreteHTTPURL 严格校验实际发起跳转的目标 URL：仅允许公网 http/https，拦截内嵌凭据、本机回环、内网与云元数据地址。
func ValidateConcreteHTTPURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("目标 URL 不能为空")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return errors.New("URL 包含非法换行或空字节")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("URL 格式不正确：%q", raw)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("仅允许 http/https 协议 URL，拒绝 %q", u.Scheme)
	}
	if u.User != nil {
		return errors.New("目标 URL 禁止内嵌用户名或密码")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("URL 缺少主机名：%q", raw)
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return fmt.Errorf("安全策略拦截：保活任务禁止访问本机地址 %q", host)
	}
	if ip, ierr := netip.ParseAddr(host); ierr == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || host == "100.100.100.200" {
			return fmt.Errorf("安全策略拦截：保活任务禁止访问回环、内网或云元数据 IP %q", host)
		}
	}
	return nil
}

func validateSafeURLTemplate(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "{{site_url}}" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{{site_url}}/") {
		return ValidateConcreteHTTPURL("https://example.com" + strings.TrimPrefix(trimmed, "{{site_url}}"))
	}
	return ValidateConcreteHTTPURL(trimmed)
}

// ValidateSteps 校验步骤数组（限制数量防恶意超大 JSON）。
func ValidateSteps(steps []Step) error {
	if len(steps) > MaxTemplateSteps {
		return fmt.Errorf("步骤数量过多（上限 %d 步）", MaxTemplateSteps)
	}
	for i, s := range steps {
		if err := ValidateStep(s); err != nil {
			return fmt.Errorf("第 %d 步配置无效：%w", i+1, err)
		}
	}
	return nil
}

// ValidateTemplate 校验声明式插件模板合法性。
func ValidateTemplate(t *Template, builtinIDs map[string]bool) error {
	t.ID = strings.ToLower(strings.TrimSpace(t.ID))
	t.Name = strings.TrimSpace(t.Name)
	if !templateIDRe.MatchString(t.ID) {
		return fmt.Errorf("模板 id 不合法：%q（仅允许小写字母、数字、_、-，长度 2–48）", t.ID)
	}
	if builtinIDs[t.ID] {
		return fmt.Errorf("插件模板 id %q 不允许覆盖内置模板", t.ID)
	}
	if t.Name == "" {
		return errors.New("模板 name 不能为空")
	}
	if strings.TrimSpace(t.CheckURL) != "" {
		if err := validateSafeURLTemplate(t.CheckURL); err != nil {
			return fmt.Errorf("check_url 不合法: %w", err)
		}
	}
	if strings.TrimSpace(t.StartURL) != "" {
		if err := validateSafeURLTemplate(t.StartURL); err != nil {
			return fmt.Errorf("start_url 不合法: %w", err)
		}
	}
	if strings.TrimSpace(t.LoggedInAssert.Action) != "" {
		if err := ValidateStep(t.LoggedInAssert); err != nil {
			return fmt.Errorf("logged_in_assert 无效: %w", err)
		}
	}
	if err := ValidateSteps(t.BrowseSteps); err != nil {
		return fmt.Errorf("browse_steps 无效: %w", err)
	}
	if err := ValidateSteps(t.LoginSteps); err != nil {
		return fmt.Errorf("login_steps 无效: %w", err)
	}
	if len(t.LoginSteps) == 0 && len(t.BrowseSteps) == 0 {
		return errors.New("模板至少需要定义 login_steps 或 browse_steps")
	}
	t.Source = "plugin"
	if strings.TrimSpace(t.Provider) == "" {
		t.Provider = t.ID
	}
	return nil
}

// LoadTemplates 合并内置模板与 pluginsDir 下的热插拔 JSON 插件；单文件错误不拖垮整体加载。
func LoadTemplates(pluginsDir string) ([]Template, []PluginError) {
	builtins := BuiltinTemplates()
	builtinIDs := make(map[string]bool, len(builtins))
	out := make([]Template, 0, len(builtins))
	for _, tpl := range builtins {
		builtinIDs[tpl.ID] = true
		out = append(out, tpl)
	}

	dir := strings.TrimSpace(pluginsDir)
	if dir == "" {
		dir = DefaultPluginsDir
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		// 目录尚未创建属于正常情况，不视为错误
		return out, nil
	}

	var errs []PluginError
	seenPlugins := map[string]bool{}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		full := filepath.Join(dir, name)
		fi, err := os.Stat(full)
		if err != nil {
			errs = append(errs, PluginError{File: name, Error: "读取文件信息失败: " + err.Error()})
			continue
		}
		if fi.Size() > MaxTemplateFileBytes {
			errs = append(errs, PluginError{File: name, Error: fmt.Sprintf("文件超过大小上限（%d KB）", MaxTemplateFileBytes/1024)})
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			errs = append(errs, PluginError{File: name, Error: "读取文件失败: " + err.Error()})
			continue
		}
		var tpl Template
		if err := json.Unmarshal(raw, &tpl); err != nil {
			errs = append(errs, PluginError{File: name, Error: "JSON 解析失败: " + err.Error()})
			continue
		}
		if err := ValidateTemplate(&tpl, builtinIDs); err != nil {
			errs = append(errs, PluginError{File: name, Error: err.Error()})
			continue
		}
		if seenPlugins[tpl.ID] {
			errs = append(errs, PluginError{File: name, Error: fmt.Sprintf("重复的插件模板 id：%q", tpl.ID)})
			continue
		}
		seenPlugins[tpl.ID] = true
		out = append(out, tpl)
	}
	return out, errs
}

// FindTemplate 按 ID 在内置与插件列表中查找模板。
func FindTemplate(pluginsDir, id string) (Template, bool) {
	target := strings.ToLower(strings.TrimSpace(id))
	list, _ := LoadTemplates(pluginsDir)
	for _, tpl := range list {
		if tpl.ID == target {
			return tpl, true
		}
	}
	return Template{}, false
}
