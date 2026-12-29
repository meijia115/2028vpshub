package keepalive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultTwoCaptchaBaseURL 默认使用 2Captcha 官方接口（测试可注入 Mock 服务地址）。
	DefaultTwoCaptchaBaseURL = "https://2captcha.com"
	defaultCaptchaTimeout    = 120 * time.Second
	defaultPollInterval      = 5 * time.Second
)

// TwoCaptchaClient 封装 2Captcha API（统一携带 json=1 参数）。
type TwoCaptchaClient struct {
	BaseURL      string
	APIKey       string
	HTTPClient   *http.Client
	PollInterval time.Duration
	InitialWait  time.Duration
}

// NewTwoCaptchaClient 创建 2Captcha 客户端实例。
func NewTwoCaptchaClient(baseURL, apiKey string) *TwoCaptchaClient {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultTwoCaptchaBaseURL
	}
	return &TwoCaptchaClient{
		BaseURL:      base,
		APIKey:       strings.TrimSpace(apiKey),
		HTTPClient:   &http.Client{Timeout: 25 * time.Second},
		PollInterval: defaultPollInterval,
		InitialWait:  defaultPollInterval,
	}
}

type twoCaptchaResp struct {
	Status  int    `json:"status"`
	Request string `json:"request"`
}

func (c *TwoCaptchaClient) baseURL() string {
	base := strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	if base == "" {
		return DefaultTwoCaptchaBaseURL
	}
	return base
}

func (c *TwoCaptchaClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 25 * time.Second}
}

func (c *TwoCaptchaClient) pollInterval() time.Duration {
	if c.PollInterval > 0 {
		return c.PollInterval
	}
	return defaultPollInterval
}

func (c *TwoCaptchaClient) initialWait() time.Duration {
	if c.InitialWait > 0 {
		return c.InitialWait
	}
	return c.pollInterval()
}

// GetBalance 查询 2Captcha 账户余额（同时用于可用性测试）。
func (c *TwoCaptchaClient) GetBalance(ctx context.Context) (float64, error) {
	if strings.TrimSpace(c.APIKey) == "" {
		return 0, errors.New("尚未配置 2Captcha API Key")
	}
	q := url.Values{}
	q.Set("key", c.APIKey)
	q.Set("action", "getbalance")
	q.Set("json", "1")
	endpoint := c.baseURL() + "/res.php?" + q.Encode()

	resp, err := c.doGetJSON(ctx, endpoint)
	if err != nil {
		return 0, err
	}
	if resp.Status != 1 {
		return 0, translateTwoCaptchaError(resp.Request)
	}
	bal, err := strconv.ParseFloat(strings.TrimSpace(resp.Request), 64)
	if err != nil {
		return 0, fmt.Errorf("解析 2Captcha 余额失败：%q", resp.Request)
	}
	return bal, nil
}

// SolveImage 提交 Base64 图片验证码并轮询返回识别文本。
func (c *TwoCaptchaClient) SolveImage(ctx context.Context, imageBase64 string) (string, error) {
	if strings.TrimSpace(c.APIKey) == "" {
		return "", errors.New("尚未配置 2Captcha API Key，无法识别图片验证码")
	}
	cleanB64 := strings.TrimSpace(imageBase64)
	if idx := strings.Index(cleanB64, ","); idx >= 0 && strings.Contains(cleanB64[:idx], "base64") {
		cleanB64 = cleanB64[idx+1:]
	}
	if cleanB64 == "" {
		return "", errors.New("图片验证码数据为空")
	}
	form := url.Values{}
	form.Set("key", c.APIKey)
	form.Set("method", "base64")
	form.Set("body", cleanB64)
	form.Set("json", "1")
	return c.submitAndPoll(ctx, form)
}

// SolveRecaptchaV2 提交 Google reCAPTCHA v2 并轮询返回 g-recaptcha-response token。
func (c *TwoCaptchaClient) SolveRecaptchaV2(ctx context.Context, siteKey, pageURL string) (string, error) {
	if strings.TrimSpace(c.APIKey) == "" {
		return "", errors.New("尚未配置 2Captcha API Key，无法求解 reCAPTCHA")
	}
	if strings.TrimSpace(siteKey) == "" || strings.TrimSpace(pageURL) == "" {
		return "", errors.New("reCAPTCHA 缺少 sitekey 或 pageurl")
	}
	form := url.Values{}
	form.Set("key", c.APIKey)
	form.Set("method", "userrecaptcha")
	form.Set("googlekey", strings.TrimSpace(siteKey))
	form.Set("pageurl", strings.TrimSpace(pageURL))
	form.Set("json", "1")
	return c.submitAndPoll(ctx, form)
}

// SolveTurnstile 提交 Cloudflare Turnstile 并轮询返回 token。
func (c *TwoCaptchaClient) SolveTurnstile(ctx context.Context, siteKey, pageURL string) (string, error) {
	if strings.TrimSpace(c.APIKey) == "" {
		return "", errors.New("尚未配置 2Captcha API Key，无法求解 Turnstile")
	}
	if strings.TrimSpace(siteKey) == "" || strings.TrimSpace(pageURL) == "" {
		return "", errors.New("Turnstile 缺少 sitekey 或 pageurl")
	}
	form := url.Values{}
	form.Set("key", c.APIKey)
	form.Set("method", "turnstile")
	form.Set("sitekey", strings.TrimSpace(siteKey))
	form.Set("pageurl", strings.TrimSpace(pageURL))
	form.Set("json", "1")
	return c.submitAndPoll(ctx, form)
}

func (c *TwoCaptchaClient) submitAndPoll(ctx context.Context, form url.Values) (string, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultCaptchaTimeout)
		defer cancel()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+"/in.php", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	subResp, err := c.doHTTPJSON(req)
	if err != nil {
		return "", fmt.Errorf("提交 2Captcha 任务失败: %w", err)
	}
	if subResp.Status != 1 {
		return "", translateTwoCaptchaError(subResp.Request)
	}
	taskID := strings.TrimSpace(subResp.Request)
	if taskID == "" {
		return "", errors.New("2Captcha 未返回任务 ID")
	}

	wait := c.initialWait()
	for {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", fmt.Errorf("等待 2Captcha 结果超时: %w", ctx.Err())
		case <-timer.C:
		}
		wait = c.pollInterval()

		q := url.Values{}
		q.Set("key", c.APIKey)
		q.Set("action", "get")
		q.Set("id", taskID)
		q.Set("json", "1")
		resResp, err := c.doGetJSON(ctx, c.baseURL()+"/res.php?"+q.Encode())
		if err != nil {
			return "", fmt.Errorf("查询 2Captcha 结果失败: %w", err)
		}
		if resResp.Status == 1 {
			token := strings.TrimSpace(resResp.Request)
			if token == "" {
				return "", errors.New("2Captcha 返回空结果")
			}
			return token, nil
		}
		if strings.EqualFold(strings.TrimSpace(resResp.Request), "CAPCHA_NOT_READY") {
			continue
		}
		return "", translateTwoCaptchaError(resResp.Request)
	}
}

func (c *TwoCaptchaClient) doGetJSON(ctx context.Context, endpoint string) (twoCaptchaResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return twoCaptchaResp{}, err
	}
	return c.doHTTPJSON(req)
}

func (c *TwoCaptchaClient) sanitizeErr(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		safeURL := ue.URL
		if parsed, perr := url.Parse(ue.URL); perr == nil {
			parsed.RawQuery = ""
			parsed.Fragment = ""
			safeURL = parsed.String()
		} else {
			safeURL = c.baseURL()
		}
		errMsg := ue.Err.Error()
		if k := strings.TrimSpace(c.APIKey); k != "" {
			errMsg = strings.ReplaceAll(errMsg, k, "******")
		}
		return fmt.Errorf("%s %s: %s", ue.Op, safeURL, errMsg)
	}
	msg := err.Error()
	if k := strings.TrimSpace(c.APIKey); k != "" {
		msg = strings.ReplaceAll(msg, k, "******")
	}
	return errors.New(msg)
}

func (c *TwoCaptchaClient) doHTTPJSON(req *http.Request) (twoCaptchaResp, error) {
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return twoCaptchaResp{}, c.sanitizeErr(err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return twoCaptchaResp{}, c.sanitizeErr(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return twoCaptchaResp{}, fmt.Errorf("2Captcha HTTP 状态异常：%d", resp.StatusCode)
	}
	var out twoCaptchaResp
	if err := json.Unmarshal(raw, &out); err != nil {
		return twoCaptchaResp{}, fmt.Errorf("2Captcha 返回非 JSON 响应（已确保携带 json=1）: %w", err)
	}
	return out, nil
}

func translateTwoCaptchaError(code string) error {
	c := strings.TrimSpace(code)
	switch c {
	case "ERROR_WRONG_USER_KEY", "ERROR_KEY_DOES_NOT_EXIST":
		return errors.New("2Captcha API Key 无效或不存在")
	case "ERROR_ZERO_BALANCE":
		return errors.New("2Captcha 账户余额不足")
	case "ERROR_NO_SLOT_AVAILABLE":
		return errors.New("2Captcha 当前打码队列繁忙，请稍后重试")
	case "ERROR_CAPTCHA_UNSOLVABLE":
		return errors.New("2Captcha 无法识别该验证码")
	case "ERROR_BAD_PARAMETERS", "ERROR_WRONG_GOOGLEKEY":
		return fmt.Errorf("2Captcha 请求参数错误：%s", c)
	default:
		if c == "" {
			c = "UNKNOWN_ERROR"
		}
		return fmt.Errorf("2Captcha 接口返回错误：%s", c)
	}
}
