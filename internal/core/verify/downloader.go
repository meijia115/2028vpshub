package verify

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/config"
)

const maxManifestSizeBytes = 8 * 1024 * 1024 // 8 MiB 安全上限
const maxPackageSizeBytes = 512 * 1024 * 1024 // 512 MiB 单包流式下载上限

// SourceError 当选定下载源拉取失败时返回，明确标出失败源与备选源名称。
// 本下载器绝不静默切源，上层必须向用户展示此原因并等待确认后才可显式重试另一源。
type SourceError struct {
	Source            string `json:"source"`
	URL               string `json:"url"`
	StatusCode        int    `json:"status_code,omitempty"`
	Reason            string `json:"reason"`
	SuggestedFallback string `json:"suggested_fallback"`
}

func (e *SourceError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("下载源 [%s] 请求失败（HTTP %d）：%s（地址：%s；如需改用 %s 源，请先确认后再重试）",
			e.Source, e.StatusCode, e.Reason, e.URL, e.SuggestedFallback)
	}
	return fmt.Sprintf("下载源 [%s] 请求失败：%s（地址：%s；如需改用 %s 源，请先确认后再重试）",
		e.Source, e.Reason, e.URL, e.SuggestedFallback)
}

// Downloader 严格按调用方指定源拉取清单/签名/软件包并执行强校验。
type Downloader struct {
	HTTPClient        *http.Client
	PublicKey         ed25519.PublicKey
	AlwaysdataBaseURL string
	GitHubBaseURL     string
	// GitHubDepsTag / GitHubPanelTag 仅在从 GitHub 下载清单与签名时使用。
	GitHubDepsTag  string
	GitHubPanelTag string
}

// NewDownloader 创建带默认安全超时的下载器。
func NewDownloader(pub ed25519.PublicKey) *Downloader {
	return &Downloader{
		HTTPClient:        newHardenedHTTPClient(60 * time.Second),
		PublicKey:         pub,
		AlwaysdataBaseURL: config.DefaultAlwaysdataBaseURL,
		GitHubBaseURL:     config.DefaultGitHubBaseURL,
		GitHubDepsTag:     "deps-latest",
		GitHubPanelTag:    "latest",
	}
}

func newHardenedHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("重定向次数过多（超过 10 次）")
			}
			if len(via) > 0 && strings.EqualFold(via[0].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return fmt.Errorf("安全策略拦截：禁止从 HTTPS 降级重定向至 %s", req.URL.Scheme)
			}
			return nil
		},
	}
}

func (d *Downloader) client() *http.Client {
	if d.HTTPClient != nil {
		return d.HTTPClient
	}
	return newHardenedHTTPClient(60 * time.Second)
}

func (d *Downloader) resolveURL(source, alwaysdataPath, githubPath string) (string, string, error) {
	src, err := config.ValidatePreferredSource(source)
	if err != nil {
		return "", "", err
	}
	if src == config.SourceAlwaysdata {
		base := d.AlwaysdataBaseURL
		if strings.TrimSpace(base) == "" {
			base = config.DefaultAlwaysdataBaseURL
		}
		return src, JoinSourceURL(base, alwaysdataPath), nil
	}
	base := d.GitHubBaseURL
	if strings.TrimSpace(base) == "" {
		base = config.DefaultGitHubBaseURL
	}
	return src, JoinSourceURL(base, githubPath), nil
}

func (d *Downloader) manifestPaths(kind, source string) (jsonPath, sigPath string, err error) {
	src, err := config.ValidatePreferredSource(source)
	if err != nil {
		return "", "", err
	}
	switch kind {
	case "deps":
		if src == config.SourceAlwaysdata {
			return "deps/deps-manifest.json", "deps/deps-manifest.sig", nil
		}
		tag := d.GitHubDepsTag
		if strings.TrimSpace(tag) == "" {
			tag = "deps-latest"
		}
		return "releases/download/" + tag + "/deps-manifest.json",
			"releases/download/" + tag + "/deps-manifest.sig", nil
	case "panel":
		if src == config.SourceAlwaysdata {
			return "panel/panel-manifest.json", "panel/panel-manifest.sig", nil
		}
		tag := d.GitHubPanelTag
		if strings.TrimSpace(tag) == "" || tag == "latest" {
			return "releases/latest/download/panel-manifest.json",
				"releases/latest/download/panel-manifest.sig", nil
		}
		return "releases/download/" + tag + "/panel-manifest.json",
			"releases/download/" + tag + "/panel-manifest.sig", nil
	default:
		return "", "", fmt.Errorf("未知清单类型: %q", kind)
	}
}

func (d *Downloader) fetchBytes(ctx context.Context, source, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, &SourceError{
			Source:            source,
			URL:               url,
			Reason:            err.Error(),
			SuggestedFallback: AlternateSource(source),
		}
	}
	req.Header.Set("User-Agent", "vpshub/1.0")

	resp, err := d.client().Do(req)
	if err != nil {
		return nil, &SourceError{
			Source:            source,
			URL:               url,
			Reason:            err.Error(),
			SuggestedFallback: AlternateSource(source),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &SourceError{
			Source:            source,
			URL:               url,
			StatusCode:        resp.StatusCode,
			Reason:            resp.Status,
			SuggestedFallback: AlternateSource(source),
		}
	}

	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, &SourceError{
			Source:            source,
			URL:               url,
			Reason:            "读取响应失败: " + err.Error(),
			SuggestedFallback: AlternateSource(source),
		}
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("清单文件超过安全大小上限 (%d 字节): %s", maxBytes, url)
	}
	return data, nil
}

// FetchListFile 按指定源拉取 lists/ 目录下的文本清单或校验文件（如 dae-cdn-ips.md、lists-sha256.txt）。
// 严格只请求指定源，失败时返回 *SourceError 供上层弹窗征求用户同意，绝不静默切源。
func (d *Downloader) FetchListFile(ctx context.Context, source, filename string) ([]byte, error) {
	name := strings.TrimSpace(filename)
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return nil, fmt.Errorf("非法的清单文件名: %q", filename)
	}
	src, url, err := d.resolveURL(source, "lists/"+name, "raw/main/lists/"+name)
	if err != nil {
		return nil, err
	}
	return d.fetchBytes(ctx, src, url, maxManifestSizeBytes)
}

// FetchAndVerifyDepsManifest 按指定源拉取并验签 deps-manifest.json（绝不静默切源）。
func (d *Downloader) FetchAndVerifyDepsManifest(ctx context.Context, source string) (*DepsManifest, []byte, error) {
	raw, err := d.fetchAndVerifyManifestRaw(ctx, "deps", source)
	if err != nil {
		return nil, nil, err
	}
	manifest, err := ParseDepsManifest(raw)
	if err != nil {
		return nil, nil, err
	}
	return manifest, raw, nil
}

// FetchAndVerifyPanelManifest 按指定源拉取并验签 panel-manifest.json（绝不静默切源）。
func (d *Downloader) FetchAndVerifyPanelManifest(ctx context.Context, source string) (*PanelManifest, []byte, error) {
	raw, err := d.fetchAndVerifyManifestRaw(ctx, "panel", source)
	if err != nil {
		return nil, nil, err
	}
	manifest, err := ParsePanelManifest(raw)
	if err != nil {
		return nil, nil, err
	}
	return manifest, raw, nil
}

func (d *Downloader) fetchAndVerifyManifestRaw(ctx context.Context, kind, source string) ([]byte, error) {
	if len(d.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("下载器未配置有效的 Ed25519 公钥")
	}
	jsonRel, sigRel, err := d.manifestPaths(kind, source)
	if err != nil {
		return nil, err
	}
	src, jsonURL, err := d.resolveURL(source, jsonRel, jsonRel)
	if err != nil {
		return nil, err
	}
	_, sigURL, err := d.resolveURL(src, sigRel, sigRel)
	if err != nil {
		return nil, err
	}

	rawJSON, err := d.fetchBytes(ctx, src, jsonURL, maxManifestSizeBytes)
	if err != nil {
		return nil, err
	}
	rawSig, err := d.fetchBytes(ctx, src, sigURL, 4096)
	if err != nil {
		return nil, err
	}
	if err := VerifyBytesBase64Sig(d.PublicKey, rawJSON, rawSig); err != nil {
		return nil, fmt.Errorf("来自源 [%s] 的清单签名校验失败: %w", src, err)
	}
	return rawJSON, nil
}

// DownloadAndVerifyFile 按指定源流式下载文件至临时文件，边下边算 SHA-256，校验通过后原子落盘。
// 失败时立即返回错误并清理临时文件，绝不静默切源。
func (d *Downloader) DownloadAndVerifyFile(
	ctx context.Context,
	source string,
	alwaysdataPath string,
	githubPath string,
	expectedSHA256 string,
	expectedSize int64,
	destPath string,
) (string, error) {
	expected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(expected) != 64 {
		return "", fmt.Errorf("预期 SHA-256 摘要不合法: %q", expectedSHA256)
	}
	src, url, err := d.resolveURL(source, alwaysdataPath, githubPath)
	if err != nil {
		return "", err
	}

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建下载目录 %s 失败: %w", dir, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", &SourceError{
			Source:            src,
			URL:               url,
			Reason:            err.Error(),
			SuggestedFallback: AlternateSource(src),
		}
	}
	req.Header.Set("User-Agent", "vpshub/1.0")

	resp, err := d.client().Do(req)
	if err != nil {
		return "", &SourceError{
			Source:            src,
			URL:               url,
			Reason:            err.Error(),
			SuggestedFallback: AlternateSource(src),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", &SourceError{
			Source:            src,
			URL:               url,
			StatusCode:        resp.StatusCode,
			Reason:            resp.Status,
			SuggestedFallback: AlternateSource(src),
		}
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(destPath)+".*.download")
	if err != nil {
		return "", fmt.Errorf("创建临时下载文件失败: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	maxRead := expectedSize
	if maxRead <= 0 {
		maxRead = maxPackageSizeBytes
	}
	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxRead+1))
	if err != nil {
		_ = tmp.Close()
		return "", &SourceError{
			Source:            src,
			URL:               url,
			Reason:            "下载流中断: " + err.Error(),
			SuggestedFallback: AlternateSource(src),
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("刷盘下载文件失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("关闭下载文件失败: %w", err)
	}

	if written > maxRead {
		return "", fmt.Errorf("下载文件体积超过安全上限 %d 字节（来源 %s）", maxRead, src)
	}
	if expectedSize > 0 && written != expectedSize {
		return "", fmt.Errorf("文件大小校验失败（来源 %s）：预期 %d 字节，实际 %d 字节", src, expectedSize, written)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return "", fmt.Errorf("文件 SHA-256 校验失败（来源 %s）：预期 %s，实际 %s", src, expected, actual)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		return "", fmt.Errorf("原子落盘下载文件失败: %w", err)
	}
	success = true
	return actual, nil
}
