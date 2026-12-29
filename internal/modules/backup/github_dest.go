package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const defaultGitHubAPIBase = "https://api.github.com"

// GitHubClient 封装 GitHub 私有仓库 Releases 备份、清理旧包与 BACKUP_LOG.md 增量追加。
type GitHubClient struct {
	APIBase    string // 默认 https://api.github.com（测试可指向 httptest.Server）
	HTTPClient *http.Client
}

func (c *GitHubClient) apiBase() string {
	b := strings.TrimRight(strings.TrimSpace(c.APIBase), "/")
	if b == "" {
		return defaultGitHubAPIBase
	}
	return b
}

func (c *GitHubClient) client() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (c *GitHubClient) newReq(ctx context.Context, method, fullURL, token string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "VPSHub-Backup/1.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

// GitHubTestResult 描述 GitHub 私有仓库连通性检测结果。
type GitHubTestResult struct {
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	DefaultBranch string `json:"default_branch"`
	CanPush       bool   `json:"can_push"`
	Empty         bool   `json:"empty"`
	Warning       string `json:"warning,omitempty"`
}

// TestConnection 验证仓库存在、私有性、空仓库状态及 Token 写权限。
func (c *GitHubClient) TestConnection(ctx context.Context, cfg GitHubConfig) (GitHubTestResult, error) {
	if cfg.Owner == "" || cfg.Repo == "" || cfg.Token == "" {
		return GitHubTestResult{}, errors.New("请完整填写 GitHub Owner、仓库名与 Token")
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s", c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo))
	req, err := c.newReq(ctx, http.MethodGet, endpoint, cfg.Token, nil)
	if err != nil {
		return GitHubTestResult{}, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return GitHubTestResult{}, fmt.Errorf("连接 GitHub API 失败: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return GitHubTestResult{}, fmt.Errorf("GitHub API 返回 HTTP %d：%s", resp.StatusCode, extractGHError(body))
	}

	var repo struct {
		FullName      string `json:"full_name"`
		Private       bool   `json:"private"`
		DefaultBranch string `json:"default_branch"`
		Size          int64  `json:"size"`
		Permissions   struct {
			Push bool `json:"push"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(body, &repo); err != nil {
		return GitHubTestResult{}, err
	}
	res := GitHubTestResult{
		FullName:      repo.FullName,
		Private:       repo.Private,
		DefaultBranch: repo.DefaultBranch,
		CanPush:       repo.Permissions.Push,
	}
	var warnings []string
	if !repo.Private {
		warnings = append(warnings, "注意：当前仓库为公开仓库！虽然备份包已做 AES-256 加密，但强烈建议切换为私有（Private）仓库。")
	}
	empty, emptyCheckErr := c.isRepoEmpty(ctx, cfg, repo.Size)
	if emptyCheckErr == nil && empty {
		res.Empty = true
		warnings = append(warnings, "提示：当前仓库为空仓库（尚无分支或提交）。首次执行备份时面板会自动初始化 BACKUP_LOG.md 创建默认分支，再上传 Release 备份包。")
	}
	if len(warnings) > 0 {
		res.Warning = strings.Join(warnings, " ")
	}
	if !repo.Permissions.Push {
		return res, errors.New("当前 Token 缺少仓库写入权限（需要 repo / Contents + Releases 写权限）")
	}
	return res, nil
}

// isRepoEmpty 检测 GitHub 仓库是否尚无任何分支/提交（空仓库无法直接创建 Release）。
func (c *GitHubClient) isRepoEmpty(ctx context.Context, cfg GitHubConfig, repoSize int64) (bool, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/branches?per_page=1",
		c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo))
	req, err := c.newReq(ctx, http.MethodGet, endpoint, cfg.Token, nil)
	if err != nil {
		return repoSize == 0, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return repoSize == 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return repoSize == 0, fmt.Errorf("检查仓库分支失败 (HTTP %d)", resp.StatusCode)
	}
	var branches []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &branches); err != nil {
		return repoSize == 0, err
	}
	return len(branches) == 0, nil
}

// ensureRepoInitialized 若仓库为空，先通过 Contents API 初始化日志文件以创建首个提交与默认分支。
func (c *GitHubClient) ensureRepoInitialized(ctx context.Context, cfg GitHubConfig) (bool, error) {
	empty, err := c.isRepoEmpty(ctx, cfg, -1)
	if err != nil || !empty {
		return false, nil
	}
	logPath := strings.TrimPrefix(strings.TrimSpace(cfg.LogPath), "/")
	if logPath == "" {
		logPath = DefaultLogFile
	}
	parts := strings.Split(logPath, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	endpoint := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), strings.Join(parts, "/"))

	const initContent = "# VPS Hub 加密备份日志\n\n| 时间 | 版本 / 文件 | 备份模块 | 大小 | SHA-256 | 状态 |\n| --- | --- | --- | --- | --- | --- |\n"
	payload := map[string]any{
		"message": "chore(backup): initialize repository with backup log",
		"content": base64.StdEncoding.EncodeToString([]byte(initContent)),
	}
	if cfg.Branch != "" {
		payload["branch"] = cfg.Branch
	}
	putBytes, _ := json.Marshal(payload)
	req, err := c.newReq(ctx, http.MethodPut, endpoint, cfg.Token, bytes.NewReader(putBytes))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return false, fmt.Errorf("初始化空仓库 %s 失败: %w", logPath, err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return false, fmt.Errorf("初始化空仓库 %s 失败 (HTTP %d)：%s", logPath, resp.StatusCode, extractGHError(body))
	}
	return true, nil
}

type ghRelease struct {
	ID        int64     `json:"id"`
	TagName   string    `json:"tag_name"`
	Name      string    `json:"name"`
	UploadURL string    `json:"upload_url"`
	CreatedAt string    `json:"created_at"`
	Assets    []ghAsset `json:"assets"`
}

type ghAsset struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	URL                string `json:"url"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// UploadBackup 创建 GitHub Release、流式上传加密包、增量追加 BACKUP_LOG.md 并按保留份数清理旧 Release。
func (c *GitHubClient) UploadBackup(ctx context.Context, cfg GitHubConfig, localPath, shaHex string, sizeBytes int64, modules []string, keepCount int) (tag string, pruned int, err error) {
	if cfg.Owner == "" || cfg.Repo == "" || cfg.Token == "" {
		return "", 0, errors.New("GitHub 目的地配置不完整")
	}
	// 空仓库无法直接创建 Release/Tag，先提交初始 BACKUP_LOG.md 创建默认分支
	if _, initErr := c.ensureRepoInitialized(ctx, cfg); initErr != nil {
		return "", 0, initErr
	}
	now := time.Now().UTC()
	f, err := os.Open(localPath)
	if err != nil {
		return "", 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return "", 0, err
	}
	if fi.Size() > 2*1024*1024*1024 {
		_ = f.Close()
		return "", 0, errors.New("备份包超过 GitHub Releases 单文件 2 GiB 上限，请改用 FTPS 或减少备份模块")
	}
	_ = f.Close()

	tag = "backup-" + now.Format("20060102-150405")
	assetName := filepath.Base(localPath)

	relBody := fmt.Sprintf("VPS Hub 自动加密备份\n- 时间：%s\n- 文件：%s\n- 大小：%s\n- 模块：%s\n- SHA-256：`%s`\n",
		now.Format("2006-01-02 15:04:05 UTC"), assetName, formatBytesHuman(sizeBytes), strings.Join(modules, ", "), shaHex)
	createPayload, _ := json.Marshal(map[string]any{
		"tag_name":   tag,
		"name":       "Backup " + now.Format("2006-01-02 15:04:05 UTC"),
		"body":       relBody,
		"draft":      false,
		"prerelease": false,
	})
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases", c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo))
	req, err := c.newReq(ctx, http.MethodPost, endpoint, cfg.Token, bytes.NewReader(createPayload))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("创建 GitHub Release 失败: %w", err)
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("创建 GitHub Release 失败 (HTTP %d)：%s", resp.StatusCode, extractGHError(respBody))
	}
	var rel ghRelease
	if err := json.Unmarshal(respBody, &rel); err != nil {
		return "", 0, err
	}

	uploadBase := rel.UploadURL
	if idx := strings.Index(uploadBase, "{"); idx >= 0 {
		uploadBase = uploadBase[:idx]
	}
	uploadURL := uploadBase + "?name=" + url.QueryEscape(assetName)

	assetFile, openErr := os.Open(localPath)
	if openErr != nil {
		c.deleteReleaseAndTag(ctx, cfg, rel.ID, tag)
		return tag, 0, openErr
	}
	defer assetFile.Close()
	assetInfo, statErr := assetFile.Stat()
	if statErr != nil {
		c.deleteReleaseAndTag(ctx, cfg, rel.ID, tag)
		return tag, 0, statErr
	}

	upReq, err := c.newReq(ctx, http.MethodPost, uploadURL, cfg.Token, assetFile)
	if err != nil {
		c.deleteReleaseAndTag(ctx, cfg, rel.ID, tag)
		return tag, 0, err
	}
	upReq.ContentLength = assetInfo.Size()
	upReq.Header.Set("Content-Type", "application/octet-stream")
	upResp, err := c.client().Do(upReq)
	if err != nil {
		c.deleteReleaseAndTag(ctx, cfg, rel.ID, tag)
		return tag, 0, fmt.Errorf("上传加密包至 GitHub Release 失败: %w", err)
	}
	upBody, _ := io.ReadAll(io.LimitReader(upResp.Body, 1<<20))
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated && upResp.StatusCode != http.StatusOK {
		c.deleteReleaseAndTag(ctx, cfg, rel.ID, tag)
		return tag, 0, fmt.Errorf("上传 GitHub Release 资产失败 (HTTP %d)：%s", upResp.StatusCode, extractGHError(upBody))
	}

	// 增量追加仓库 BACKUP_LOG.md
	logRow := formatBackupLogRow(now, tag, modules, sizeBytes, shaHex, "成功")
	if err := c.appendBackupLog(ctx, cfg, logRow); err != nil {
		return tag, 0, fmt.Errorf("加密包已上传，但追加 %s 失败: %w", cfg.LogPath, err)
	}

	// 按保留份数自动清理旧 Release + Tag
	if keepCount > 0 {
		pruned, _ = c.pruneOldReleases(ctx, cfg, keepCount)
	}
	return tag, pruned, nil
}

func (c *GitHubClient) appendBackupLog(ctx context.Context, cfg GitHubConfig, row string) error {
	logPath := strings.TrimPrefix(strings.TrimSpace(cfg.LogPath), "/")
	if logPath == "" {
		logPath = DefaultLogFile
	}
	parts := strings.Split(logPath, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	escapedPath := strings.Join(parts, "/")
	endpoint := fmt.Sprintf("%s/repos/%s/%s/contents/%s",
		c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), escapedPath)
	getURL := endpoint
	if cfg.Branch != "" {
		getURL += "?ref=" + url.QueryEscape(cfg.Branch)
	}

	var existingContent, existingSHA string
	req, err := c.newReq(ctx, http.MethodGet, getURL, cfg.Token, nil)
	if err != nil {
		return err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		var fileObj struct {
			SHA      string `json:"sha"`
			Size     int64  `json:"size"`
			Encoding string `json:"encoding"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal(body, &fileObj); err == nil {
			existingSHA = fileObj.SHA
			if fileObj.Size > 0 && (strings.EqualFold(fileObj.Encoding, "none") || strings.TrimSpace(fileObj.Content) == "") {
				return fmt.Errorf("%s 体积过大（%d B），GitHub Contents API 未返回正文，已中止覆盖以防清空历史日志", logPath, fileObj.Size)
			}
			clean := strings.ReplaceAll(fileObj.Content, "\n", "")
			if decoded, derr := base64.StdEncoding.DecodeString(clean); derr == nil {
				existingContent = string(decoded)
			}
		}
	} else if resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("读取 %s 失败 (HTTP %d)：%s", logPath, resp.StatusCode, extractGHError(body))
	}

	updated := appendLogRowText(existingContent, row)
	payload := map[string]any{
		"message": "chore(backup): append backup log " + time.Now().UTC().Format("2006-01-02 15:04:05 UTC"),
		"content": base64.StdEncoding.EncodeToString([]byte(updated)),
	}
	if existingSHA != "" {
		payload["sha"] = existingSHA
	}
	if cfg.Branch != "" {
		payload["branch"] = cfg.Branch
	}
	putBytes, _ := json.Marshal(payload)
	putReq, err := c.newReq(ctx, http.MethodPut, endpoint, cfg.Token, bytes.NewReader(putBytes))
	if err != nil {
		return err
	}
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := c.client().Do(putReq)
	if err != nil {
		return err
	}
	putBody, _ := io.ReadAll(io.LimitReader(putResp.Body, 1<<20))
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK && putResp.StatusCode != http.StatusCreated {
		return fmt.Errorf("写入 %s 失败 (HTTP %d)：%s", logPath, putResp.StatusCode, extractGHError(putBody))
	}
	return nil
}

func (c *GitHubClient) listReleases(ctx context.Context, cfg GitHubConfig) ([]ghRelease, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=100",
		c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo))
	req, err := c.newReq(ctx, http.MethodGet, endpoint, cfg.Token, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("获取 GitHub Releases 列表失败 (HTTP %d)：%s", resp.StatusCode, extractGHError(body))
	}
	var all []ghRelease
	if err := json.Unmarshal(body, &all); err != nil {
		return nil, err
	}
	var backups []ghRelease
	for _, r := range all {
		if strings.HasPrefix(r.TagName, "backup-") {
			backups = append(backups, r)
		}
	}
	sort.Slice(backups, func(i, j int) bool {
		return backups[i].TagName > backups[j].TagName
	})
	return backups, nil
}

// ListBackups 返回 GitHub 私有仓库中的所有加密备份包列表。
func (c *GitHubClient) ListBackups(ctx context.Context, cfg GitHubConfig) ([]BackupVersionItem, error) {
	rels, err := c.listReleases(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var items []BackupVersionItem
	for _, r := range rels {
		for _, a := range r.Assets {
			if strings.HasSuffix(a.Name, ArchiveSuffix) {
				items = append(items, BackupVersionItem{
					Source:      DestGitHub,
					ID:          fmt.Sprintf("%d", a.ID),
					Tag:         r.TagName,
					Name:        a.Name,
					SizeBytes:   a.Size,
					CreatedAt:   r.CreatedAt,
					DownloadURL: a.URL,
				})
			}
		}
	}
	return items, nil
}

// DownloadAsset 通过 Asset ID 或 API URL 下载私有仓库中的加密备份包。
func (c *GitHubClient) DownloadAsset(ctx context.Context, cfg GitHubConfig, assetID, dstPath string) error {
	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases/assets/%s",
		c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.PathEscape(strings.TrimSpace(assetID)))
	req, err := c.newReq(ctx, http.MethodGet, endpoint, cfg.Token, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := c.client().Do(req)
	if err != nil {
		return fmt.Errorf("下载 GitHub 备份资产失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("下载 GitHub 备份资产失败 (HTTP %d)：%s", resp.StatusCode, extractGHError(b))
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		_ = out.Close()
		_ = os.Remove(dstPath)
		return err
	}
	return out.Close()
}

func (c *GitHubClient) deleteReleaseAndTag(ctx context.Context, cfg GitHubConfig, relID int64, tag string) {
	if relID > 0 {
		delURL := fmt.Sprintf("%s/repos/%s/%s/releases/%d",
			c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), relID)
		if req, err := c.newReq(ctx, http.MethodDelete, delURL, cfg.Token, nil); err == nil {
			if resp, derr := c.client().Do(req); derr == nil {
				_ = resp.Body.Close()
			}
		}
	}
	if tag != "" {
		refURL := fmt.Sprintf("%s/repos/%s/%s/git/refs/tags/%s",
			c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.PathEscape(tag))
		if refReq, err := c.newReq(ctx, http.MethodDelete, refURL, cfg.Token, nil); err == nil {
			if resp, derr := c.client().Do(refReq); derr == nil {
				_ = resp.Body.Close()
			}
		}
	}
}

func (c *GitHubClient) pruneOldReleases(ctx context.Context, cfg GitHubConfig, keepCount int) (int, error) {
	rels, err := c.listReleases(ctx, cfg)
	if err != nil {
		return 0, err
	}
	// 仅把实际含有有效备份包资产的 Release 计入保留配额，避免空 Release 挤删正常历史备份。
	var valid []ghRelease
	for _, r := range rels {
		hasAsset := false
		for _, a := range r.Assets {
			if strings.HasSuffix(a.Name, ArchiveSuffix) {
				hasAsset = true
				break
			}
		}
		if hasAsset {
			valid = append(valid, r)
		}
	}
	if len(valid) <= keepCount {
		return 0, nil
	}
	pruned := 0
	for _, r := range valid[keepCount:] {
		delURL := fmt.Sprintf("%s/repos/%s/%s/releases/%d",
			c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), r.ID)
		req, err := c.newReq(ctx, http.MethodDelete, delURL, cfg.Token, nil)
		if err == nil {
			if resp, derr := c.client().Do(req); derr == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
					pruned++
				}
			}
		}
		refURL := fmt.Sprintf("%s/repos/%s/%s/git/refs/tags/%s",
			c.apiBase(), url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.PathEscape(r.TagName))
		if refReq, err := c.newReq(ctx, http.MethodDelete, refURL, cfg.Token, nil); err == nil {
			if resp, derr := c.client().Do(refReq); derr == nil {
				_ = resp.Body.Close()
			}
		}
	}
	return pruned, nil
}

func extractGHError(body []byte) string {
	var e struct {
		Message string            `json:"message"`
		Errors  []json.RawMessage `json:"errors"`
	}
	if json.Unmarshal(body, &e) == nil && (e.Message != "" || len(e.Errors) > 0) {
		msg := strings.TrimSpace(e.Message)
		var details []string
		for _, raw := range e.Errors {
			var asStr string
			if json.Unmarshal(raw, &asStr) == nil && strings.TrimSpace(asStr) != "" {
				details = append(details, strings.TrimSpace(asStr))
				continue
			}
			var obj struct {
				Resource string `json:"resource"`
				Field    string `json:"field"`
				Code     string `json:"code"`
				Message  string `json:"message"`
			}
			if json.Unmarshal(raw, &obj) == nil {
				parts := make([]string, 0, 3)
				if obj.Resource != "" {
					parts = append(parts, obj.Resource)
				}
				if obj.Field != "" {
					parts = append(parts, obj.Field)
				}
				label := strings.Join(parts, ".")
				val := strings.TrimSpace(obj.Message)
				if val == "" {
					val = strings.TrimSpace(obj.Code)
				}
				switch {
				case label != "" && val != "":
					details = append(details, label+": "+val)
				case val != "":
					details = append(details, val)
				case label != "":
					details = append(details, label)
				}
			}
		}
		if len(details) > 0 {
			if msg != "" {
				msg = msg + " [" + strings.Join(details, "; ") + "]"
			} else {
				msg = strings.Join(details, "; ")
			}
		}
		if len(msg) > 400 {
			msg = msg[:400] + "..."
		}
		return msg
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

func formatBytesHuman(n int64) string {
	const (
		KB = 1024.0
		MB = 1024.0 * KB
		GB = 1024.0 * MB
	)
	f := float64(n)
	switch {
	case f >= GB:
		return fmt.Sprintf("%.2f GiB", f/GB)
	case f >= MB:
		return fmt.Sprintf("%.2f MiB", f/MB)
	case f >= KB:
		return fmt.Sprintf("%.1f KiB", f/KB)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func formatBackupLogRow(t time.Time, version string, modules []string, sizeBytes int64, shaHex, status string) string {
	shortSHA := shaHex
	if len(shortSHA) > 16 {
		shortSHA = shortSHA[:16] + "..."
	}
	return fmt.Sprintf("| %s | `%s` | %s | %s | `%s` | %s |",
		t.Format("2006-01-02 15:04:05 UTC"), version, strings.Join(modules, ", "),
		formatBytesHuman(sizeBytes), shortSHA, status)
}

func appendLogRowText(existing, row string) string {
	const header = "# VPS Hub 加密备份日志\n\n| 时间 | 版本 / 文件 | 备份模块 | 大小 | SHA-256 | 状态 |\n| --- | --- | --- | --- | --- | --- |\n"
	cur := strings.TrimSpace(existing)
	if cur == "" {
		return header + row + "\n"
	}
	return cur + "\n" + row + "\n"
}
