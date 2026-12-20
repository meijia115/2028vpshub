package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// SiteRecord 表示一个由模块 3 管理的 Caddy 站点记录。
type SiteRecord struct {
	ID                      int64             `json:"id"`
	Domain                  string            `json:"domain"`
	Mode                    string            `json:"mode"` // static | php | proxy
	Enabled                 bool              `json:"enabled"`
	RootDir                 string            `json:"root_dir"`
	CertDomain              string            `json:"cert_domain"`
	CertPath                string            `json:"cert_path"`
	KeyPath                 string            `json:"key_path"`
	RewriteTemplate         string            `json:"rewrite_template"`
	RewriteCustom           string            `json:"rewrite_custom"`
	PHPUploadMB             int               `json:"php_upload_mb"`
	PHPTimeoutSec           int               `json:"php_timeout_sec"`
	ProxyTemplate           string            `json:"proxy_template"`
	ProxyUpstream           string            `json:"proxy_upstream"`
	ProxyInsecureSkipVerify bool              `json:"proxy_insecure_skip_verify"`
	ProxyFlushInterval      string            `json:"proxy_flush_interval"`
	ProxyReadTimeoutSec     int               `json:"proxy_read_timeout_sec"`
	ProxyWriteTimeoutSec    int               `json:"proxy_write_timeout_sec"`
	ProxyMaxBodyMB          int               `json:"proxy_max_body_mb"`
	ProxyHeaders            map[string]string `json:"proxy_headers"`
	IsPanel                 bool              `json:"is_panel"`
	Notes                   string            `json:"notes"`
	CreatedAt               string            `json:"created_at"`
	UpdatedAt               string            `json:"updated_at"`
}

// ListSites 按域名排序列出全部站点。
func (s *Store) ListSites(ctx context.Context) ([]SiteRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, domain, mode, enabled, root_dir, cert_domain, cert_path, key_path,
		       rewrite_template, rewrite_custom, php_upload_mb, php_timeout_sec,
		       proxy_template, proxy_upstream, proxy_insecure_skip_verify, proxy_flush_interval,
		       proxy_read_timeout_sec, proxy_write_timeout_sec, proxy_max_body_mb,
		       proxy_headers_json, is_panel, notes, created_at, updated_at
		FROM sites
		ORDER BY domain ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SiteRecord
	for rows.Next() {
		rec, err := scanSiteRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []SiteRecord{}
	}
	return out, nil
}

// GetSite 按 ID 查询单个站点。
func (s *Store) GetSite(ctx context.Context, id int64) (SiteRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, domain, mode, enabled, root_dir, cert_domain, cert_path, key_path,
		       rewrite_template, rewrite_custom, php_upload_mb, php_timeout_sec,
		       proxy_template, proxy_upstream, proxy_insecure_skip_verify, proxy_flush_interval,
		       proxy_read_timeout_sec, proxy_write_timeout_sec, proxy_max_body_mb,
		       proxy_headers_json, is_panel, notes, created_at, updated_at
		FROM sites WHERE id = ?
	`, id)
	rec, err := scanSiteRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SiteRecord{}, ErrNotFound
	}
	return rec, err
}

// GetSiteByDomain 按域名查询单个站点。
func (s *Store) GetSiteByDomain(ctx context.Context, domain string) (SiteRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, domain, mode, enabled, root_dir, cert_domain, cert_path, key_path,
		       rewrite_template, rewrite_custom, php_upload_mb, php_timeout_sec,
		       proxy_template, proxy_upstream, proxy_insecure_skip_verify, proxy_flush_interval,
		       proxy_read_timeout_sec, proxy_write_timeout_sec, proxy_max_body_mb,
		       proxy_headers_json, is_panel, notes, created_at, updated_at
		FROM sites WHERE LOWER(domain) = LOWER(?)
	`, strings.TrimSpace(domain))
	rec, err := scanSiteRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return SiteRecord{}, ErrNotFound
	}
	return rec, err
}

// SaveSite 新增或更新站点记录；当 IsPanel=true 时自动清除其他站点的 is_panel 标记。
func (s *Store) SaveSite(ctx context.Context, rec SiteRecord) (SiteRecord, error) {
	if rec.ProxyHeaders == nil {
		rec.ProxyHeaders = map[string]string{}
	}
	hdrBytes, err := json.Marshal(rec.ProxyHeaders)
	if err != nil {
		return SiteRecord{}, err
	}
	domain := strings.ToLower(strings.TrimSpace(rec.Domain))
	now := nowUTC()
	enabledInt := 0
	if rec.Enabled {
		enabledInt = 1
	}
	skipInt := 0
	if rec.ProxyInsecureSkipVerify {
		skipInt = 1
	}
	panelInt := 0
	if rec.IsPanel {
		panelInt = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SiteRecord{}, err
	}
	defer func() { _ = tx.Rollback() }()

	if rec.IsPanel {
		if _, err := tx.ExecContext(ctx, `UPDATE sites SET is_panel = 0 WHERE LOWER(domain) != LOWER(?)`, domain); err != nil {
			return SiteRecord{}, err
		}
	}

	if rec.ID > 0 {
		_, err = tx.ExecContext(ctx, `
			UPDATE sites SET
				mode = ?, enabled = ?, root_dir = ?, cert_domain = ?, cert_path = ?, key_path = ?,
				rewrite_template = ?, rewrite_custom = ?, php_upload_mb = ?, php_timeout_sec = ?,
				proxy_template = ?, proxy_upstream = ?, proxy_insecure_skip_verify = ?, proxy_flush_interval = ?,
				proxy_read_timeout_sec = ?, proxy_write_timeout_sec = ?, proxy_max_body_mb = ?,
				proxy_headers_json = ?, is_panel = ?, notes = ?, updated_at = ?
			WHERE id = ?
		`, rec.Mode, enabledInt, rec.RootDir, rec.CertDomain, rec.CertPath, rec.KeyPath,
			rec.RewriteTemplate, rec.RewriteCustom, rec.PHPUploadMB, rec.PHPTimeoutSec,
			rec.ProxyTemplate, rec.ProxyUpstream, skipInt, rec.ProxyFlushInterval,
			rec.ProxyReadTimeoutSec, rec.ProxyWriteTimeoutSec, rec.ProxyMaxBodyMB,
			string(hdrBytes), panelInt, rec.Notes, now, rec.ID)
	} else {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO sites (
				domain, mode, enabled, root_dir, cert_domain, cert_path, key_path,
				rewrite_template, rewrite_custom, php_upload_mb, php_timeout_sec,
				proxy_template, proxy_upstream, proxy_insecure_skip_verify, proxy_flush_interval,
				proxy_read_timeout_sec, proxy_write_timeout_sec, proxy_max_body_mb,
				proxy_headers_json, is_panel, notes, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, domain, rec.Mode, enabledInt, rec.RootDir, rec.CertDomain, rec.CertPath, rec.KeyPath,
			rec.RewriteTemplate, rec.RewriteCustom, rec.PHPUploadMB, rec.PHPTimeoutSec,
			rec.ProxyTemplate, rec.ProxyUpstream, skipInt, rec.ProxyFlushInterval,
			rec.ProxyReadTimeoutSec, rec.ProxyWriteTimeoutSec, rec.ProxyMaxBodyMB,
			string(hdrBytes), panelInt, rec.Notes, now, now)
	}
	if err != nil {
		return SiteRecord{}, err
	}
	if err := tx.Commit(); err != nil {
		return SiteRecord{}, err
	}
	return s.GetSiteByDomain(ctx, domain)
}

// DeleteSite 删除指定 ID 的站点记录。
func (s *Store) DeleteSite(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// CountSitesUsingCert 统计当前有多少站点正在引用指定证书域名。
func (s *Store) CountSitesUsingCert(ctx context.Context, certDomain string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM sites WHERE LOWER(cert_domain) = LOWER(?)
	`, strings.TrimSpace(certDomain)).Scan(&count)
	return count, err
}

func scanSiteRow(r rowScanner) (SiteRecord, error) {
	var rec SiteRecord
	var enabledInt, skipInt, panelInt int
	var hdrRaw string
	err := r.Scan(
		&rec.ID, &rec.Domain, &rec.Mode, &enabledInt, &rec.RootDir, &rec.CertDomain, &rec.CertPath, &rec.KeyPath,
		&rec.RewriteTemplate, &rec.RewriteCustom, &rec.PHPUploadMB, &rec.PHPTimeoutSec,
		&rec.ProxyTemplate, &rec.ProxyUpstream, &skipInt, &rec.ProxyFlushInterval,
		&rec.ProxyReadTimeoutSec, &rec.ProxyWriteTimeoutSec, &rec.ProxyMaxBodyMB,
		&hdrRaw, &panelInt, &rec.Notes, &rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return SiteRecord{}, err
	}
	rec.Enabled = enabledInt == 1
	rec.ProxyInsecureSkipVerify = skipInt == 1
	rec.IsPanel = panelInt == 1
	rec.ProxyHeaders = map[string]string{}
	_ = json.Unmarshal([]byte(hdrRaw), &rec.ProxyHeaders)
	return rec, nil
}
