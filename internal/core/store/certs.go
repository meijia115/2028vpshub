package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

// DNSCredential 表示按根域名归档的 DNS API 凭证记录。
// Secrets 仅在后端签发/续签时内部读取，列表接口绝不透出明文。
type DNSCredential struct {
	ID         int64             `json:"id"`
	RootDomain string            `json:"root_domain"`
	Provider   string            `json:"provider"`
	Label      string            `json:"label"`
	Secrets    map[string]string `json:"-"`
	CreatedAt  string            `json:"created_at"`
	UpdatedAt  string            `json:"updated_at"`
}

// CertificateRecord 表示已签发/托管在 VPS Hub 中的 SSL 证书记录。
type CertificateRecord struct {
	ID              int64    `json:"id"`
	Domain          string   `json:"domain"`
	AltDomains      []string `json:"alt_domains"`
	RootDomain      string   `json:"root_domain"`
	Method          string   `json:"method"`
	DNSProvider     string   `json:"dns_provider"`
	DNSCredentialID int64    `json:"dns_credential_id"`
	KeyType         string   `json:"key_type"`
	CertPath        string   `json:"cert_path"`
	KeyPath         string   `json:"key_path"`
	Status          string   `json:"status"`
	LastLog         string   `json:"-"`
	LastIssuedAt    string   `json:"last_issued_at"`
	LastRenewedAt   string   `json:"last_renewed_at"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

// ListDNSCredentials 返回全部 DNS 凭证（含内部 Secrets 供模块层脱敏展示，严禁直接序列化 Secrets）。
func (s *Store) ListDNSCredentials(ctx context.Context) ([]DNSCredential, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, root_domain, provider, label, secrets_json, created_at, updated_at
		FROM dns_credentials
		ORDER BY root_domain ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DNSCredential
	for rows.Next() {
		var c DNSCredential
		var secRaw string
		if err := rows.Scan(&c.ID, &c.RootDomain, &c.Provider, &c.Label, &secRaw, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.Secrets = map[string]string{}
		if plainSec, uerr := s.DecryptSecret(secRaw); uerr == nil {
			_ = json.Unmarshal([]byte(plainSec), &c.Secrets)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []DNSCredential{}
	}
	return out, nil
}

// GetDNSCredential 按 ID 查询单个 DNS 凭证。
func (s *Store) GetDNSCredential(ctx context.Context, id int64) (DNSCredential, error) {
	var c DNSCredential
	var secRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, root_domain, provider, label, secrets_json, created_at, updated_at
		FROM dns_credentials WHERE id = ?
	`, id).Scan(&c.ID, &c.RootDomain, &c.Provider, &c.Label, &secRaw, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSCredential{}, ErrNotFound
	}
	if err != nil {
		return DNSCredential{}, err
	}
	c.Secrets = map[string]string{}
	if plainSec, uerr := s.DecryptSecret(secRaw); uerr == nil {
		_ = json.Unmarshal([]byte(plainSec), &c.Secrets)
	} else {
		return DNSCredential{}, uerr
	}
	return c, nil
}

// GetDNSCredentialByRoot 按根域名精确查询凭证。
func (s *Store) GetDNSCredentialByRoot(ctx context.Context, rootDomain string) (DNSCredential, error) {
	var c DNSCredential
	var secRaw string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, root_domain, provider, label, secrets_json, created_at, updated_at
		FROM dns_credentials WHERE LOWER(root_domain) = LOWER(?)
	`, strings.TrimSpace(rootDomain)).Scan(&c.ID, &c.RootDomain, &c.Provider, &c.Label, &secRaw, &c.CreatedAt, &c.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DNSCredential{}, ErrNotFound
	}
	if err != nil {
		return DNSCredential{}, err
	}
	c.Secrets = map[string]string{}
	if plainSec, uerr := s.DecryptSecret(secRaw); uerr == nil {
		_ = json.Unmarshal([]byte(plainSec), &c.Secrets)
	} else {
		return DNSCredential{}, uerr
	}
	return c, nil
}

// UpsertDNSCredential 新增或更新某个根域名的 DNS API 凭证。
func (s *Store) UpsertDNSCredential(ctx context.Context, c DNSCredential) (DNSCredential, error) {
	secBytes, err := json.Marshal(c.Secrets)
	if err != nil {
		return DNSCredential{}, err
	}
	sealedSec, err := s.EncryptSecret(string(secBytes))
	if err != nil {
		return DNSCredential{}, err
	}
	now := nowUTC()
	root := strings.ToLower(strings.TrimSpace(c.RootDomain))
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO dns_credentials (root_domain, provider, label, secrets_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(root_domain) DO UPDATE SET
			provider = excluded.provider,
			label = excluded.label,
			secrets_json = excluded.secrets_json,
			updated_at = excluded.updated_at
	`, root, c.Provider, c.Label, sealedSec, now, now)
	if err != nil {
		return DNSCredential{}, err
	}
	return s.GetDNSCredentialByRoot(ctx, root)
}

// DeleteDNSCredential 删除指定 ID 的 DNS API 凭证。
func (s *Store) DeleteDNSCredential(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM dns_credentials WHERE id = ?`, id)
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

// ListCertificates 列出全部证书记录。
func (s *Store) ListCertificates(ctx context.Context) ([]CertificateRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, domain, alt_domains, root_domain, method, dns_provider, dns_credential_id,
		       key_type, cert_path, key_path, status, last_log, last_issued_at, last_renewed_at,
		       created_at, updated_at
		FROM certificates
		ORDER BY domain ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CertificateRecord
	for rows.Next() {
		rec, err := scanCertificateRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []CertificateRecord{}
	}
	return out, nil
}

// GetCertificate 按 ID 获取单条证书记录。
func (s *Store) GetCertificate(ctx context.Context, id int64) (CertificateRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, domain, alt_domains, root_domain, method, dns_provider, dns_credential_id,
		       key_type, cert_path, key_path, status, last_log, last_issued_at, last_renewed_at,
		       created_at, updated_at
		FROM certificates WHERE id = ?
	`, id)
	rec, err := scanCertificateRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return CertificateRecord{}, ErrNotFound
	}
	return rec, err
}

// GetCertificateByDomain 按主域名获取单条证书记录。
func (s *Store) GetCertificateByDomain(ctx context.Context, domain string) (CertificateRecord, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, domain, alt_domains, root_domain, method, dns_provider, dns_credential_id,
		       key_type, cert_path, key_path, status, last_log, last_issued_at, last_renewed_at,
		       created_at, updated_at
		FROM certificates WHERE LOWER(domain) = LOWER(?)
	`, strings.TrimSpace(domain))
	rec, err := scanCertificateRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return CertificateRecord{}, ErrNotFound
	}
	return rec, err
}

// UpsertCertificate 新增或更新证书记录。
func (s *Store) UpsertCertificate(ctx context.Context, c CertificateRecord) (CertificateRecord, error) {
	if c.AltDomains == nil {
		c.AltDomains = []string{}
	}
	altBytes, err := json.Marshal(c.AltDomains)
	if err != nil {
		return CertificateRecord{}, err
	}
	now := nowUTC()
	domain := strings.ToLower(strings.TrimSpace(c.Domain))
	if c.KeyType == "" {
		c.KeyType = "ec-256"
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO certificates (
			domain, alt_domains, root_domain, method, dns_provider, dns_credential_id,
			key_type, cert_path, key_path, status, last_log, last_issued_at, last_renewed_at,
			created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(domain) DO UPDATE SET
			alt_domains = excluded.alt_domains,
			root_domain = excluded.root_domain,
			method = excluded.method,
			dns_provider = excluded.dns_provider,
			dns_credential_id = excluded.dns_credential_id,
			key_type = excluded.key_type,
			cert_path = excluded.cert_path,
			key_path = excluded.key_path,
			status = excluded.status,
			last_log = excluded.last_log,
			last_issued_at = CASE WHEN excluded.last_issued_at != '' THEN excluded.last_issued_at ELSE certificates.last_issued_at END,
			last_renewed_at = CASE WHEN excluded.last_renewed_at != '' THEN excluded.last_renewed_at ELSE certificates.last_renewed_at END,
			updated_at = excluded.updated_at
	`, domain, string(altBytes), strings.ToLower(strings.TrimSpace(c.RootDomain)), c.Method,
		c.DNSProvider, c.DNSCredentialID, c.KeyType, c.CertPath, c.KeyPath, c.Status,
		c.LastLog, c.LastIssuedAt, c.LastRenewedAt, now, now)
	if err != nil {
		return CertificateRecord{}, err
	}
	return s.GetCertificateByDomain(ctx, domain)
}

// UpdateCertificateLog 更新证书最近一次操作状态与日志。
func (s *Store) UpdateCertificateLog(ctx context.Context, id int64, status, logText, renewedAt string) error {
	now := nowUTC()
	if renewedAt != "" {
		_, err := s.db.ExecContext(ctx, `
			UPDATE certificates
			SET status = ?, last_log = ?, last_renewed_at = ?, updated_at = ?
			WHERE id = ?
		`, status, logText, renewedAt, now, id)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE certificates
		SET status = ?, last_log = ?, updated_at = ?
		WHERE id = ?
	`, status, logText, now, id)
	return err
}

// DeleteCertificate 删除证书记录。
func (s *Store) DeleteCertificate(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM certificates WHERE id = ?`, id)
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

type rowScanner interface {
	Scan(dest ...any) error
}

func scanCertificateRow(r rowScanner) (CertificateRecord, error) {
	var c CertificateRecord
	var altRaw string
	err := r.Scan(
		&c.ID, &c.Domain, &altRaw, &c.RootDomain, &c.Method, &c.DNSProvider,
		&c.DNSCredentialID, &c.KeyType, &c.CertPath, &c.KeyPath, &c.Status,
		&c.LastLog, &c.LastIssuedAt, &c.LastRenewedAt, &c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return CertificateRecord{}, err
	}
	c.AltDomains = []string{}
	_ = json.Unmarshal([]byte(altRaw), &c.AltDomains)
	return c, nil
}
