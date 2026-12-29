package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/config"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

const (
	// BcryptCost 为生产环境强密码哈希成本因子。
	BcryptCost = 12
)

var (
	// ErrNotFound 表示记录不存在。
	ErrNotFound = errors.New("record not found")
)

// Store 封装基于纯 Go modernc.org/sqlite 的持久化层。
type Store struct {
	db      *sql.DB
	dbPath  string
	sealKey []byte
}

// Defaults 用于首次启动初始化数据库默认项。
type Defaults struct {
	Port            int
	EntryPath       string
	PreferredSource string
	AdminUsername   string
	AdminPassword   string
}

// Session 描述一个已认证会话记录（数据库内仅保存 token 的 SHA-256 哈希）。
type Session struct {
	TokenHash      string
	Username       string
	ClientIP       string
	LoginViaDomain bool
	LoginHost      string
	CreatedAt      time.Time
	LastActiveAt   time.Time
	ExpiresAt      time.Time
}

// LockoutInfo 描述某个来源 IP 的防爆破锁定状态。
type LockoutInfo struct {
	ClientIP    string
	FailCount   int
	LockedUntil time.Time
	Locked      bool
}

// Open 打开或创建 SQLite 数据库并执行幂等建表。
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("数据库路径不能为空")
	}
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("创建数据库目录 %s 失败: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)

	dsn := fmt.Sprintf(
		"file:%s?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)",
		filepath.ToSlash(dbPath),
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开 SQLite 数据库失败: %w", err)
	}
	// 单连接串行写入，避免 1C1G 低内存主机及 SQLite WAL 出现 SQLITE_BUSY 抖动。
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db, dbPath: dbPath}
	if err := s.initSealKey(dir); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	_ = os.Chmod(dbPath, 0o600)
	_ = os.Chmod(dbPath+"-wal", 0o600)
	_ = os.Chmod(dbPath+"-shm", 0o600)
	return s, nil
}

// Close 关闭底层数据库连接。
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB 返回底层 *sql.DB（供同包体系如 audit / 后续 SQLite 热备使用）。
func (s *Store) DB() *sql.DB {
	return s.db
}

// Path 返回数据库文件路径。
func (s *Store) Path() string {
	return s.dbPath
}

func (s *Store) migrate(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS sessions (
			token_hash TEXT PRIMARY KEY,
			username TEXT NOT NULL,
			client_ip TEXT NOT NULL,
			login_via_domain INTEGER NOT NULL DEFAULT 0,
			login_host TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			last_active_at TEXT NOT NULL,
			expires_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);`,
		`CREATE TABLE IF NOT EXISTS login_attempts (
			client_ip TEXT PRIMARY KEY,
			fail_count INTEGER NOT NULL DEFAULT 0,
			locked_until TEXT NOT NULL DEFAULT '',
			last_attempt_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS recovery_codes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			code_hash TEXT NOT NULL UNIQUE,
			used_at TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			created_at TEXT NOT NULL,
			actor TEXT NOT NULL,
			client_ip TEXT NOT NULL,
			module TEXT NOT NULL,
			action TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_module ON audit_logs(module);`,
		`CREATE TABLE IF NOT EXISTS firewall_rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			protocol TEXT NOT NULL,
			port_spec TEXT NOT NULL,
			action TEXT NOT NULL DEFAULT 'accept',
			comment TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			UNIQUE(protocol, port_spec, action)
		);`,
		`CREATE TABLE IF NOT EXISTS dns_credentials (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			root_domain TEXT NOT NULL UNIQUE,
			provider TEXT NOT NULL,
			label TEXT NOT NULL DEFAULT '',
			secrets_json TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS certificates (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain TEXT NOT NULL UNIQUE,
			alt_domains TEXT NOT NULL DEFAULT '[]',
			root_domain TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL,
			dns_provider TEXT NOT NULL DEFAULT '',
			dns_credential_id INTEGER NOT NULL DEFAULT 0,
			key_type TEXT NOT NULL DEFAULT 'ec-256',
			cert_path TEXT NOT NULL,
			key_path TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'valid',
			last_log TEXT NOT NULL DEFAULT '',
			last_issued_at TEXT NOT NULL DEFAULT '',
			last_renewed_at TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_certificates_root_domain ON certificates(root_domain);`,
		`CREATE TABLE IF NOT EXISTS sites (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain TEXT NOT NULL UNIQUE,
			mode TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			root_dir TEXT NOT NULL,
			cert_domain TEXT NOT NULL DEFAULT '',
			cert_path TEXT NOT NULL,
			key_path TEXT NOT NULL,
			rewrite_template TEXT NOT NULL DEFAULT 'none',
			rewrite_custom TEXT NOT NULL DEFAULT '',
			php_upload_mb INTEGER NOT NULL DEFAULT 32,
			php_timeout_sec INTEGER NOT NULL DEFAULT 60,
			proxy_template TEXT NOT NULL DEFAULT '',
			proxy_upstream TEXT NOT NULL DEFAULT '',
			proxy_insecure_skip_verify INTEGER NOT NULL DEFAULT 0,
			proxy_flush_interval TEXT NOT NULL DEFAULT '',
			proxy_read_timeout_sec INTEGER NOT NULL DEFAULT 60,
			proxy_write_timeout_sec INTEGER NOT NULL DEFAULT 60,
			proxy_max_body_mb INTEGER NOT NULL DEFAULT 0,
			proxy_headers_json TEXT NOT NULL DEFAULT '{}',
			is_panel INTEGER NOT NULL DEFAULT 0,
			notes TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_sites_is_panel ON sites(is_panel);`,
		`CREATE TABLE IF NOT EXISTS traffic_cycles (
			cycle_key TEXT PRIMARY KEY,
			iface TEXT NOT NULL DEFAULT '',
			accumulated_tx_bytes INTEGER NOT NULL DEFAULT 0,
			last_kernel_tx_bytes INTEGER NOT NULL DEFAULT 0,
			last_sampled_at TEXT NOT NULL DEFAULT '',
			alerted_thresholds TEXT NOT NULL DEFAULT '[]',
			guard_triggered INTEGER NOT NULL DEFAULT 0,
			guard_action TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS keepalive_tasks (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			template_id TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 0,
			schedule_mode TEXT NOT NULL DEFAULT 'daily',
			schedule_days_json TEXT NOT NULL DEFAULT '[]',
			interval_days INTEGER NOT NULL DEFAULT 0,
			day_of_month INTEGER NOT NULL DEFAULT 1,
			dwell_min_sec INTEGER NOT NULL DEFAULT 60,
			dwell_max_sec INTEGER NOT NULL DEFAULT 600,
			window_start TEXT NOT NULL DEFAULT '08:00',
			window_end TEXT NOT NULL DEFAULT '22:00',
			credentials_json TEXT NOT NULL DEFAULT '{}',
			steps_override_json TEXT NOT NULL DEFAULT '',
			check_url_override TEXT NOT NULL DEFAULT '',
			last_run_at TEXT NOT NULL DEFAULT '',
			last_status TEXT NOT NULL DEFAULT '',
			last_message TEXT NOT NULL DEFAULT '',
			last_reused_session INTEGER NOT NULL DEFAULT 0,
			next_run_at TEXT NOT NULL DEFAULT '',
			defer_count INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS keepalive_runs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id TEXT NOT NULL,
			trigger_mode TEXT NOT NULL DEFAULT 'scheduled',
			status TEXT NOT NULL,
			started_at TEXT NOT NULL,
			finished_at TEXT NOT NULL DEFAULT '',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			reused_session INTEGER NOT NULL DEFAULT 0,
			defer_count INTEGER NOT NULL DEFAULT 0,
			cache_freed_bytes INTEGER NOT NULL DEFAULT 0,
			alert_sent INTEGER NOT NULL DEFAULT 0,
			summary TEXT NOT NULL DEFAULT '',
			logs_text TEXT NOT NULL DEFAULT '',
			final_url TEXT NOT NULL DEFAULT '',
			page_title TEXT NOT NULL DEFAULT '',
			has_screenshot INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE INDEX IF NOT EXISTS idx_keepalive_runs_task_id ON keepalive_runs(task_id, id DESC);`,
		`CREATE TABLE IF NOT EXISTS backup_runs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL DEFAULT 'backup',
			trigger_mode TEXT NOT NULL DEFAULT 'manual',
			status TEXT NOT NULL,
			started_at TEXT NOT NULL,
			finished_at TEXT NOT NULL DEFAULT '',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			archive_name TEXT NOT NULL DEFAULT '',
			size_bytes INTEGER NOT NULL DEFAULT 0,
			sha256 TEXT NOT NULL DEFAULT '',
			modules_json TEXT NOT NULL DEFAULT '[]',
			destinations_json TEXT NOT NULL DEFAULT '[]',
			source TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			logs_text TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_backup_runs_id ON backup_runs(id DESC);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("初始化数据库表失败: %w", err)
		}
	}
	// v1.0.4 幂等列迁移（兼容旧版 SQLite 数据库）
	migrations := []struct {
		table string
		col   string
		def   string
	}{
		{"keepalive_tasks", "interval_days", "INTEGER NOT NULL DEFAULT 0"},
		{"keepalive_tasks", "day_of_month", "INTEGER NOT NULL DEFAULT 1"},
		{"keepalive_tasks", "dwell_min_sec", "INTEGER NOT NULL DEFAULT 60"},
		{"keepalive_tasks", "dwell_max_sec", "INTEGER NOT NULL DEFAULT 600"},
		{"keepalive_runs", "final_url", "TEXT NOT NULL DEFAULT ''"},
		{"keepalive_runs", "page_title", "TEXT NOT NULL DEFAULT ''"},
		{"keepalive_runs", "has_screenshot", "INTEGER NOT NULL DEFAULT 0"},
	}
	for _, m := range migrations {
		if err := s.ensureColumn(ctx, m.table, m.col, m.def); err != nil {
			return fmt.Errorf("迁移表 %s.%s 失败: %w", m.table, m.col, err)
		}
	}
	return nil
}

func (s *Store) ensureColumn(ctx context.Context, table, column, definition string) error {
	rows, err := s.db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notNull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition))
	return err
}

// HashPassword 使用 bcrypt 对密码做强哈希。
func HashPassword(plain string) (string, error) {
	return HashPasswordWithCost(plain, BcryptCost)
}

// HashPasswordWithCost 支持指定 cost（主要供单元测试加速）。
func HashPasswordWithCost(plain string, cost int) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), cost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// VerifyPassword 校验明文密码与 bcrypt 哈希是否匹配。
func VerifyPassword(plain, hash string) bool {
	if plain == "" || hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

// HashToken 对会话 Token 或应急恢复码计算 SHA-256 十六进制哈希。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// GenerateSessionToken 生成 32 字节安全随机会话 Token。
func GenerateSessionToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

// GetSetting 读取单个键值配置。
func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	unsealed, err := s.unsealSettingValue(key, val)
	if err != nil {
		return "", false, err
	}
	return unsealed, true, nil
}

// SetSetting 写入单个键值配置。
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	stored, err := s.sealSettingValue(key, value)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, key, stored, nowUTC())
	return err
}

// SetSettings 在同一事务中批量写入配置项。
func (s *Store) SetSettings(ctx context.Context, kv map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	ts := nowUTC()
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for k, v := range kv {
		stored, err := s.sealSettingValue(k, v)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx, k, stored, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EnsureDefaults 仅补齐缺失的默认设置项。
// 返回 generatedPassword（仅在数据库首次无密码哈希且未传入 AdminPassword 时非空）与 initialized 标记。
func (s *Store) EnsureDefaults(ctx context.Context, def Defaults) (initialized bool, generatedPassword string, err error) {
	if def.Port == 0 {
		def.Port = config.DefaultPort
	}
	if err := config.ValidatePort(def.Port); err != nil {
		return false, "", err
	}
	if def.EntryPath == "" {
		def.EntryPath = config.DefaultEntryPath
	}
	normPath, err := config.NormalizeEntryPath(def.EntryPath)
	if err != nil {
		return false, "", err
	}
	if def.PreferredSource == "" {
		def.PreferredSource = config.SourceAlwaysdata
	}
	normSource, err := config.ValidatePreferredSource(def.PreferredSource)
	if err != nil {
		return false, "", err
	}
	if def.AdminUsername == "" {
		def.AdminUsername = config.DefaultAdminUsername
	}
	normUser, err := config.ValidateUsername(def.AdminUsername)
	if err != nil {
		return false, "", err
	}

	toWrite := map[string]string{}
	ensure := func(key, val string) error {
		_, ok, gErr := s.GetSetting(ctx, key)
		if gErr != nil {
			return gErr
		}
		if !ok {
			toWrite[key] = val
		}
		return nil
	}

	if err := ensure(config.SettingPort, strconv.Itoa(def.Port)); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingEntryPath, normPath); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingPreferredSource, normSource); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingAdminUsername, normUser); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingBoundDomain, ""); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingDomainLoginVerified, "false"); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingDisableIPAccess, "false"); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingSessionIdleMinutes, strconv.Itoa(config.DefaultSessionIdleMinutes)); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingMaxLoginFailures, strconv.Itoa(config.DefaultMaxLoginFailures)); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingLockoutMinutes, strconv.Itoa(config.DefaultLockoutMinutes)); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingTOTPEnabled, "false"); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingCaptchaProvider, config.CaptchaNone); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingCaptchaSiteKey, ""); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingCaptchaSecretKey, ""); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingCaptchaTested, "false"); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingCaptchaEnabled, "false"); err != nil {
		return false, "", err
	}
	if err := ensure(config.SettingOnboardingDismissed, "false"); err != nil {
		return false, "", err
	}

	_, hasPw, err := s.GetSetting(ctx, config.SettingAdminPasswordHash)
	if err != nil {
		return false, "", err
	}
	if !hasPw {
		pw := def.AdminPassword
		if pw == "" {
			pw, err = config.RandomPassword(16)
			if err != nil {
				return false, "", err
			}
			generatedPassword = pw
		}
		hash, err := HashPassword(pw)
		if err != nil {
			return false, "", err
		}
		toWrite[config.SettingAdminPasswordHash] = hash
		initialized = true
	}

	if len(toWrite) > 0 {
		if err := s.SetSettings(ctx, toWrite); err != nil {
			return false, "", err
		}
	}
	return initialized, generatedPassword, nil
}

// LoadSettings 加载非敏感配置快照。
func (s *Store) LoadSettings(ctx context.Context) (config.Settings, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return config.Settings{}, err
	}
	defer rows.Close()

	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return config.Settings{}, err
		}
		if uv, uerr := s.unsealSettingValue(k, v); uerr == nil {
			v = uv
		}
		m[k] = v
	}
	if err := rows.Err(); err != nil {
		return config.Settings{}, err
	}

	getInt := func(key string, fallback int) int {
		v, ok := m[key]
		if !ok {
			return fallback
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fallback
		}
		return n
	}
	getBool := func(key string) bool {
		return strings.EqualFold(strings.TrimSpace(m[key]), "true")
	}

	port := getInt(config.SettingPort, config.DefaultPort)
	entryPath := m[config.SettingEntryPath]
	if entryPath == "" {
		entryPath = config.DefaultEntryPath
	}
	source := m[config.SettingPreferredSource]
	if source == "" {
		source = config.SourceAlwaysdata
	}
	username := m[config.SettingAdminUsername]
	if username == "" {
		username = config.DefaultAdminUsername
	}
	idle := getInt(config.SettingSessionIdleMinutes, config.DefaultSessionIdleMinutes)
	if idle < 5 {
		idle = 5
	}
	maxFail := getInt(config.SettingMaxLoginFailures, config.DefaultMaxLoginFailures)
	if maxFail < 3 {
		maxFail = 3
	}
	lockMins := getInt(config.SettingLockoutMinutes, config.DefaultLockoutMinutes)
	if lockMins < 1 {
		lockMins = 1
	}

	return config.Settings{
		Port:                port,
		EntryPath:           entryPath,
		PreferredSource:     source,
		AdminUsername:       username,
		BoundDomain:         m[config.SettingBoundDomain],
		DomainLoginVerified: getBool(config.SettingDomainLoginVerified),
		DisableIPAccess:     getBool(config.SettingDisableIPAccess),
		SessionIdleMinutes:  idle,
		MaxLoginFailures:    maxFail,
		LockoutMinutes:      lockMins,
		TOTPEnabled:         getBool(config.SettingTOTPEnabled),
		CaptchaProvider:     m[config.SettingCaptchaProvider],
		CaptchaSiteKey:      m[config.SettingCaptchaSiteKey],
		CaptchaHasSecret:    strings.TrimSpace(m[config.SettingCaptchaSecretKey]) != "",
		CaptchaTested:       getBool(config.SettingCaptchaTested),
		CaptchaEnabled:      getBool(config.SettingCaptchaEnabled),
		OnboardingDismissed: getBool(config.SettingOnboardingDismissed),
	}, nil
}

// GetAdminAuth 返回管理员用户名与密码哈希。
func (s *Store) GetAdminAuth(ctx context.Context) (username, passwordHash string, err error) {
	u, _, err := s.GetSetting(ctx, config.SettingAdminUsername)
	if err != nil {
		return "", "", err
	}
	h, _, err := s.GetSetting(ctx, config.SettingAdminPasswordHash)
	if err != nil {
		return "", "", err
	}
	return u, h, nil
}

// UpdateAdminCredentials 更新管理员用户名和/或密码哈希。
func (s *Store) UpdateAdminCredentials(ctx context.Context, username, passwordHash string) error {
	kv := map[string]string{}
	if username != "" {
		kv[config.SettingAdminUsername] = username
	}
	if passwordHash != "" {
		kv[config.SettingAdminPasswordHash] = passwordHash
	}
	if len(kv) == 0 {
		return nil
	}
	return s.SetSettings(ctx, kv)
}

// SetBoundDomain 设置或修改绑定域名。一旦域名变更，强制重置 domain_login_verified 与 disable_ip_access，防止锁死。
func (s *Store) SetBoundDomain(ctx context.Context, domain string) error {
	norm, err := config.ValidateDomain(domain)
	if err != nil {
		return err
	}
	cur, _, err := s.GetSetting(ctx, config.SettingBoundDomain)
	if err != nil {
		return err
	}
	if strings.EqualFold(cur, norm) {
		return nil
	}
	return s.SetSettings(ctx, map[string]string{
		config.SettingBoundDomain:         norm,
		config.SettingDomainLoginVerified: "false",
		config.SettingDisableIPAccess:     "false",
	})
}

// MarkDomainLoginVerified 标记用户已通过绑定域名成功登录过一次。
func (s *Store) MarkDomainLoginVerified(ctx context.Context) error {
	return s.SetSetting(ctx, config.SettingDomainLoginVerified, "true")
}

// GetTOTPSecrets 返回已启用密钥与待验证密钥。
func (s *Store) GetTOTPSecrets(ctx context.Context) (active, pending string, enabled bool, err error) {
	active, _, err = s.GetSetting(ctx, config.SettingTOTPSecret)
	if err != nil {
		return "", "", false, err
	}
	pending, _, err = s.GetSetting(ctx, config.SettingTOTPPendingSecret)
	if err != nil {
		return "", "", false, err
	}
	enStr, _, err := s.GetSetting(ctx, config.SettingTOTPEnabled)
	if err != nil {
		return "", "", false, err
	}
	return active, pending, strings.EqualFold(enStr, "true"), nil
}

// SetTOTPPendingSecret 保存待验证的 TOTP 密钥（尚未生效）。
func (s *Store) SetTOTPPendingSecret(ctx context.Context, secret string) error {
	return s.SetSetting(ctx, config.SettingTOTPPendingSecret, secret)
}

// EnableTOTP 在验证动态码通过后正式启用 TOTP，并原子替换一次性应急恢复码哈希列表。
func (s *Store) EnableTOTP(ctx context.Context, secret string, codeHashes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	ts := nowUTC()
	upsert := func(k, v string) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, k, v, ts)
		return err
	}
	if err := upsert(config.SettingTOTPSecret, secret); err != nil {
		return err
	}
	if err := upsert(config.SettingTOTPPendingSecret, ""); err != nil {
		return err
	}
	if err := upsert(config.SettingTOTPEnabled, "true"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes`); err != nil {
		return err
	}
	for _, h := range codeHashes {
		if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (code_hash, used_at) VALUES (?, '')`, h); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DisableTOTP 关闭 TOTP 2FA 并清空密钥与恢复码。
func (s *Store) DisableTOTP(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	ts := nowUTC()
	for _, kv := range [][2]string{
		{config.SettingTOTPEnabled, "false"},
		{config.SettingTOTPSecret, ""},
		{config.SettingTOTPPendingSecret, ""},
	} {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, kv[0], kv[1], ts); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes`); err != nil {
		return err
	}
	return tx.Commit()
}

// NormalizeRecoveryCode 统一规范化用户输入的应急恢复码（去横线和空格、转大写）。
func NormalizeRecoveryCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// ConsumeRecoveryCode 校验并作废一个一次性应急恢复码。
func (s *Store) ConsumeRecoveryCode(ctx context.Context, rawCode string) (bool, error) {
	norm := NormalizeRecoveryCode(rawCode)
	if norm == "" {
		return false, nil
	}
	targetHash := HashToken(norm)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT id, code_hash FROM recovery_codes WHERE used_at = ''`)
	if err != nil {
		return false, err
	}
	var matchedID int64 = -1
	for rows.Next() {
		var id int64
		var h string
		if err := rows.Scan(&id, &h); err != nil {
			_ = rows.Close()
			return false, err
		}
		if subtle.ConstantTimeCompare([]byte(h), []byte(targetHash)) == 1 {
			matchedID = id
		}
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	if matchedID < 0 {
		return false, nil
	}

	if _, err := tx.ExecContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE id = ?`, nowUTC(), matchedID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// CountRemainingRecoveryCodes 返回剩余未使用的应急恢复码数量。
func (s *Store) CountRemainingRecoveryCodes(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE used_at = ''`).Scan(&count)
	return count, err
}

// GetCaptchaSecret 返回人机验证 Secret Key（仅后端内部使用）。
func (s *Store) GetCaptchaSecret(ctx context.Context) (string, error) {
	v, _, err := s.GetSetting(ctx, config.SettingCaptchaSecretKey)
	return v, err
}

// SaveCaptchaConfig 保存人机验证密钥；当 provider/siteKey/secretKey 发生变动时自动重置 tested=false 与 enabled=false。
func (s *Store) SaveCaptchaConfig(ctx context.Context, provider, siteKey, secretKey string) error {
	p, err := config.ValidateCaptchaProvider(provider)
	if err != nil {
		return err
	}
	sk := strings.TrimSpace(siteKey)
	sec := strings.TrimSpace(secretKey)
	return s.SetSettings(ctx, map[string]string{
		config.SettingCaptchaProvider:  p,
		config.SettingCaptchaSiteKey:   sk,
		config.SettingCaptchaSecretKey: sec,
		config.SettingCaptchaTested:    "false",
		config.SettingCaptchaEnabled:   "false",
	})
}

// DisableCaptcha 关闭人机验证（保留密钥便于下次重新测试启用）。
func (s *Store) DisableCaptcha(ctx context.Context) error {
	return s.SetSetting(ctx, config.SettingCaptchaEnabled, "false")
}

// CreateSession 创建新的持久化会话并返回明文 Token。
func (s *Store) CreateSession(ctx context.Context, username, clientIP string, viaDomain bool, host string, idleMinutes int) (string, Session, error) {
	token, err := GenerateSessionToken()
	if err != nil {
		return "", Session{}, err
	}
	if idleMinutes < 5 {
		idleMinutes = config.DefaultSessionIdleMinutes
	}
	now := time.Now().UTC()
	exp := now.Add(time.Duration(idleMinutes) * time.Minute)
	viaInt := 0
	if viaDomain {
		viaInt = 1
	}
	sess := Session{
		TokenHash:      HashToken(token),
		Username:       username,
		ClientIP:       clientIP,
		LoginViaDomain: viaDomain,
		LoginHost:      host,
		CreatedAt:      now,
		LastActiveAt:   now,
		ExpiresAt:      exp,
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sessions (token_hash, username, client_ip, login_via_domain, login_host, created_at, last_active_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, sess.TokenHash, sess.Username, sess.ClientIP, viaInt, sess.LoginHost,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano))
	if err != nil {
		return "", Session{}, err
	}
	return token, sess, nil
}

// GetAndTouchSession 校验会话是否有效；若已超时则删除并返回 ErrNotFound，否则续期空闲超时时间。
func (s *Store) GetAndTouchSession(ctx context.Context, token string, idleMinutes int) (Session, error) {
	if strings.TrimSpace(token) == "" {
		return Session{}, ErrNotFound
	}
	th := HashToken(token)
	var (
		sess    Session
		viaInt  int
		created string
		active  string
		expires string
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT token_hash, username, client_ip, login_via_domain, login_host, created_at, last_active_at, expires_at
		FROM sessions WHERE token_hash = ?
	`, th).Scan(&sess.TokenHash, &sess.Username, &sess.ClientIP, &viaInt, &sess.LoginHost, &created, &active, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	sess.LoginViaDomain = viaInt == 1
	var errParse error
	sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	sess.LastActiveAt, _ = time.Parse(time.RFC3339Nano, active)
	sess.ExpiresAt, errParse = time.Parse(time.RFC3339Nano, expires)

	now := time.Now().UTC()
	if errParse != nil || sess.ExpiresAt.IsZero() || now.After(sess.ExpiresAt) || (!sess.CreatedAt.IsZero() && now.Sub(sess.CreatedAt) > 30*24*time.Hour) {
		_ = s.DeleteSession(ctx, token)
		return Session{}, ErrNotFound
	}

	if idleMinutes < 5 {
		idleMinutes = config.DefaultSessionIdleMinutes
	}
	newExp := now.Add(time.Duration(idleMinutes) * time.Minute)
	_, err = s.db.ExecContext(ctx, `
		UPDATE sessions SET last_active_at = ?, expires_at = ? WHERE token_hash = ?
	`, now.Format(time.RFC3339Nano), newExp.Format(time.RFC3339Nano), th)
	if err != nil {
		return Session{}, err
	}
	sess.LastActiveAt = now
	sess.ExpiresAt = newExp
	return sess, nil
}

// DeleteSession 注销指定会话。
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	if strings.TrimSpace(token) == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, HashToken(token))
	return err
}

// DeleteAllSessions 清空所有会话（改密或应急重置后强制重新登录）。
func (s *Store) DeleteAllSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions`)
	return err
}

// CleanupExpiredSessions 清理已过期会话。
func (s *Store) CleanupExpiredSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, nowUTC())
	return err
}

// GetLockout 查询来源 IP 是否处于防爆破锁定中。
func (s *Store) GetLockout(ctx context.Context, clientIP string) (LockoutInfo, error) {
	info := LockoutInfo{ClientIP: clientIP}
	var lockedStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT fail_count, locked_until FROM login_attempts WHERE client_ip = ?
	`, clientIP).Scan(&info.FailCount, &lockedStr)
	if errors.Is(err, sql.ErrNoRows) {
		return info, nil
	}
	if err != nil {
		return info, err
	}
	if lockedStr != "" {
		t, err := time.Parse(time.RFC3339Nano, lockedStr)
		if err == nil && time.Now().UTC().Before(t) {
			info.LockedUntil = t
			info.Locked = true
		}
	}
	return info, nil
}

// RecordLoginFailure 记录一次登录失败；达到阈值时触发临时锁定（单事务原子更新并在上次锁定过期后重置计数）。
func (s *Store) RecordLoginFailure(ctx context.Context, clientIP string, maxFailures, lockoutMinutes int) (LockoutInfo, error) {
	if maxFailures < 3 {
		maxFailures = config.DefaultMaxLoginFailures
	}
	if lockoutMinutes < 1 {
		lockoutMinutes = config.DefaultLockoutMinutes
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return LockoutInfo{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var curCount int
	var curLockedStr string
	err = tx.QueryRowContext(ctx, `SELECT fail_count, locked_until FROM login_attempts WHERE client_ip = ?`, clientIP).Scan(&curCount, &curLockedStr)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return LockoutInfo{}, err
	}

	now := time.Now().UTC()
	// 若此前触发的锁定已过期，重新开始计数，避免之后错一次就永久立即重锁。
	if curLockedStr != "" {
		if t, perr := time.Parse(time.RFC3339Nano, curLockedStr); perr == nil && !now.Before(t) {
			curCount = 0
		}
	}

	nextCount := curCount + 1
	lockedStr := ""
	info := LockoutInfo{
		ClientIP:  clientIP,
		FailCount: nextCount,
	}
	if nextCount >= maxFailures {
		until := now.Add(time.Duration(lockoutMinutes) * time.Minute)
		lockedStr = until.Format(time.RFC3339Nano)
		info.LockedUntil = until
		info.Locked = true
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO login_attempts (client_ip, fail_count, locked_until, last_attempt_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(client_ip) DO UPDATE SET
			fail_count = excluded.fail_count,
			locked_until = excluded.locked_until,
			last_attempt_at = excluded.last_attempt_at
	`, clientIP, nextCount, lockedStr, now.Format(time.RFC3339Nano)); err != nil {
		return LockoutInfo{}, err
	}
	if err := tx.Commit(); err != nil {
		return LockoutInfo{}, err
	}
	return info, nil
}

// CleanupExpiredLockouts 清理已过期且不再处于锁定窗口的失败记录。
func (s *Store) CleanupExpiredLockouts(ctx context.Context) error {
	now := time.Now().UTC()
	cutoff := now.Add(-24 * time.Hour).Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM login_attempts
		WHERE (locked_until != '' AND locked_until <= ?) OR (locked_until = '' AND last_attempt_at <= ?)
	`, now.Format(time.RFC3339Nano), cutoff)
	return err
}

// ResetLoginFailures 登录成功后清除指定 IP 的失败计数。
func (s *Store) ResetLoginFailures(ctx context.Context, clientIP string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_attempts WHERE client_ip = ?`, clientIP)
	return err
}

// ClearAllLockouts 清空全部 IP 防爆破锁定（供 vps_reset 应急解锁）。
func (s *Store) ClearAllLockouts(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM login_attempts`)
	return err
}
