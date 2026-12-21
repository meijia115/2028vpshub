package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/audit"
	"github.com/meijia115/2028vpshub/internal/core/store"
)

type recordedCall struct {
	env  []string
	name string
	args []string
}

type fakeRunner struct {
	calls    []recordedCall
	onCall   func(call recordedCall) CmdResult
}

func (f *fakeRunner) Run(_ context.Context, env []string, name string, args ...string) CmdResult {
	c := recordedCall{
		env:  append([]string(nil), env...),
		name: name,
		args: append([]string(nil), args...),
	}
	f.calls = append(f.calls, c)
	if f.onCall != nil {
		return f.onCall(c)
	}
	return CmdResult{Output: "ok"}
}

func generateTestCertPEM(t *testing.T, cn string, dnsNames []string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: "Let's Encrypt Test"},
		DNSNames:     dnsNames,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create test cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func newTestCertEnv(t *testing.T, installAcme bool) (*Manager, *store.Store, *fakeRunner, string) {
	t.Helper()
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acmePath := filepath.Join(tmp, "acme.sh")
	if installAcme {
		if err := os.WriteFile(acmePath, []byte("#!/bin/sh\necho v3.1.8\n"), 0o755); err != nil {
			t.Fatalf("write fake acme.sh: %v", err)
		}
	}
	runner := &fakeRunner{}
	mgr := &Manager{
		Store:      st,
		Audit:      audit.New(st),
		Runner:     runner,
		AcmeScript: acmePath,
		WebrootDir: filepath.Join(tmp, "_acme"),
		CertDir:    filepath.Join(tmp, "ssl"),
		ReloadCmd:  "echo reload-ok",
		Now:        func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) },
	}
	return mgr, st, runner, tmp
}

func TestAcmeNotInstalledGuidance(t *testing.T) {
	mgr, _, _, _ := newTestCertEnv(t, false)
	snap, err := mgr.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.AcmeInstalled {
		t.Fatalf("expected AcmeInstalled=false when acme.sh missing")
	}
	if len(snap.Providers) != 6 {
		t.Fatalf("expected 6 built-in DNS providers (including dns_gcloud), got %d", len(snap.Providers))
	}
	_, err = mgr.Issue(context.Background(), IssueRequest{Domain: "blog.example.com", Method: MethodWebroot})
	if err == nil || !strings.Contains(err.Error(), "软件商城") {
		t.Fatalf("expected clear appstore guidance error, got: %v", err)
	}
}

func stripHomeArgs(args []string) []string {
	if len(args) >= 2 && args[0] == "--home" {
		return args[2:]
	}
	return args
}

func TestWebrootIssueAndInstallECC(t *testing.T) {
	mgr, _, runner, _ := newTestCertEnv(t, true)
	now := mgr.Now()
	certPEM, keyPEM := generateTestCertPEM(t, "blog.example.com", []string{"blog.example.com"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))

	runner.onCall = func(c recordedCall) CmdResult {
		args := stripHomeArgs(c.args)
		if len(args) > 0 && args[0] == "--install-cert" {
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--fullchain-file" {
					_ = os.WriteFile(args[i+1], certPEM, 0o644)
				}
				if args[i] == "--key-file" {
					_ = os.WriteFile(args[i+1], keyPEM, 0o600)
				}
			}
			return CmdResult{Output: "installed"}
		}
		if len(args) > 0 && args[0] == "--version" {
			return CmdResult{Output: "v3.1.8\n"}
		}
		return CmdResult{Output: "issued"}
	}

	view, err := mgr.Issue(context.Background(), IssueRequest{
		Domain:   "blog.example.com",
		Method:   MethodWebroot,
		Actor:    "admin",
		ClientIP: "1.2.3.4",
	})
	if err != nil {
		t.Fatalf("Issue webroot failed: %v", err)
	}
	if strings.Contains(view.CertPath, ".acme.sh") || strings.Contains(view.KeyPath, ".acme.sh") {
		t.Fatalf("cert path must not reference .acme.sh: %s / %s", view.CertPath, view.KeyPath)
	}
	if !strings.HasSuffix(view.CertPath, "blog.example.com.fullchain.pem") {
		t.Fatalf("unexpected cert path: %s", view.CertPath)
	}
	if !view.X509.ValidFile || view.X509.DaysRemaining != 60 {
		t.Fatalf("unexpected x509 parse result: %+v", view.X509)
	}
	if view.Status != "valid" {
		t.Fatalf("expected status=valid, got %s", view.Status)
	}

	// Verify exact acme.sh command sequence, HOME=/root env and --home argument
	var sawCA, sawIssue, sawInstallECC bool
	for _, c := range runner.calls {
		hasHomeEnv := false
		for _, kv := range c.env {
			if kv == "HOME=/root" {
				hasHomeEnv = true
				break
			}
		}
		if !hasHomeEnv {
			t.Fatalf("acme.sh call missing HOME=/root env: args=%v env=%v", c.args, c.env)
		}
		line := strings.Join(c.args, " ")
		if !strings.Contains(line, "--home "+filepath.Dir(mgr.AcmeScript)) {
			t.Fatalf("acme.sh call missing --home %s: %s", filepath.Dir(mgr.AcmeScript), line)
		}
		if strings.Contains(line, "--set-default-ca --server letsencrypt") {
			sawCA = true
		}
		if strings.Contains(line, "--issue -d blog.example.com -w "+mgr.WebrootDir+" --keylength ec-384") {
			sawIssue = true
		}
		if strings.Contains(line, "--install-cert -d blog.example.com --ecc") && strings.Contains(line, "--reloadcmd") {
			sawInstallECC = true
		}
	}
	if !sawCA || !sawIssue || !sawInstallECC {
		t.Fatalf("missing expected acme.sh args: ca=%v issue=%v installECC=%v", sawCA, sawIssue, sawInstallECC)
	}

	// Verify audit log recorded
	logs, err := mgr.Audit.Search(context.Background(), audit.Query{Module: "certs", Limit: 20})
	if err != nil || logs.Total == 0 {
		t.Fatalf("expected audit log entry for cert_issue, err=%v count=%d", err, logs.Total)
	}
}

func TestDNSWildcardCredentialVaultMaskAndSubdomainReuse(t *testing.T) {
	mgr, st, runner, _ := newTestCertEnv(t, true)
	now := mgr.Now()
	certPEM, keyPEM := generateTestCertPEM(t, "*.example.com", []string{"example.com", "*.example.com"}, now.Add(-time.Hour), now.Add(10*24*time.Hour))

	secretVal := "cf_super_secret_token_987654321"
	runner.onCall = func(c recordedCall) CmdResult {
		args := stripHomeArgs(c.args)
		if len(args) > 0 && args[0] == "--issue" {
			// Verify secret passed via env, and print secret in output to ensure redaction
			foundEnv := false
			for _, kv := range c.env {
				if kv == "CF_Token="+secretVal {
					foundEnv = true
				}
			}
			if !foundEnv {
				return CmdResult{Output: "missing CF_Token", Err: os.ErrInvalid}
			}
			return CmdResult{Output: "issued with token " + secretVal}
		}
		if len(args) > 0 && args[0] == "--install-cert" {
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--fullchain-file" {
					_ = os.WriteFile(args[i+1], certPEM, 0o644)
				}
				if args[i] == "--key-file" {
					_ = os.WriteFile(args[i+1], keyPEM, 0o600)
				}
			}
			return CmdResult{Output: "installed"}
		}
		return CmdResult{Output: "v3.1.8"}
	}

	view, err := mgr.Issue(context.Background(), IssueRequest{
		Domain:             "*.example.com",
		IncludeRoot:        true,
		Method:             MethodDNS,
		DNSProvider:        ProviderCF,
		DNSSecrets:         map[string]string{"CF_Token": secretVal},
		SaveDNSCredential:  true,
		DNSCredentialLabel: "主站 CF",
		Actor:              "admin",
	})
	if err != nil {
		t.Fatalf("DNS wildcard issue failed: %v", err)
	}
	if !strings.HasSuffix(view.CertPath, "_wildcard_.example.com.fullchain.pem") {
		t.Fatalf("expected wildcard-safe filename, got %s", view.CertPath)
	}
	// 10 days left => expiring status
	if view.Status != "expiring" {
		t.Fatalf("expected expiring status for 10 days remaining, got %s", view.Status)
	}

	// Verify log redacts plaintext secret
	_, logText, err := mgr.GetCertificateLog(context.Background(), view.ID)
	if err != nil {
		t.Fatalf("GetCertificateLog: %v", err)
	}
	if strings.Contains(logText, secretVal) {
		t.Fatalf("plaintext secret leaked in certificate log!")
	}

	// Verify HTTP status API never leaks plaintext secret
	h := NewHandler(mgr, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/certs", nil)
	rr := httptest.NewRecorder()
	h.HandleStatus(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("HandleStatus code=%d body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), secretVal) {
		t.Fatalf("plaintext secret leaked in /api/certs response!")
	}

	// Verify subdomain auto-matching returns root credential
	matched, root, err := mgr.MatchCredentialForDomain(context.Background(), "pan.sub.example.com")
	if err != nil || matched == nil {
		t.Fatalf("expected root credential match for pan.sub.example.com, err=%v matched=%v", err, matched)
	}
	if root != "example.com" || matched.Provider != ProviderCF {
		t.Fatalf("unexpected match result: root=%s prov=%s", root, matched.Provider)
	}

	// Test manual renew uses saved credential
	renewed, err := mgr.Renew(context.Background(), view.ID, "admin", "1.2.3.4")
	if err != nil {
		t.Fatalf("Renew failed: %v", err)
	}
	if renewed.LastRenewedAt == "" {
		t.Fatalf("expected LastRenewedAt populated after renew")
	}

	// Verify wildcard cert matching helper for sites
	allCerts, _ := st.ListCertificates(context.Background())
	if mc, ok := MatchCertForSite("blog.example.com", allCerts); !ok || mc.Domain != "*.example.com" {
		t.Fatalf("expected wildcard cert match for blog.example.com, got ok=%v mc=%+v", ok, mc)
	}
	if mc, ok := MatchCertForSite("example.com", allCerts); !ok || mc.Domain != "*.example.com" {
		t.Fatalf("expected alt domain root match for example.com, got ok=%v mc=%+v", ok, mc)
	}

	// Ensure multi-part TLD root extraction works
	if got := ExtractRootDomain("blog.site.co.uk"); got != "site.co.uk" {
		t.Fatalf("expected site.co.uk, got %s", got)
	}
	// Ensure webroot rejects wildcard
	if _, err := ValidateCertDomain("*.example.com", false); err == nil {
		t.Fatalf("expected webroot to reject wildcard domain")
	}

	// Ensure all 5 provider specs validate required fields
	for _, p := range DNSProviders {
		sample := map[string]string{}
		for _, f := range p.Fields {
			if f.Required {
				sample[f.EnvKey] = "val-12345678"
			}
		}
		if _, _, err := ValidateProviderSecrets(p.ID, sample); err != nil {
			t.Fatalf("provider %s validation failed: %v", p.ID, err)
		}
	}

	// Verify JSON encoding of CredentialView does not contain Secrets field
	b, _ := json.Marshal(matched)
	if strings.Contains(string(b), secretVal) {
		t.Fatalf("CredentialView JSON leaked secret")
	}
}

func TestGoogleCloudDNSCredentialMaskEnvAndMissingCLI(t *testing.T) {
	mgr, st, runner, _ := newTestCertEnv(t, true)
	now := mgr.Now()
	certPEM, keyPEM := generateTestCertPEM(t, "*.gcp.example.com", []string{"gcp.example.com", "*.gcp.example.com"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))

	fakePrivKey := "-----BEGIN PRIVATE KEY-----\nMIIEvTESTSECRETKEY1234567890\n-----END PRIVATE KEY-----\n"
	saJSONBytes, _ := json.Marshal(map[string]string{
		"type":         "service_account",
		"project_id":   "demo-gcp-proj",
		"client_email": "dns-bot@demo-gcp-proj.iam.gserviceaccount.com",
		"private_key":  fakePrivKey,
	})
	saJSON := string(saJSONBytes)

	// 1. 非法 JSON 必须拦截
	if _, err := mgr.SaveCredential(context.Background(), "gcp.example.com", ProviderGCloud, "bad", map[string]string{
		GCloudSAKeyJSONKey: "{not-json",
	}, "admin", "127.0.0.1"); err == nil {
		t.Fatalf("expected invalid SA JSON to be rejected")
	}

	// 2. 保存带 Service Account JSON 的凭证：应以 0600 落盘到 acmeHome，DB/API 严禁回显私钥原文
	saved, err := mgr.SaveCredential(context.Background(), "gcp.example.com", ProviderGCloud, "GCP 免费机", map[string]string{
		GCloudProjectKey:   "demo-gcp-proj",
		GCloudSAKeyJSONKey: saJSON,
	}, "admin", "127.0.0.1")
	if err != nil {
		t.Fatalf("SaveCredential dns_gcloud failed: %v", err)
	}
	if saved.RootDomain != "example.com" {
		t.Fatalf("expected root domain normalized to example.com, got %s", saved.RootDomain)
	}
	expectedKeyPath := filepath.Join(mgr.acmeHome(), "gcloud-sa-example.com.json")
	fi, err := os.Stat(expectedKeyPath)
	if err != nil {
		t.Fatalf("expected SA key file at %s: %v", expectedKeyPath, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected SA key file mode 0600, got %o", fi.Mode().Perm())
	}

	// 脱敏检查：CredentialView 与 SQLite 记录均不得包含完整私钥 JSON
	viewBytes, _ := json.Marshal(saved)
	if strings.Contains(string(viewBytes), "MIIEvTESTSECRETKEY") || strings.Contains(string(viewBytes), "BEGIN PRIVATE KEY") {
		t.Fatalf("CredentialView leaked private key: %s", string(viewBytes))
	}
	dbCred, err := st.GetDNSCredential(context.Background(), saved.ID)
	if err != nil {
		t.Fatalf("GetDNSCredential: %v", err)
	}
	if _, hasRaw := dbCred.Secrets[GCloudSAKeyJSONKey]; hasRaw {
		t.Fatalf("raw GCLOUD_SA_KEY_JSON must NOT be persisted in SQLite")
	}
	if dbCred.Secrets[GCloudAuthFileOverrideKey] != expectedKeyPath || dbCred.Secrets[GCloudADCEnvKey] != expectedKeyPath {
		t.Fatalf("expected credential file env keys pointing to %s, got %+v", expectedKeyPath, dbCred.Secrets)
	}

	// 检查默认 CLOUDSDK_ACTIVE_CONFIG_NAME 展示为 default（默认）
	var sawDefaultCfg, sawMaskedSA bool
	for _, f := range saved.Fields {
		if f.EnvKey == GCloudActiveConfigKey && f.Configured && strings.Contains(f.MaskedValue, "default") {
			sawDefaultCfg = true
		}
		if f.EnvKey == GCloudSAKeyJSONKey && f.Configured && strings.Contains(f.MaskedValue, "0600") && !strings.Contains(f.MaskedValue, "dns-bot@") {
			sawMaskedSA = true
		}
	}
	if !sawDefaultCfg || !sawMaskedSA {
		t.Fatalf("unexpected masked fields for dns_gcloud: %+v", saved.Fields)
	}

	// 3. 缺失 gcloud CLI 时必须给出清晰中文错误
	mgr.LookPath = func(file string) (string, error) {
		return "", os.ErrNotExist
	}
	_, err = mgr.Issue(context.Background(), IssueRequest{
		Domain:          "*.gcp.example.com",
		Method:          MethodDNS,
		DNSCredentialID: saved.ID,
		Actor:           "admin",
	})
	if err == nil || !strings.Contains(err.Error(), "gcloud CLI") {
		t.Fatalf("expected clear missing gcloud CLI error, got: %v", err)
	}

	// 4. 模拟 gcloud CLI 存在：应注入 CLOUDSDK_ACTIVE_CONFIG_NAME=default、CLOUDSDK_CORE_PROJECT、两个凭据文件路径
	mgr.LookPath = func(file string) (string, error) {
		return "/usr/bin/gcloud", nil
	}
	var sawIssueEnv []string
	runner.onCall = func(c recordedCall) CmdResult {
		args := stripHomeArgs(c.args)
		if len(args) > 0 && args[0] == "--issue" {
			sawIssueEnv = append([]string(nil), c.env...)
			return CmdResult{Output: "gcloud dns ok " + fakePrivKey}
		}
		if len(args) > 0 && args[0] == "--install-cert" {
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--fullchain-file" {
					_ = os.WriteFile(args[i+1], certPEM, 0o644)
				}
				if args[i] == "--key-file" {
					_ = os.WriteFile(args[i+1], keyPEM, 0o600)
				}
			}
			return CmdResult{Output: "installed"}
		}
		return CmdResult{Output: "v3.1.8"}
	}

	issued, err := mgr.Issue(context.Background(), IssueRequest{
		Domain:          "*.gcp.example.com",
		IncludeRoot:     true,
		Method:          MethodDNS,
		DNSCredentialID: saved.ID,
		Actor:           "admin",
	})
	if err != nil {
		t.Fatalf("Issue with dns_gcloud failed: %v", err)
	}
	envJoined := strings.Join(sawIssueEnv, "\n")
	for _, want := range []string{
		"CLOUDSDK_ACTIVE_CONFIG_NAME=default",
		"CLOUDSDK_CORE_PROJECT=demo-gcp-proj",
		"CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE=" + expectedKeyPath,
		"GOOGLE_APPLICATION_CREDENTIALS=" + expectedKeyPath,
	} {
		if !strings.Contains(envJoined, want) {
			t.Fatalf("expected env %q in acme.sh call, got:\n%s", want, envJoined)
		}
	}
	// 日志必须脱敏私钥块
	_, logText, _ := mgr.GetCertificateLog(context.Background(), issued.ID)
	if strings.Contains(logText, "MIIEvTESTSECRETKEY") || strings.Contains(logText, "BEGIN PRIVATE KEY") {
		t.Fatalf("private key leaked in cert log: %s", logText)
	}

	// 5. 模拟 gcloud 缺失时的续签拦截
	mgr.LookPath = func(file string) (string, error) { return "", os.ErrNotExist }
	if _, err := mgr.Renew(context.Background(), issued.ID, "admin", "127.0.0.1"); err == nil || !strings.Contains(err.Error(), "gcloud CLI") {
		t.Fatalf("expected clear gcloud CLI error on renew, got: %v", err)
	}

	// 6. 删除凭证后清理托管的 SA JSON 文件
	if err := mgr.DeleteCredential(context.Background(), saved.ID, "admin", "127.0.0.1"); err != nil {
		t.Fatalf("DeleteCredential failed: %v", err)
	}
	if _, err := os.Stat(expectedKeyPath); !os.IsNotExist(err) {
		t.Fatalf("expected managed SA key file removed after DeleteCredential")
	}
}

func TestGooglePublicCAAccountRegisterIssueAndRedaction(t *testing.T) {
	mgr, st, runner, _ := newTestCertEnv(t, true)
	now := mgr.Now()
	certPEM, keyPEM := generateTestCertPEM(t, "gts.example.com", []string{"gts.example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	secretKID := "eab-kid-super-secret-123456"
	secretHMAC := "eab-hmac-super-secret-abcdef987654"
	var regCalls, issueGoogleCalls int
	var lastIssueArgs string

	runner.onCall = func(c recordedCall) CmdResult {
		args := stripHomeArgs(c.args)
		joined := strings.Join(args, " ")
		if len(args) > 0 && args[0] == "--register-account" {
			regCalls++
			if !strings.Contains(joined, "--server google") || !strings.Contains(joined, "-m admin@example.com") ||
				!strings.Contains(joined, "--eab-kid "+secretKID) || !strings.Contains(joined, "--eab-hmac-key "+secretHMAC) {
				return CmdResult{Output: "unexpected register args: " + joined, Err: os.ErrInvalid}
			}
			// 刻意在输出里回显 EAB 密钥，验证日志/API 脱敏
			return CmdResult{Output: "registered ok kid=" + secretKID + " hmac=" + secretHMAC}
		}
		if len(args) > 0 && args[0] == "--issue" {
			lastIssueArgs = joined
			if strings.Contains(joined, "--server google") {
				issueGoogleCalls++
			}
			return CmdResult{Output: "issued google cert ok " + secretHMAC}
		}
		if len(args) > 0 && args[0] == "--install-cert" {
			for i := 0; i < len(args)-1; i++ {
				if args[i] == "--fullchain-file" {
					_ = os.WriteFile(args[i+1], certPEM, 0o644)
				}
				if args[i] == "--key-file" {
					_ = os.WriteFile(args[i+1], keyPEM, 0o600)
				}
			}
			return CmdResult{Output: "installed"}
		}
		return CmdResult{Output: "v3.1.8"}
	}

	// 1. 首次使用 Google Public CA 且未提供邮箱/EAB 时，必须返回清晰中文错误
	_, err := mgr.Issue(context.Background(), IssueRequest{
		Domain:   "gts.example.com",
		Method:   MethodWebroot,
		CAServer: CAGoogle,
	})
	if err == nil || !strings.Contains(err.Error(), "联系邮箱") {
		t.Fatalf("expected clear email guidance when unregistered, got: %v", err)
	}
	_, err = mgr.Issue(context.Background(), IssueRequest{
		Domain:      "gts.example.com",
		Method:      MethodWebroot,
		CAServer:    CAGoogle,
		GoogleEmail: "admin@example.com",
	})
	if err == nil || !strings.Contains(err.Error(), "EAB") {
		t.Fatalf("expected clear EAB guidance when unregistered, got: %v", err)
	}

	// 2. 首次用 HTTP-01（webroot）+ Google Public CA 签发：应先注册账户，再 --issue --server google --keylength ec-384
	view, err := mgr.Issue(context.Background(), IssueRequest{
		Domain:           "gts.example.com",
		Method:           MethodWebroot,
		CAServer:         CAGoogle,
		GoogleEmail:      "admin@example.com",
		GoogleEABKID:     secretKID,
		GoogleEABHMACKey: secretHMAC,
		Actor:            "admin",
		ClientIP:         "1.2.3.4",
	})
	if err != nil {
		t.Fatalf("Issue webroot with google CA failed: %v", err)
	}
	if regCalls != 1 || issueGoogleCalls != 1 {
		t.Fatalf("expected 1 register + 1 google issue, got reg=%d issue=%d", regCalls, issueGoogleCalls)
	}
	if !strings.Contains(lastIssueArgs, "--server google") || !strings.Contains(lastIssueArgs, "--keylength ec-384") {
		t.Fatalf("unexpected google webroot issue args: %s", lastIssueArgs)
	}
	if view.CAServer != CAGoogle {
		t.Fatalf("expected cert CAServer=google, got %s", view.CAServer)
	}
	// 日志不得泄露 EAB 明文
	if strings.Contains(view.LastLog, secretKID) || strings.Contains(view.LastLog, secretHMAC) {
		t.Fatalf("EAB secret leaked in cert log: %s", view.LastLog)
	}

	// 验证数据库不再留存明文 EAB HMAC / KID，且 API 快照严格脱敏
	if v, _, _ := st.GetSetting(context.Background(), settingGoogleCAHMAC); v != "" {
		t.Fatalf("expected plaintext EAB HMAC cleared after registration, got %q", v)
	}
	if v, _, _ := st.GetSetting(context.Background(), settingGoogleCAKID); v != "" {
		t.Fatalf("expected plaintext EAB KID cleared after registration, got %q", v)
	}
	h := NewHandler(mgr, nil)
	req := httptest.NewRequest(http.MethodGet, "/api/certs", nil)
	rr := httptest.NewRecorder()
	h.HandleStatus(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("HandleStatus code=%d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), secretKID) || strings.Contains(rr.Body.String(), secretHMAC) {
		t.Fatalf("EAB leaked in /api/certs response: %s", rr.Body.String())
	}
	var snapResp struct {
		Data StatusSnapshot `json:"data"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &snapResp)
	if !snapResp.Data.GoogleCA.Registered || snapResp.Data.GoogleCA.Email != "admin@example.com" || !snapResp.Data.GoogleCA.HMACConfigured {
		t.Fatalf("unexpected GoogleCA status snapshot: %+v", snapResp.Data.GoogleCA)
	}

	// 3. 已注册账户后，改用 DNS-01（如 Cloudflare）+ Google Public CA 签发：不再要求填写 EAB，也不重复执行 --register-account
	_, err = mgr.Issue(context.Background(), IssueRequest{
		Domain:      "*.cf.example.com",
		Method:      MethodDNS,
		CAServer:    CAGoogle,
		DNSProvider: ProviderCF,
		DNSSecrets:  map[string]string{"CF_Token": "cf-tok-999999999"},
	})
	if err != nil {
		t.Fatalf("Issue DNS-01 with google CA (already registered) failed: %v", err)
	}
	if regCalls != 1 {
		t.Fatalf("expected NO duplicate --register-account call when already registered, got %d", regCalls)
	}
	if issueGoogleCalls != 2 || !strings.Contains(lastIssueArgs, "--server google") || !strings.Contains(lastIssueArgs, "--dns dns_cf") {
		t.Fatalf("expected google DNS-01 issue args, got count=%d args=%s", issueGoogleCalls, lastIssueArgs)
	}

	// 4. 注册失败提示（EAB 过期/API 未启用）且输出脱敏
	runner.onCall = func(c recordedCall) CmdResult {
		args := stripHomeArgs(c.args)
		if len(args) > 0 && args[0] == "--register-account" {
			return CmdResult{Output: "Error: invalid externalAccountBinding hmac=" + secretHMAC, Err: os.ErrInvalid}
		}
		return CmdResult{Output: "v3.1.8"}
	}
	_, regLog, regErr := mgr.RegisterGoogleAccount(context.Background(), "admin@example.com", secretKID, secretHMAC, "admin", "127.0.0.1")
	if regErr == nil || !strings.Contains(regErr.Error(), "external-account-keys create") {
		t.Fatalf("expected helpful Chinese EAB error hint, got: %v", regErr)
	}
	if strings.Contains(regLog, secretKID) || strings.Contains(regLog, secretHMAC) || strings.Contains(regErr.Error(), secretHMAC) {
		t.Fatalf("EAB secret leaked in failure output: err=%v log=%s", regErr, regLog)
	}
}

func TestIssueSkippedExistingCertProceedsToInstall(t *testing.T) {
	t.Run("SkippingOutputProceedsToInstallAndRegisters", func(t *testing.T) {
		mgr, st, runner, _ := newTestCertEnv(t, true)
		now := mgr.Now()
		certPEM, keyPEM := generateTestCertPEM(t, "panel.example.com", []string{"panel.example.com"}, now.Add(-time.Hour), now.Add(90*24*time.Hour))

		var sawIssueNoForce, sawInstall bool
		runner.onCall = func(c recordedCall) CmdResult {
			args := stripHomeArgs(c.args)
			joined := strings.Join(args, " ")
			if len(args) > 0 && args[0] == "--issue" {
				sawIssueNoForce = !strings.Contains(joined, "--force")
				return CmdResult{
					Output: "[Mon Dec 21 12:21:59 UTC 2026] Domains not changed.\n[Mon Dec 21 12:21:59 UTC 2026] Skipping. Next renewal time is: 2027-02-21T13:45:50Z\n[Mon Dec 21 12:21:59 UTC 2026] Add '--force' to force renewal.\n",
					Err:    os.ErrInvalid,
				}
			}
			if len(args) > 0 && args[0] == "--install-cert" {
				sawInstall = true
				for i := 0; i < len(args)-1; i++ {
					if args[i] == "--fullchain-file" {
						_ = os.WriteFile(args[i+1], certPEM, 0o644)
					}
					if args[i] == "--key-file" {
						_ = os.WriteFile(args[i+1], keyPEM, 0o600)
					}
				}
				return CmdResult{Output: "installed"}
			}
			return CmdResult{Output: "v3.1.8"}
		}

		// 先模拟 Google CA 已绑定
		_ = st.SetSetting(context.Background(), settingGoogleCARegistered, "true")
		_ = st.SetSetting(context.Background(), settingGoogleCAEmail, "admin@example.com")

		view, err := mgr.Issue(context.Background(), IssueRequest{
			Domain:   "panel.example.com",
			Method:   MethodWebroot,
			CAServer: CAGoogle,
			Actor:    "admin",
		})
		if err != nil {
			t.Fatalf("expected skipped existing cert to succeed via install, got: %v", err)
		}
		if !sawIssueNoForce {
			t.Fatalf("default issue must NOT pass --force")
		}
		if !sawInstall {
			t.Fatalf("expected --install-cert to run after Skipping.")
		}
		if view.Status != "valid" || view.CAServer != CAGoogle || view.LastIssuedAt == "" {
			t.Fatalf("expected valid registered google cert, got: %+v", view)
		}
		if !strings.Contains(view.LastLog, "[步骤 2/3] 检测到本机已存在有效证书，跳过重复签发，直接安装并登记") {
			t.Fatalf("expected clear skip notice in log, got:\n%s", view.LastLog)
		}
	})

	t.Run("RealExitCode2ProceedsToInstall", func(t *testing.T) {
		mgr, _, runner, _ := newTestCertEnv(t, true)
		now := mgr.Now()
		certPEM, keyPEM := generateTestCertPEM(t, "dup.example.com", []string{"dup.example.com"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))

		// 生成真实的 *exec.ExitError (exit code 2)
		cmd := exec.Command("/bin/sh", "-c", "exit 2")
		exitCode2Err := cmd.Run()
		if exitCode2Err == nil {
			t.Fatalf("expected exit 2 error")
		}

		var sawInstall bool
		runner.onCall = func(c recordedCall) CmdResult {
			args := stripHomeArgs(c.args)
			if len(args) > 0 && args[0] == "--issue" {
				return CmdResult{Output: "skip renew", Err: exitCode2Err}
			}
			if len(args) > 0 && args[0] == "--install-cert" {
				sawInstall = true
				for i := 0; i < len(args)-1; i++ {
					if args[i] == "--fullchain-file" {
						_ = os.WriteFile(args[i+1], certPEM, 0o644)
					}
					if args[i] == "--key-file" {
						_ = os.WriteFile(args[i+1], keyPEM, 0o600)
					}
				}
				return CmdResult{Output: "installed"}
			}
			return CmdResult{Output: "v3.1.8"}
		}

		view, err := mgr.Issue(context.Background(), IssueRequest{
			Domain: "dup.example.com",
			Method: MethodWebroot,
			Actor:  "admin",
		})
		if err != nil {
			t.Fatalf("expected exit code 2 to proceed to install, got: %v", err)
		}
		if !sawInstall || view.Status != "valid" {
			t.Fatalf("expected installed valid cert on exit code 2, sawInstall=%v view=%+v", sawInstall, view)
		}
	})

	t.Run("RealFailureStillFails", func(t *testing.T) {
		mgr, _, runner, _ := newTestCertEnv(t, true)
		cmd := exec.Command("/bin/sh", "-c", "exit 1")
		exit1 := cmd.Run()
		runner.onCall = func(c recordedCall) CmdResult {
			args := stripHomeArgs(c.args)
			if len(args) > 0 && args[0] == "--issue" {
				return CmdResult{Output: "Invalid response from http://bad.example.com/.well-known/acme-challenge/abc: 404", Err: exit1}
			}
			return CmdResult{Output: "v3.1.8"}
		}
		if _, err := mgr.Issue(context.Background(), IssueRequest{
			Domain: "bad.example.com",
			Method: MethodWebroot,
			Actor:  "admin",
		}); err == nil {
			t.Fatalf("expected real exit code 1 failure to return error")
		}
	})

	t.Run("ForceFlagOnlyPassedWhenRequested", func(t *testing.T) {
		mgr, _, runner, _ := newTestCertEnv(t, true)
		now := mgr.Now()
		certPEM, keyPEM := generateTestCertPEM(t, "force.example.com", []string{"force.example.com"}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
		var issueArgs string
		runner.onCall = func(c recordedCall) CmdResult {
			args := stripHomeArgs(c.args)
			if len(args) > 0 && args[0] == "--issue" {
				issueArgs = strings.Join(args, " ")
				return CmdResult{Output: "issued"}
			}
			if len(args) > 0 && args[0] == "--install-cert" {
				for i := 0; i < len(args)-1; i++ {
					if args[i] == "--fullchain-file" {
						_ = os.WriteFile(args[i+1], certPEM, 0o644)
					}
					if args[i] == "--key-file" {
						_ = os.WriteFile(args[i+1], keyPEM, 0o600)
					}
				}
				return CmdResult{Output: "installed"}
			}
			return CmdResult{Output: "v3.1.8"}
		}
		if _, err := mgr.Issue(context.Background(), IssueRequest{
			Domain: "force.example.com",
			Method: MethodWebroot,
			Force:  true,
		}); err != nil {
			t.Fatalf("force issue failed: %v", err)
		}
		if !strings.Contains(issueArgs, "--force") {
			t.Fatalf("expected --force when Force=true, got: %s", issueArgs)
		}
	})
}
