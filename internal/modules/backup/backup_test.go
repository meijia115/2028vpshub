package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/heavylock"
	"github.com/meijia115/2028vpshub/internal/core/store"
	"github.com/meijia115/2028vpshub/internal/modules/notify"
	"github.com/meijia115/2028vpshub/internal/modules/proxy"
	_ "modernc.org/sqlite"
)

func TestValidatePassword(t *testing.T) {
	if ValidatePassword("").Valid {
		t.Fatal("empty password should fail")
	}
	if ValidatePassword("Short1!").Valid {
		t.Fatal("short password should fail")
	}
	if ValidatePassword("onlylowercaseletters123").Valid {
		t.Fatal("only 2 categories should fail")
	}
	res := ValidatePassword("Str0ng!Backup#2026")
	if !res.Valid || res.Score < 4 {
		t.Fatalf("expected strong password valid score=4, got %+v", res)
	}
}

func TestEncryptDecryptStream_MultiChunkAndTamper(t *testing.T) {
	// > 2.5 MiB to span 3 chunks of 1 MiB
	plain := make([]byte, 2*1024*1024+512*1024+123)
	for i := range plain {
		plain[i] = byte((i*31 + 17) & 0xff)
	}
	var enc bytes.Buffer
	size, shaHex, err := EncryptStream(bytes.NewReader(plain), &enc, "Str0ng!Backup#2026", defaultChunkSize)
	if err != nil {
		t.Fatalf("EncryptStream failed: %v", err)
	}
	if size != int64(enc.Len()) || len(shaHex) != 64 {
		t.Fatalf("unexpected encrypted size/sha: size=%d len=%d sha=%s", size, enc.Len(), shaHex)
	}

	// Normal decrypt
	var out bytes.Buffer
	n, err := DecryptStream(bytes.NewReader(enc.Bytes()), &out, "Str0ng!Backup#2026")
	if err != nil {
		t.Fatalf("DecryptStream failed: %v", err)
	}
	if n != int64(len(plain)) || !bytes.Equal(out.Bytes(), plain) {
		t.Fatalf("decrypted content mismatch: got %d bytes want %d", n, len(plain))
	}

	// Wrong password fails immediately on first chunk
	out.Reset()
	if _, err := DecryptStream(bytes.NewReader(enc.Bytes()), &out, "Wrong!Password#2026"); err == nil {
		t.Fatal("wrong password should fail")
	}

	// Tampered ciphertext byte rejected
	tampered := append([]byte(nil), enc.Bytes()...)
	tampered[len(tampered)-10] ^= 0xff
	out.Reset()
	if _, err := DecryptStream(bytes.NewReader(tampered), &out, "Str0ng!Backup#2026"); err == nil {
		t.Fatal("tampered ciphertext should fail")
	}

	// Truncated stream rejected
	trunc := enc.Bytes()[:len(enc.Bytes())-50]
	out.Reset()
	if _, err := DecryptStream(bytes.NewReader(trunc), &out, "Str0ng!Backup#2026"); err == nil {
		t.Fatal("truncated ciphertext should fail")
	}
}

func TestHotBackupSQLite_WAL(t *testing.T) {
	dir := t.TempDir()
	srcDB := filepath.Join(dir, "site.sqlite3")
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(srcDB)+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE posts (id INTEGER PRIMARY KEY, title TEXT); INSERT INTO posts(title) VALUES ('hello'), ('world');`); err != nil {
		t.Fatal(err)
	}

	dstDB := filepath.Join(dir, "hot", "site.sqlite3")
	if err := HotBackupSQLite(context.Background(), srcDB, dstDB); err != nil {
		t.Fatalf("HotBackupSQLite failed: %v", err)
	}

	checkDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dstDB)+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer checkDB.Close()
	var cnt int
	if err := checkDB.QueryRow(`SELECT COUNT(*) FROM posts`).Scan(&cnt); err != nil || cnt != 2 {
		t.Fatalf("expected 2 rows in hot snapshot, got cnt=%d err=%v", cnt, err)
	}

	// ScanSQLiteFiles skips _acme
	acmeDir := filepath.Join(dir, "_acme")
	_ = os.MkdirAll(acmeDir, 0o755)
	_ = os.WriteFile(filepath.Join(acmeDir, "skip.db"), []byte("x"), 0o644)
	found, err := ScanSQLiteFiles(dir, map[string]bool{"_acme": true, "hot": true})
	if err != nil || len(found) != 1 || filepath.Base(found[0]) != "site.sqlite3" {
		t.Fatalf("unexpected ScanSQLiteFiles result: %v err=%v", found, err)
	}
}

func TestBackupAndRestore_RoundTripKeepaliveAndIPReplace(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	dataDir := filepath.Join(root, "vpshub")
	paths := Paths{
		DataDir:        dataDir,
		PanelDB:        filepath.Join(dataDir, "vpshub.db"),
		PanelTLSDir:    filepath.Join(dataDir, "tls"),
		AcmeHome:       filepath.Join(root, "acme"),
		SSLDir:         filepath.Join(root, "ssl"),
		WebRoot:        filepath.Join(root, "www"),
		Caddyfile:      filepath.Join(root, "caddy/Caddyfile"),
		PHPDir:         filepath.Join(root, "php"),
		TeldriveConfig: filepath.Join(root, "teldrive/config.toml"),
		RcloneConfig:   filepath.Join(root, "rclone/rclone.conf"),
		WebDAVEnv:      filepath.Join(root, "rclone/webdav.env"),
		OpenListConfig: filepath.Join(root, "openlist/config.json"),
		OpenListDB:     filepath.Join(root, "openlist/data.db"),
		Aria2Config:    filepath.Join(root, "aria2/aria2.conf"),
		Aria2Session:   filepath.Join(root, "aria2/aria2.session"),
		KeepaliveRoot:  filepath.Join(root, "keepalive/profiles"),
		XrayConfig:     filepath.Join(root, "xray/config.json"),
		HysteriaConfig: filepath.Join(root, "hysteria/config.yaml"),
		HysteriaNFT:    filepath.Join(root, "hysteria/hop.nft"),
		DaeConfig:      filepath.Join(root, "dae/config.dae"),
		DaeCDNDat:      filepath.Join(root, "dae/cdn.dat"),
		FirewallNFT:    filepath.Join(root, "nft/vpshub.nft"),
	}

	st, err := store.Open(paths.PanelDB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, _, _ = st.EnsureDefaults(ctx, store.Defaults{})
	_ = st.SetBoundDomain(ctx, "panel.example.com")
	_, _ = st.SaveSite(ctx, store.SiteRecord{Domain: "blog.example.com", Mode: "php", RootDir: filepath.Join(paths.WebRoot, "blog.example.com")})
	_ = st.SetSetting(ctx, proxy.MetaSettingKey, `{"server_address":"1.2.3.4","scheme":"vision"}`)
	_ = st.SetSetting(ctx, proxy.SettingKeyHysteriaMeta, `{"server_address":"1.2.3.4"}`)

	// Populate sample files
	writeSample := func(p, content string, perm os.FileMode) {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), perm); err != nil {
			t.Fatal(err)
		}
	}
	writeSample(filepath.Join(paths.WebRoot, "blog.example.com/index.php"), "<?php echo 1;", 0o644)
	writeSample(filepath.Join(paths.TeldriveConfig), "[security]\nsigning-key=\"abc\"\ndata-key=\"xyz\"\n", 0o600)
	writeSample(filepath.Join(paths.KeepaliveRoot, "task1/identity.json"), `{"user_agent":"fixed-ua"}`, 0o600)
	writeSample(filepath.Join(paths.KeepaliveRoot, "task1/Default/Cookies"), "cookie-data", 0o600)
	writeSample(filepath.Join(paths.KeepaliveRoot, "task1/Default/Cache/big.bin"), "cache-should-skip", 0o600)
	writeSample(filepath.Join(paths.DaeConfig), "global {}\n", 0o600)

	// Also put an OpenList SQLite DB
	olDB, err := sql.Open("sqlite", "file:"+filepath.ToSlash(paths.OpenListDB))
	if err == nil {
		_, _ = olDB.Exec(`CREATE TABLE kv(k TEXT); INSERT INTO kv VALUES ('openlist-ok');`)
		_ = olDB.Close()
	}

	workDir := filepath.Join(root, "work")
	_ = os.MkdirAll(workDir, 0o700)
	encPath := filepath.Join(workDir, "test"+ArchiveSuffix)

	manifest, sizeBytes, shaHex, err := BuildEncryptedBackup(ctx, BuildEncryptedBackupArgs{
		Paths:        paths,
		Store:        st,
		WorkDir:      workDir,
		OutputPath:   encPath,
		Password:     "Str0ng!Backup#2026",
		PanelVersion: "v0.5.2",
		Arch:         "amd64",
		PublicIPFn:   func(context.Context) string { return "1.2.3.4" },
	})
	if err != nil {
		t.Fatalf("BuildEncryptedBackup failed: %v", err)
	}
	if sizeBytes <= 0 || len(shaHex) != 64 || manifest.PublicIP != "1.2.3.4" {
		t.Fatalf("unexpected manifest/size/sha: %+v %d %s", manifest, sizeBytes, shaHex)
	}

	// Inspect without full extraction
	ins, err := InspectEncryptedBackup(ctx, encPath, "Str0ng!Backup#2026")
	if err != nil {
		t.Fatalf("InspectEncryptedBackup failed: %v", err)
	}
	if len(ins.Modules) != len(AllModules) {
		t.Fatalf("expected all modules in manifest, got %v", ins.Modules)
	}

	// Restore into a fresh target paths dir with selective modules + IP replacement
	newRoot := filepath.Join(root, "restored")
	newPaths := Paths{
		DataDir:        filepath.Join(newRoot, "vpshub"),
		PanelDB:        filepath.Join(newRoot, "vpshub/vpshub.db"),
		PanelTLSDir:    filepath.Join(newRoot, "vpshub/tls"),
		WebRoot:        filepath.Join(newRoot, "www"),
		KeepaliveRoot:  filepath.Join(newRoot, "keepalive/profiles"),
		TeldriveConfig: filepath.Join(newRoot, "teldrive/config.toml"),
		OpenListDB:     filepath.Join(newRoot, "openlist/data.db"),
		DaeConfig:      filepath.Join(newRoot, "dae/config.dae"),
	}

	report, err := ExecuteRestore(ctx, newPaths, st, RestoreOptions{
		ArchivePath:   encPath,
		Password:      "Str0ng!Backup#2026",
		Modules:       []string{ModKeepalive, ModDrive, ModRouting},
		ReplaceIP:     true,
		NewIPOverride: "9.8.7.6",
		StartServices: false,
	})
	if err != nil {
		t.Fatalf("ExecuteRestore failed: %v", err)
	}
	if !report.IPReplaced || report.NewIP != "9.8.7.6" {
		t.Fatalf("expected IP replaced to 9.8.7.6, got %+v", report)
	}
	// Verify sites was NOT restored (selective restore)
	if _, err := os.Stat(filepath.Join(newPaths.WebRoot, "blog.example.com/index.php")); !os.IsNotExist(err) {
		t.Fatal("unselected module sites should not be restored")
	}
	// Verify keepalive cache was excluded while identity.json & Cookies preserved
	if _, err := os.Stat(filepath.Join(newPaths.KeepaliveRoot, "task1/identity.json")); err != nil {
		t.Fatalf("keepalive identity.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(newPaths.KeepaliveRoot, "task1/Default/Cookies")); err != nil {
		t.Fatalf("keepalive Cookies missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(newPaths.KeepaliveRoot, "task1/Default/Cache/big.bin")); !os.IsNotExist(err) {
		t.Fatal("keepalive Cache/big.bin must be skipped during backup")
	}
	// Verify dae config permissions locked to 0600
	fi, err := os.Stat(newPaths.DaeConfig)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected dae config perm 0600, got %v err=%v", fi, err)
	}
	// Verify Xray/Hy2 meta updated with new IP
	rawXray, _, _ := st.GetSetting(ctx, proxy.MetaSettingKey)
	if !strings.Contains(rawXray, "9.8.7.6") {
		t.Fatalf("expected xray meta updated to 9.8.7.6, got %s", rawXray)
	}
	rawHy2, _, _ := st.GetSetting(ctx, proxy.SettingKeyHysteriaMeta)
	if !strings.Contains(rawHy2, "9.8.7.6") {
		t.Fatalf("expected hysteria meta updated to 9.8.7.6, got %s", rawHy2)
	}
	// Verify DNS checklist includes panel and blog domains
	if len(report.DNSChecklist) < 2 {
		t.Fatalf("expected DNS checklist entries, got %+v", report.DNSChecklist)
	}
}

func TestDecryptAndExtract_BlocksPathTraversal(t *testing.T) {
	dir := t.TempDir()
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "../evil.txt", Mode: 0o600, Size: 4})
	_, _ = tw.Write([]byte("boom"))
	_ = tw.Close()
	_ = gz.Close()

	encPath := filepath.Join(dir, "evil"+ArchiveSuffix)
	f, _ := os.Create(encPath)
	_, _, err := EncryptStream(&tarBuf, f, "Str0ng!Backup#2026", defaultChunkSize)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptAndExtract(context.Background(), encPath, "Str0ng!Backup#2026", filepath.Join(dir, "out")); err == nil {
		t.Fatal("expected path traversal archive to be blocked")
	}
}

func TestGitHubClient_UploadAppendLogAndPrune(t *testing.T) {
	var mu sync.Mutex
	releases := map[int64]ghRelease{}
	var nextRelID int64 = 100
	logContent := "# VPS Hub 加密备份日志\n\n| 时间 | 版本 / 文件 | 备份模块 | 大小 | SHA-256 | 状态 |\n| --- | --- | --- | --- | --- | --- |\n| old | `backup-20200101-000000` | panel | 1 KiB | `aaa` | 成功 |\n"
	deletedRels := 0

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/u/r":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"full_name": "u/r", "private": true, "default_branch": "main",
				"permissions": map[string]bool{"push": true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/u/r/releases":
			var req struct{ TagName string `json:"tag_name"` }
			_ = json.NewDecoder(r.Body).Decode(&req)
			nextRelID++
			rel := ghRelease{
				ID: nextRelID, TagName: req.TagName,
				UploadURL: srv.URL + fmt.Sprintf("/upload/%d{?name}", nextRelID),
				CreatedAt: time.Now().UTC().Format(time.RFC3339),
			}
			releases[nextRelID] = rel
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rel)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/"):
			idStr := strings.TrimPrefix(r.URL.Path, "/upload/")
			id, _ := strconv.ParseInt(idStr, 10, 64)
			b, _ := io.ReadAll(r.Body)
			rel := releases[id]
			rel.Assets = append(rel.Assets, ghAsset{ID: id + 1000, Name: r.URL.Query().Get("name"), Size: int64(len(b))})
			releases[id] = rel
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rel.Assets[0])
		case r.Method == http.MethodGet && r.URL.Path == "/repos/u/r/contents/BACKUP_LOG.md":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": "sha123", "content": base64.StdEncoding.EncodeToString([]byte(logContent)),
			})
		case r.Method == http.MethodPut && r.URL.Path == "/repos/u/r/contents/BACKUP_LOG.md":
			var req struct{ Content string `json:"content"` }
			_ = json.NewDecoder(r.Body).Decode(&req)
			dec, _ := base64.StdEncoding.DecodeString(req.Content)
			logContent = string(dec)
			_ = json.NewEncoder(w).Encode(map[string]any{"content": map[string]string{"sha": "sha456"}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/u/r/releases":
			list := make([]ghRelease, 0, len(releases))
			for _, rel := range releases {
				list = append(list, rel)
			}
			_ = json.NewEncoder(w).Encode(list)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/u/r/releases/"):
			idStr := strings.TrimPrefix(r.URL.Path, "/repos/u/r/releases/")
			id, _ := strconv.ParseInt(idStr, 10, 64)
			delete(releases, id)
			deletedRels++
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/u/r/git/refs/tags/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Seed 2 old releases
	releases[1] = ghRelease{ID: 1, TagName: "backup-20210101-000001"}
	releases[2] = ghRelease{ID: 2, TagName: "backup-20210102-000002"}

	tmp := filepath.Join(t.TempDir(), "vpshub-backup-20261220-033000-vps"+ArchiveSuffix)
	_ = os.WriteFile(tmp, []byte("encrypted-data"), 0o600)

	c := &GitHubClient{APIBase: srv.URL, HTTPClient: srv.Client()}
	cfg := GitHubConfig{Enabled: true, Owner: "u", Repo: "r", Token: "tok", LogPath: "BACKUP_LOG.md"}
	if res, err := c.TestConnection(context.Background(), cfg); err != nil || !res.Private {
		t.Fatalf("TestConnection failed: %+v %v", res, err)
	}
	_, pruned, err := c.UploadBackup(context.Background(), cfg, tmp, strings.Repeat("a", 64), 14, []string{ModPanel}, 2)
	if err != nil {
		t.Fatalf("UploadBackup failed: %v", err)
	}
	if pruned != 1 || deletedRels != 1 {
		t.Fatalf("expected 1 old release pruned, got pruned=%d deleted=%d", pruned, deletedRels)
	}
	if !strings.Contains(logContent, "backup-20200101-000000") || !strings.Contains(logContent, "backup-") {
		t.Fatalf("expected incremental append preserving old row, got:\n%s", logContent)
	}
	if strings.Count(logContent, "成功 |") < 2 {
		t.Fatalf("expected at least 2 log rows, got:\n%s", logContent)
	}
}

func makeSelfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestFTPSClient_SharedTLSSessionCacheAndOperations(t *testing.T) {
	cert := makeSelfSignedCert(t)
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	files := map[string][]byte{}
	dirs := map[string]bool{"/": true, "/backups": true}
	var dataTLSCount int
	var reusedCount int

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				writeLine := func(s string) { _, _ = fmt.Fprintf(c, "%s\r\n", s) }
				writeLine("220 Mock FTPS Ready")
				br := bufio.NewReader(c)
				var dataLn net.Listener
				var cwd = "/"
				var rnfr string
				var useTLS bool
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimSpace(line)
					parts := strings.SplitN(line, " ", 2)
					cmd := strings.ToUpper(parts[0])
					arg := ""
					if len(parts) > 1 {
						arg = parts[1]
					}
					switch cmd {
					case "AUTH":
						writeLine("234 Proceed with TLS")
						tc := tls.Server(c, srvTLS)
						if err := tc.Handshake(); err != nil {
							return
						}
						c = tc
						br = bufio.NewReader(c)
						useTLS = true
					case "USER":
						writeLine("331 Password required")
					case "PASS":
						writeLine("230 Login ok")
					case "PBSZ", "PROT", "TYPE":
						writeLine("200 OK")
					case "CWD":
						d := NormalizeRemoteDir(arg)
						mu.Lock()
						ok := dirs[d]
						mu.Unlock()
						if ok {
							cwd = d
							writeLine("250 CWD ok")
						} else {
							writeLine("550 Not found")
						}
					case "MKD":
						d := NormalizeRemoteDir(arg)
						mu.Lock()
						dirs[d] = true
						mu.Unlock()
						writeLine("257 Created")
					case "EPSV":
						dl, err := net.Listen("tcp", "127.0.0.1:0")
						if err != nil {
							writeLine("425 fail")
							continue
						}
						dataLn = dl
						p := dl.Addr().(*net.TCPAddr).Port
						writeLine(fmt.Sprintf("229 Entering Extended Passive Mode (|||%d|)", p))
					case "MLSD":
						writeLine("150 Opening data connection")
						dc, err := dataLn.Accept()
						_ = dataLn.Close()
						if err != nil {
							writeLine("425 fail")
							continue
						}
						if useTLS {
							tdc := tls.Server(dc, srvTLS)
							if err := tdc.Handshake(); err != nil {
								_ = dc.Close()
								writeLine("522 TLS fail")
								continue
							}
							mu.Lock()
							dataTLSCount++
							if tdc.ConnectionState().DidResume {
								reusedCount++
							}
							mu.Unlock()
							dc = tdc
						}
						mu.Lock()
						for d := range dirs {
							if d != "/" && filepath.ToSlash(filepath.Dir(d)) == cwd {
								_, _ = fmt.Fprintf(dc, "type=dir; %s\r\n", filepath.Base(d))
							}
						}
						for fp, b := range files {
							if filepath.ToSlash(filepath.Dir(fp)) == cwd {
								_, _ = fmt.Fprintf(dc, "type=file;size=%d; %s\r\n", len(b), filepath.Base(fp))
							}
						}
						mu.Unlock()
						_ = dc.Close()
						writeLine("226 Transfer complete")
					case "STOR":
						writeLine("150 Opening data connection")
						dc, err := dataLn.Accept()
						_ = dataLn.Close()
						if err != nil {
							writeLine("425 fail")
							continue
						}
						if useTLS {
							tdc := tls.Server(dc, srvTLS)
							if err := tdc.Handshake(); err != nil {
								_ = dc.Close()
								writeLine("522 TLS fail")
								continue
							}
							mu.Lock()
							dataTLSCount++
							if tdc.ConnectionState().DidResume {
								reusedCount++
							}
							mu.Unlock()
							dc = tdc
						}
						b, _ := io.ReadAll(dc)
						_ = dc.Close()
						mu.Lock()
						files[NormalizeRemoteDir(arg)] = b
						mu.Unlock()
						writeLine("226 Transfer complete")
					case "RETR":
						mu.Lock()
						b, ok := files[NormalizeRemoteDir(arg)]
						mu.Unlock()
						if !ok {
							writeLine("550 Not found")
							continue
						}
						writeLine("150 Opening data connection")
						dc, err := dataLn.Accept()
						_ = dataLn.Close()
						if err != nil {
							writeLine("425 fail")
							continue
						}
						if useTLS {
							tdc := tls.Server(dc, srvTLS)
							if err := tdc.Handshake(); err != nil {
								_ = dc.Close()
								writeLine("522 TLS fail")
								continue
							}
							mu.Lock()
							dataTLSCount++
							if tdc.ConnectionState().DidResume {
								reusedCount++
							}
							mu.Unlock()
							dc = tdc
						}
						_, _ = dc.Write(b)
						_ = dc.Close()
						writeLine("226 Transfer complete")
					case "RNFR":
						rnfr = NormalizeRemoteDir(arg)
						writeLine("350 Ready")
					case "RNTO":
						rnto := NormalizeRemoteDir(arg)
						mu.Lock()
						if b, ok := files[rnfr]; ok {
							files[rnto] = b
							delete(files, rnfr)
						}
						mu.Unlock()
						writeLine("250 Renamed")
					case "DELE":
						mu.Lock()
						delete(files, NormalizeRemoteDir(arg))
						mu.Unlock()
						writeLine("250 Deleted")
					case "QUIT":
						writeLine("221 Bye")
						return
					default:
						writeLine("200 OK")
					}
				}
			}(conn)
		}
	}()

	cfg := FTPConfig{
		Enabled:            true,
		Protocol:           FTPProtoFTPS,
		Host:               "127.0.0.1",
		Port:               port,
		Username:           "user",
		Password:           "pass",
		RemoteDir:          "/backups/vpshub",
		LogPath:            "BACKUP_LOG.md",
		InsecureSkipVerify: true,
	}

	// Verify shared TLS config properties explicitly
	fc, err := dialFTP(context.Background(), cfg, 5*time.Second)
	if err != nil {
		t.Fatalf("dialFTP explicit FTPS failed: %v", err)
	}
	if fc.tlsCfg == nil || fc.tlsCfg.ClientSessionCache == nil || fc.tlsCfg.ServerName != "127.0.0.1" {
		_ = fc.Close()
		t.Fatalf("expected shared tls.Config with ClientSessionCache and ServerName, got %+v", fc.tlsCfg)
	}
	_ = fc.Close()

	dest := &FTPDest{Timeout: 5 * time.Second}
	created, err := dest.Mkdir(context.Background(), cfg, "/backups", "vpshub")
	if err != nil || created != "/backups/vpshub" {
		t.Fatalf("Mkdir failed: created=%s err=%v", created, err)
	}
	cur, subDirs, err := dest.ListDirs(context.Background(), cfg, "/backups")
	if err != nil || cur != "/backups" || len(subDirs) != 1 || subDirs[0].Name != "vpshub" {
		t.Fatalf("ListDirs failed: cur=%s dirs=%+v err=%v", cur, subDirs, err)
	}

	tmp := filepath.Join(t.TempDir(), "vpshub-backup-20261220-033000-node"+ArchiveSuffix)
	_ = os.WriteFile(tmp, []byte("secret-blob"), 0o600)
	remotePath, _, err := dest.UploadBackup(context.Background(), cfg, tmp, strings.Repeat("b", 64), 11, []string{ModPanel, ModSites}, 2)
	if err != nil {
		t.Fatalf("FTP UploadBackup failed: %v", err)
	}
	if !strings.HasSuffix(remotePath, ArchiveSuffix) {
		t.Fatalf("unexpected remote path: %s", remotePath)
	}
	mu.Lock()
	logData := string(files["/backups/vpshub/BACKUP_LOG.md"])
	tc := dataTLSCount
	rc := reusedCount
	mu.Unlock()
	if !strings.Contains(logData, "vpshub-backup-20261220-033000-node") {
		t.Fatalf("expected remote BACKUP_LOG.md updated, got:\n%s", logData)
	}
	if tc == 0 || rc == 0 {
		t.Fatalf("expected TLS session reuse on FTPS data connections, dataTLS=%d reused=%d", tc, rc)
	}
}

func TestService_HeavyLockAndAlerts(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "vpshub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	lock := heavylock.New()
	var alerts []string
	svc := NewService(st, nil, lock, t.TempDir(), "v0.5.2")
	svc.AlertFn = func(_ context.Context, ev, subj, _ string, _ ...notify.Attachment) error {
		alerts = append(alerts, ev)
		return nil
	}
	svc.FreeDiskFn = func(string) (uint64, error) { return 10 * 1024 * 1024 * 1024, nil }

	_, err = svc.SaveConfig(context.Background(), UpdateConfigRequest{
		Password:        "Str0ng!Backup#2026",
		PasswordConfirm: true,
		GitHub:          GitHubConfig{Enabled: true, Owner: "u", Repo: "r", Token: "tok"},
		FTP:             FTPConfig{Protocol: FTPProtoFTPS, Port: 21, RemoteDir: "/b"},
	})
	if err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	// Verify heavylock blocks backup while keepalive owns it
	lock.TryAcquire("keepalive", "running chromium")
	if _, err := svc.StartBackup(context.Background(), "manual", nil, "admin", "127.0.0.1"); err == nil {
		t.Fatal("expected StartBackup blocked when heavylock is held")
	}
	lock.Release("keepalive")

	// Verify config view redacts secrets
	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(snap.Config)
	if strings.Contains(string(raw), "Str0ng!Backup#2026") || strings.Contains(string(raw), `"tok"`) {
		t.Fatalf("secrets leaked in Snapshot.Config: %s", string(raw))
	}

	// Low disk triggers backup_failed alert
	svc.FreeDiskFn = func(string) (uint64, error) { return 1024, nil }
	if _, err := svc.StartBackup(context.Background(), "manual", nil, "admin", "127.0.0.1"); err == nil {
		t.Fatal("expected StartBackup blocked on low disk")
	}
	if len(alerts) == 0 || alerts[0] != notify.EventBackupFailed {
		t.Fatalf("expected backup_failed alert, got %v", alerts)
	}
}

func TestGitHubClient_EmptyRepoAutoInitAndErrorsDetail(t *testing.T) {
	var mu sync.Mutex
	hasBranch := false
	logContent := ""
	logSHA := ""
	initBeforeRelease := false
	releaseCreated := false

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/u/empty":
			size := int64(0)
			if hasBranch {
				size = 4
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"full_name": "u/empty", "private": true, "default_branch": "main", "size": size,
				"permissions": map[string]bool{"push": true},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/u/empty/branches":
			if !hasBranch {
				_ = json.NewEncoder(w).Encode([]any{})
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]string{{"name": "main"}})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/u/empty/contents/BACKUP_LOG.md":
			if logContent == "" {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sha": logSHA, "content": base64.StdEncoding.EncodeToString([]byte(logContent)),
			})
		case r.Method == http.MethodPut && r.URL.Path == "/repos/u/empty/contents/BACKUP_LOG.md":
			var req struct {
				Content string `json:"content"`
				SHA     string `json:"sha"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			dec, _ := base64.StdEncoding.DecodeString(req.Content)
			if !releaseCreated && !hasBranch {
				initBeforeRelease = true
			}
			logContent = string(dec)
			hasBranch = true
			if logSHA == "" {
				logSHA = "sha-init"
			} else {
				logSHA = "sha-next"
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"content": map[string]string{"sha": logSHA}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/u/empty/releases":
			if !hasBranch {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"message": "Validation Failed",
					"errors":  []map[string]string{{"resource": "Release", "field": "target_commitish", "code": "invalid"}},
				})
				return
			}
			releaseCreated = true
			rel := ghRelease{
				ID: 1, TagName: "backup-test",
				UploadURL: srv.URL + "/upload/1{?name}",
				CreatedAt: time.Now().UTC().Format(time.RFC3339),
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(rel)
		case r.Method == http.MethodPost && r.URL.Path == "/upload/1":
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(ghAsset{ID: 10, Name: r.URL.Query().Get("name"), Size: 5})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/u/empty/releases":
			_ = json.NewEncoder(w).Encode([]ghRelease{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := &GitHubClient{APIBase: srv.URL, HTTPClient: srv.Client()}
	cfg := GitHubConfig{Enabled: true, Owner: "u", Repo: "empty", Token: "tok", LogPath: "BACKUP_LOG.md"}

	res, err := c.TestConnection(context.Background(), cfg)
	if err != nil {
		t.Fatalf("TestConnection failed: %v", err)
	}
	if !res.Empty || !strings.Contains(res.Warning, "空仓库") {
		t.Fatalf("expected empty repo warning, got %+v", res)
	}

	tmp := filepath.Join(t.TempDir(), "vpshub-backup-20261221-050000-new"+ArchiveSuffix)
	_ = os.WriteFile(tmp, []byte("hello"), 0o600)
	if _, _, err := c.UploadBackup(context.Background(), cfg, tmp, strings.Repeat("c", 64), 5, []string{ModPanel}, 7); err != nil {
		t.Fatalf("UploadBackup on empty repo failed: %v", err)
	}
	if !initBeforeRelease || !releaseCreated || !strings.Contains(logContent, "成功 |") {
		t.Fatalf("unexpected empty-repo init flow: initBefore=%v rel=%v log=%s", initBeforeRelease, releaseCreated, logContent)
	}

	// Verify extractGHError includes errors[] details
	rawErr := []byte(`{"message":"Validation Failed","errors":[{"resource":"Release","field":"target_commitish","code":"invalid"},{"message":"extra reason"}]}`)
	got := extractGHError(rawErr)
	if !strings.Contains(got, "Validation Failed") || !strings.Contains(got, "Release.target_commitish: invalid") || !strings.Contains(got, "extra reason") {
		t.Fatalf("extractGHError lost details: %q", got)
	}
}

func TestBackupRestore_V105ManifestSchemaWALAndPerms(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	srcData := filepath.Join(root, "src-vpshub")
	srcPaths := Paths{
		DataDir:             srcData,
		PanelDB:             filepath.Join(srcData, "vpshub.db"),
		PanelTLSDir:         filepath.Join(srcData, "tls"),
		WebRoot:             filepath.Join(root, "src-www"),
		WebDAVHtpasswd:      filepath.Join(root, "src-rclone/webdav.htpasswd"),
		OpenListDB:          filepath.Join(root, "src-openlist/data.db"),
		KeepaliveRoot:       filepath.Join(root, "src-keepalive/profiles"),
		KeepalivePluginsDir: filepath.Join(root, "src-vpshub-etc/keepalive-templates"),
		HysteriaConfig:      filepath.Join(root, "src-hy2/config.yaml"),
		DaeConfig:           filepath.Join(root, "src-dae/config.dae"),
	}

	srcStore, err := store.Open(srcPaths.PanelDB)
	if err != nil {
		t.Fatal(err)
	}
	defer srcStore.Close()
	_, _, _ = srcStore.EnsureDefaults(ctx, store.Defaults{})
	if err := srcStore.UpsertKeepaliveTask(ctx, store.KeepaliveTaskRecord{
		ID:           "ka_123456",
		Name:         "test-ka",
		TemplateID:   "alwaysdata",
		Enabled:      true,
		ScheduleMode: "interval_days",
		IntervalDays: 14,
		DayOfMonth:   18,
		WindowStart:  "08:00",
		WindowEnd:    "18:00",
	}); err != nil {
		t.Fatal(err)
	}
	_, _ = srcStore.DB().ExecContext(ctx, `INSERT INTO recovery_codes(code_hash, used_at) VALUES ('hash-abc', '')`)
	_, _ = srcStore.DB().ExecContext(ctx, `INSERT INTO traffic_cycles(cycle_key, iface, accumulated_tx_bytes, last_kernel_tx_bytes, last_sampled_at, alerted_thresholds, guard_triggered, guard_action, updated_at) VALUES ('2026-12', 'eth0', 123456, 789, '2026-12-21T00:00:00Z', '[80]', 0, 'alert_only', '2026-12-21T00:00:00Z')`)

	writeFile := func(p, content string, perm os.FileMode) {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), perm); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(filepath.Join(srcPaths.PanelTLSDir, "panel.crt"), "cert", 0o644)
	writeFile(srcPaths.WebDAVHtpasswd, "openlist_dav:$2a$12$hash\n", 0o600)
	writeFile(filepath.Join(srcPaths.KeepalivePluginsDir, "custom.json"), `{"id":"custom"}`, 0o644)
	writeFile(filepath.Join(srcPaths.KeepaliveRoot, "ka_123456/identity.json"), `{"ua":"ok"}`, 0o600)
	writeFile(filepath.Join(srcPaths.KeepaliveRoot, "ka_123456/GPUPersistentCache/GPUCache/x"), "skip", 0o600)
	writeFile(filepath.Join(srcPaths.KeepaliveRoot, "ka_123456/segmentation_platform/y"), "skip", 0o600)
	writeFile(srcPaths.HysteriaConfig, "listen: :443\n", 0o600)
	writeFile(srcPaths.DaeConfig, "global {}\n", 0o600)
	// Thumbs.db non-SQLite file must NOT abort backup
	writeFile(filepath.Join(srcPaths.WebRoot, "site/Thumbs.db"), "not-a-sqlite-file", 0o644)
	writeFile(filepath.Join(srcPaths.WebRoot, "site/foo..bar.js"), "console.log(1);", 0o644)

	_ = os.MkdirAll(filepath.Dir(srcPaths.OpenListDB), 0o755)
	olDB, err := sql.Open("sqlite", encodeSQLiteFileURI(srcPaths.OpenListDB, "_pragma=journal_mode(WAL)"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := olDB.Exec(`CREATE TABLE kv(k TEXT); INSERT INTO kv VALUES ('fresh');`); err != nil {
		_ = olDB.Close()
		t.Fatal(err)
	}
	_ = olDB.Close()

	workDir := filepath.Join(root, "work")
	_ = os.MkdirAll(workDir, 0o700)
	encPath := filepath.Join(workDir, "v105"+ArchiveSuffix)
	_, _, _, err = BuildEncryptedBackup(ctx, BuildEncryptedBackupArgs{
		Paths:        srcPaths,
		Store:        srcStore,
		WorkDir:      workDir,
		OutputPath:   encPath,
		Password:     "Str0ng!Backup#2026",
		PanelVersion: "v1.0.5",
		Arch:         "fake-other-arch",
		PublicIPFn:   func(context.Context) string { return "1.1.1.1" },
	})
	if err != nil {
		t.Fatalf("BuildEncryptedBackup failed: %v", err)
	}

	// Restore into a target store with stale WAL/SHM/Journal sidecars
	dstRoot := filepath.Join(root, "dst")
	dstData := filepath.Join(dstRoot, "vpshub")
	dstPaths := Paths{
		DataDir:             dstData,
		PanelDB:             filepath.Join(dstData, "vpshub.db"),
		PanelTLSDir:         filepath.Join(dstData, "tls"),
		WebRoot:             filepath.Join(dstRoot, "www"),
		WebDAVHtpasswd:      filepath.Join(dstRoot, "rclone/webdav.htpasswd"),
		OpenListDB:          filepath.Join(dstRoot, "openlist/data.db"),
		KeepaliveRoot:       filepath.Join(dstRoot, "keepalive/profiles"),
		KeepalivePluginsDir: filepath.Join(dstRoot, "etc-vpshub/keepalive-templates"),
		HysteriaConfig:      filepath.Join(dstRoot, "hy2/config.yaml"),
		DaeConfig:           filepath.Join(dstRoot, "dae/config.dae"),
	}
	dstStore, err := store.Open(dstPaths.PanelDB)
	if err != nil {
		t.Fatal(err)
	}
	defer dstStore.Close()
	_, _, _ = dstStore.EnsureDefaults(ctx, store.Defaults{})

	writeFile(dstPaths.OpenListDB+"-wal", "stale-wal", 0o600)
	writeFile(dstPaths.OpenListDB+"-shm", "stale-shm", 0o600)
	writeFile(dstPaths.OpenListDB+"-journal", "stale-journal", 0o600)

	var stopped []string
	reloaded := false
	report, err := ExecuteRestore(ctx, dstPaths, dstStore, RestoreOptions{
		ArchivePath:   encPath,
		Password:      "Str0ng!Backup#2026",
		StartServices: true,
		StopServiceFn: func(_ context.Context, unit string) error {
			stopped = append(stopped, unit)
			return nil
		},
		DaemonReloadFn: func(context.Context) error {
			reloaded = true
			return nil
		},
		ServiceCtrlFn: func(_ context.Context, unit string) ServiceCheckItem {
			return ServiceCheckItem{Name: unit, Unit: unit, Status: "ok"}
		},
	})
	if err != nil {
		t.Fatalf("ExecuteRestore failed: %v", err)
	}
	if !report.CrossArch || !report.PanelRestartRequired || !reloaded || len(stopped) == 0 {
		t.Fatalf("unexpected report flags: cross=%v restart=%v reloaded=%v stopped=%v", report.CrossArch, report.PanelRestartRequired, reloaded, stopped)
	}

	// Verify unitsForModules uses php8.3-fpm.service
	foundPHP83 := false
	for _, sc := range report.ServiceChecks {
		if sc.Unit == "php-fpm.service" {
			t.Fatal("must use php8.3-fpm.service instead of php-fpm.service")
		}
		if sc.Unit == "php8.3-fpm.service" {
			foundPHP83 = true
		}
	}
	if !foundPHP83 {
		t.Fatalf("expected php8.3-fpm.service in service checks: %+v", report.ServiceChecks)
	}

	// Verify webdav.htpasswd (0600), keepalive template, foo..bar.js, and cache exclusions
	if fi, err := os.Stat(dstPaths.WebDAVHtpasswd); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected webdav.htpasswd perm 0600, got %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(dstPaths.KeepalivePluginsDir, "custom.json")); err != nil {
		t.Fatalf("missing restored keepalive template: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstPaths.WebRoot, "site/foo..bar.js")); err != nil {
		t.Fatalf("foo..bar.js should not be blocked by path traversal check: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstPaths.KeepaliveRoot, "ka_123456/GPUPersistentCache/GPUCache/x")); !os.IsNotExist(err) {
		t.Fatal("GPUPersistentCache must be excluded")
	}
	if _, err := os.Stat(filepath.Join(dstPaths.KeepaliveRoot, "ka_123456/segmentation_platform/y")); !os.IsNotExist(err) {
		t.Fatal("segmentation_platform must be excluded")
	}

	// Verify stale WAL/SHM/Journal deleted
	for _, suf := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Stat(dstPaths.OpenListDB + suf); !os.IsNotExist(err) {
			t.Fatalf("expected stale %s removed", suf)
		}
	}

	// Verify strict permissions
	if fi, err := os.Stat(dstPaths.HysteriaConfig); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected hysteria config 0600, got %v %v", fi, err)
	}
	if fi, err := os.Stat(dstPaths.PanelTLSDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected tls dir 0700, got %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(dstPaths.DaeConfig)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected dae dir 0700, got %v %v", fi, err)
	}

	// Verify keepalive_tasks new cols + recovery_codes + traffic_cycles merged
	task, err := dstStore.GetKeepaliveTask(ctx, "ka_123456")
	if err != nil || task.IntervalDays != 14 || task.DayOfMonth != 18 {
		t.Fatalf("expected interval_days=14 day_of_month=18, got %+v err=%v", task, err)
	}
	var rcCount, tcBytes int
	if err := dstStore.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE code_hash='hash-abc'`).Scan(&rcCount); err != nil || rcCount != 1 {
		t.Fatalf("expected recovery_codes restored, got %d err=%v", rcCount, err)
	}
	if err := dstStore.DB().QueryRowContext(ctx, `SELECT accumulated_tx_bytes FROM traffic_cycles WHERE cycle_key='2026-12'`).Scan(&tcBytes); err != nil || tcBytes != 123456 {
		t.Fatalf("expected traffic_cycles restored, got %d err=%v", tcBytes, err)
	}
}

func TestHotBackupSQLite_SpecialCharsAndThumbsDB(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "site #1?v=2")
	_ = os.MkdirAll(dir, 0o755)
	srcDB := filepath.Join(dir, "app.db")
	db, err := sql.Open("sqlite", encodeSQLiteFileURI(srcDB, "_pragma=journal_mode(WAL)"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = db.Exec(`CREATE TABLE t(v TEXT); INSERT INTO t VALUES ('ok');`)
	_ = db.Close()

	// Non-SQLite file named Thumbs.db
	_ = os.WriteFile(filepath.Join(dir, "Thumbs.db"), []byte("not sqlite"), 0o644)

	found, err := ScanSQLiteFiles(dir, nil)
	if err != nil || len(found) != 1 || filepath.Base(found[0]) != "app.db" {
		t.Fatalf("expected only real app.db, got %v err=%v", found, err)
	}
	hot := filepath.Join(t.TempDir(), "hot.db")
	if err := HotBackupSQLite(context.Background(), srcDB, hot); err != nil {
		t.Fatalf("HotBackupSQLite special chars failed: %v", err)
	}
}

func TestExecuteRestore_RollbackOnCriticalFailure(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	srcPaths := Paths{
		DataDir:    filepath.Join(root, "src"),
		PanelDB:    filepath.Join(root, "src/vpshub.db"),
		WebRoot:    filepath.Join(root, "src-www"),
		OpenListDB: filepath.Join(root, "src-openlist/data.db"),
	}
	_ = os.MkdirAll(filepath.Join(srcPaths.WebRoot, "s"), 0o755)
	_ = os.WriteFile(filepath.Join(srcPaths.WebRoot, "s/index.html"), []byte("new-version"), 0o644)
	_ = os.MkdirAll(filepath.Dir(srcPaths.OpenListDB), 0o755)
	olDB, err := sql.Open("sqlite", encodeSQLiteFileURI(srcPaths.OpenListDB, ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := olDB.Exec(`CREATE TABLE t(x TEXT);`); err != nil {
		_ = olDB.Close()
		t.Fatal(err)
	}
	_ = olDB.Close()

	encPath := filepath.Join(root, "rb"+ArchiveSuffix)
	if _, _, _, err := BuildEncryptedBackup(ctx, BuildEncryptedBackupArgs{
		Paths:      srcPaths,
		WorkDir:    filepath.Join(root, "work"),
		OutputPath: encPath,
		Password:   "Str0ng!Backup#2026",
		Modules:    []string{ModSites, ModDrive},
		PublicIPFn: func(context.Context) string { return "1.2.3.4" },
	}); err != nil {
		t.Fatal(err)
	}

	// Prepare dst with existing web file, and make OpenListDB path a directory so atomic write fails fatally
	dstPaths := Paths{
		DataDir:    filepath.Join(root, "dst"),
		PanelDB:    filepath.Join(root, "dst/vpshub.db"),
		WebRoot:    filepath.Join(root, "dst-www"),
		OpenListDB: filepath.Join(root, "dst-openlist/data.db"),
	}
	_ = os.MkdirAll(filepath.Join(dstPaths.WebRoot, "s"), 0o755)
	_ = os.WriteFile(filepath.Join(dstPaths.WebRoot, "s/index.html"), []byte("original-version"), 0o644)
	_ = os.MkdirAll(dstPaths.OpenListDB, 0o755) // causes atomic rename over dir to fail

	_, err = ExecuteRestore(ctx, dstPaths, nil, RestoreOptions{
		ArchivePath:   encPath,
		Password:      "Str0ng!Backup#2026",
		Modules:       []string{ModSites, ModDrive},
		StartServices: false,
	})
	if err == nil {
		t.Fatal("expected ExecuteRestore to fail when OpenListDB target is a directory")
	}
	got, rerr := os.ReadFile(filepath.Join(dstPaths.WebRoot, "s/index.html"))
	if rerr != nil || string(got) != "original-version" {
		t.Fatalf("expected web file rolled back to original-version, got %q err=%v", string(got), rerr)
	}
}

func TestFTPDest_Non550LogErrorPreservesHistory(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	logContent := "OLD_HISTORY_LINE\n"
	logOverwritten := false

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				writeLine := func(s string) { _, _ = fmt.Fprintf(c, "%s\r\n", s) }
				writeLine("220 Mock FTP")
				br := bufio.NewReader(c)
				var dataLn net.Listener
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					parts := strings.SplitN(strings.TrimSpace(line), " ", 2)
					cmd := strings.ToUpper(parts[0])
					arg := ""
					if len(parts) > 1 {
						arg = parts[1]
					}
					switch cmd {
					case "USER":
						writeLine("331 pw")
					case "PASS":
						writeLine("230 ok")
					case "TYPE", "CWD":
						writeLine("250 ok")
					case "EPSV":
						dl, _ := net.Listen("tcp", "127.0.0.1:0")
						dataLn = dl
						writeLine(fmt.Sprintf("229 (|||%d|)", dl.Addr().(*net.TCPAddr).Port))
					case "STOR":
						writeLine("150 go")
						dc, _ := dataLn.Accept()
						_ = dataLn.Close()
						b, _ := io.ReadAll(dc)
						_ = dc.Close()
						if strings.HasSuffix(arg, "BACKUP_LOG.md") {
							mu.Lock()
							logOverwritten = true
							logContent = string(b)
							mu.Unlock()
						}
						writeLine("226 done")
					case "RNFR":
						writeLine("350 ready")
					case "RNTO":
						writeLine("250 ok")
					case "RETR":
						// Simulate transient 425 failure (NOT 550!)
						writeLine("425 Can't open data connection")
					case "QUIT":
						writeLine("221 bye")
						return
					default:
						writeLine("200 ok")
					}
				}
			}(conn)
		}
	}()

	cfg := FTPConfig{
		Enabled:   true,
		Protocol:  FTPProtoFTP,
		Host:      "127.0.0.1",
		Port:      port,
		Username:  "u",
		Password:  "p",
		RemoteDir: "/backups",
		LogPath:   "BACKUP_LOG.md",
	}
	tmp := filepath.Join(t.TempDir(), "vpshub-backup-20261221-060000-n"+ArchiveSuffix)
	_ = os.WriteFile(tmp, []byte("blob"), 0o600)

	dest := &FTPDest{Timeout: 5 * time.Second}
	_, _, err = dest.UploadBackup(context.Background(), cfg, tmp, strings.Repeat("d", 64), 4, []string{ModPanel}, 5)
	if err == nil {
		t.Fatal("expected error when RETR BACKUP_LOG.md fails with 425")
	}
	mu.Lock()
	defer mu.Unlock()
	if logOverwritten || logContent != "OLD_HISTORY_LINE\n" {
		t.Fatalf("BACKUP_LOG.md must NOT be overwritten on non-550 error: overwritten=%v content=%q", logOverwritten, logContent)
	}
}

func TestRestorePanelDB_KeepaliveDwellCompat(t *testing.T) {
	ctx := context.Background()

	// 1. 新版源库（含 dwell_min_sec / dwell_max_sec）
	newSrcPath := filepath.Join(t.TempDir(), "new_src.db")
	newSrc, err := store.Open(newSrcPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := newSrc.UpsertKeepaliveTask(ctx, store.KeepaliveTaskRecord{
		ID:           "ka_dwell_new",
		Name:         "New Dwell Task",
		TemplateID:   "alwaysdata",
		Enabled:      true,
		ScheduleMode: "interval_days",
		IntervalDays: 15,
		DayOfMonth:   1,
		DwellMinSec:  95,
		DwellMaxSec:  320,
		WindowStart:  "08:00",
		WindowEnd:    "22:00",
	}); err != nil {
		t.Fatal(err)
	}
	_ = newSrc.Close()

	// 2. 老版源库（不含 dwell_min_sec / dwell_max_sec）
	oldSrcPath := filepath.Join(t.TempDir(), "old_src.db")
	oldSrc, err := store.Open(oldSrcPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = oldSrc.DB().ExecContext(ctx, `DROP TABLE keepalive_tasks;
		CREATE TABLE keepalive_tasks (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			template_id TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 0,
			schedule_mode TEXT NOT NULL DEFAULT 'daily',
			schedule_days_json TEXT NOT NULL DEFAULT '[]',
			interval_days INTEGER NOT NULL DEFAULT 0,
			day_of_month INTEGER NOT NULL DEFAULT 1,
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
		);
		INSERT INTO keepalive_tasks (id, name, template_id, interval_days, day_of_month, created_at, updated_at)
		VALUES ('ka_dwell_old', 'Old Schema Task', 'x10hosting', 10, 5, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	_ = oldSrc.Close()

	// 3. 最老版源库（不含 interval_days / day_of_month / dwell_*）
	oldestSrcPath := filepath.Join(t.TempDir(), "oldest_src.db")
	oldestSrc, err := store.Open(oldestSrcPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = oldestSrc.DB().ExecContext(ctx, `DROP TABLE keepalive_tasks;
		CREATE TABLE keepalive_tasks (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			template_id TEXT NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 0,
			schedule_mode TEXT NOT NULL DEFAULT 'daily',
			schedule_days_json TEXT NOT NULL DEFAULT '[]',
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
		);
		INSERT INTO keepalive_tasks (id, name, template_id, created_at, updated_at)
		VALUES ('ka_dwell_oldest', 'Oldest Schema Task', 'alwaysdata', '2025-12-01T00:00:00Z', '2025-12-01T00:00:00Z');`)
	if err != nil {
		t.Fatal(err)
	}
	_ = oldestSrc.Close()

	// 目标库
	dstPath := filepath.Join(t.TempDir(), "dst.db")
	dst, err := store.Open(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	if err := restorePanelDB(ctx, dst, newSrcPath, dstPath, ""); err != nil {
		t.Fatalf("restorePanelDB(newSrcPath) failed: %v", err)
	}
	gotNew, err := dst.GetKeepaliveTask(ctx, "ka_dwell_new")
	if err != nil || gotNew.DwellMinSec != 95 || gotNew.DwellMaxSec != 320 {
		t.Fatalf("expected new dwell 95-320 preserved, got %+v err=%v", gotNew, err)
	}

	if err := restorePanelDB(ctx, dst, oldSrcPath, dstPath, ""); err != nil {
		t.Fatalf("restorePanelDB(oldSrcPath) failed: %v", err)
	}
	gotOld, err := dst.GetKeepaliveTask(ctx, "ka_dwell_old")
	if err != nil || gotOld.IntervalDays != 10 || gotOld.DayOfMonth != 5 || gotOld.DwellMinSec != 60 || gotOld.DwellMaxSec != 600 {
		t.Fatalf("expected old task migrated with default dwell 60-600, got %+v err=%v", gotOld, err)
	}

	if err := restorePanelDB(ctx, dst, oldestSrcPath, dstPath, ""); err != nil {
		t.Fatalf("restorePanelDB(oldestSrcPath) failed: %v", err)
	}
	gotOldest, err := dst.GetKeepaliveTask(ctx, "ka_dwell_oldest")
	if err != nil || gotOldest.DwellMinSec != 60 || gotOldest.DwellMaxSec != 600 {
		t.Fatalf("expected oldest task migrated with default dwell 60-600, got %+v err=%v", gotOldest, err)
	}
}

func TestSyncSQLiteSidecarOwnership(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "blog.db")
	_ = os.WriteFile(dbPath, []byte("stub"), 0o644)
	_ = os.WriteFile(dbPath+"-wal", []byte("wal"), 0o644)
	_ = os.WriteFile(dbPath+"-shm", []byte("shm"), 0o644)

	curUID, curGID, ok := fileUIDGID(dbPath)
	if !ok {
		t.Fatal("failed to read file uid/gid")
	}

	// Same uid/gid -> no chown invoked
	var calls []string
	err := syncSQLiteSidecarOwnershipWith(dbPath, curUID, curGID, func(path string, uid, gid int) error {
		calls = append(calls, path)
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 0 {
		t.Fatalf("expected 0 chown calls when ownership matches, got %v", calls)
	}

	// Mismatched uid/gid -> chown invoked for existing -wal and -shm only (not absent -journal)
	wantUID, wantGID := curUID+1000, curGID+1000
	err = syncSQLiteSidecarOwnershipWith(dbPath, wantUID, wantGID, func(path string, uid, gid int) error {
		if uid != wantUID || gid != wantGID {
			t.Fatalf("unexpected uid:gid %d:%d for %s", uid, gid, path)
		}
		calls = append(calls, filepath.Base(path))
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(calls) != 2 || calls[0] != "blog.db-wal" || calls[1] != "blog.db-shm" {
		t.Fatalf("expected chown on [blog.db-wal blog.db-shm], got %v", calls)
	}
}

func TestNormalizeRestoredSitesOwnership(t *testing.T) {
	root := t.TempDir()
	srcWWW := filepath.Join(root, "src-www")
	webRoot := filepath.Join(root, "www")

	// Prepare archive staging tree (mirrors modules/sites/www)
	siteName := "www.070227.xyz"
	for _, rel := range []string{
		"_acme/challenge",
		siteName + "/data/blog.db",
		siteName + "/data/sessions/sess_1",
		siteName + "/uploads/photo.webp",
		siteName + "/Thumbs.db",
		siteName + "/config.php",
	} {
		p := filepath.Join(srcWWW, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("placeholder"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Prepare real SQLite database at target (simulating tar restoring 0600 snapshot)
	targetSite := filepath.Join(webRoot, siteName)
	targetDB := filepath.Join(targetSite, "data/blog.db")
	if err := os.MkdirAll(filepath.Dir(targetDB), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(targetSite, "data/sessions"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(targetSite, "uploads"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(webRoot, "_acme"), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", encodeSQLiteFileURI(targetDB, ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE posts (id INTEGER PRIMARY KEY);`); err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	_ = db.Close()
	if err := os.Chmod(targetDB, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(targetSite, "data/sessions/sess_1"), []byte("s"), 0o600)
	_ = os.WriteFile(filepath.Join(targetSite, "uploads/photo.webp"), []byte("img"), 0o644)
	_ = os.WriteFile(filepath.Join(targetSite, "Thumbs.db"), []byte("not-sqlite"), 0o644)
	_ = os.WriteFile(filepath.Join(targetSite, "config.php"), []byte("<?php"), 0o640)
	_ = os.WriteFile(filepath.Join(webRoot, "_acme/challenge"), []byte("tok"), 0o600)

	chowned := make(map[string]bool)
	err = normalizeRestoredSitesOwnershipWith(srcWWW, webRoot, 33, 33, func(path string, uid, gid int) error {
		if uid != 33 || gid != 33 {
			t.Fatalf("expected 33:33, got %d:%d for %s", uid, gid, path)
		}
		rel, rerr := filepath.Rel(webRoot, path)
		if rerr != nil {
			return rerr
		}
		chowned[filepath.ToSlash(rel)] = true
		return nil
	})
	if err != nil {
		t.Fatalf("normalizeRestoredSitesOwnershipWith failed: %v", err)
	}

	// Verify real SQLite DB became 0640 and was chowned
	if fi, err := os.Stat(targetDB); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("expected blog.db perm 0640, got %v err=%v", fi.Mode().Perm(), err)
	}
	// Verify fake Thumbs.db kept 0644
	if fi, err := os.Stat(filepath.Join(targetSite, "Thumbs.db")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("expected Thumbs.db perm 0644, got %v err=%v", fi.Mode().Perm(), err)
	}
	// Verify normal site/data/uploads dirs became 0755
	for _, relDir := range []string{siteName, siteName + "/data", siteName + "/uploads"} {
		if fi, err := os.Stat(filepath.Join(webRoot, relDir)); err != nil || fi.Mode().Perm() != 0o755 {
			t.Fatalf("expected %s perm 0755, got %v err=%v", relDir, fi.Mode().Perm(), err)
		}
	}
	// Verify existing 0750 sessions dir preserved stricter 0750
	if fi, err := os.Stat(filepath.Join(targetSite, "data/sessions")); err != nil || fi.Mode().Perm() != 0o750 {
		t.Fatalf("expected data/sessions perm 0750 preserved, got %v err=%v", fi.Mode().Perm(), err)
	}
	// Verify expected chowned targets and excluded webRoot/_acme
	for _, want := range []string{
		siteName,
		siteName + "/data",
		siteName + "/data/blog.db",
		siteName + "/data/sessions",
		siteName + "/data/sessions/sess_1",
		siteName + "/uploads",
		siteName + "/uploads/photo.webp",
		siteName + "/Thumbs.db",
		siteName + "/config.php",
	} {
		if !chowned[want] {
			t.Fatalf("expected %q to be chowned, got %v", want, chowned)
		}
	}
	if chowned["."] || chowned["_acme"] || chowned["_acme/challenge"] {
		t.Fatalf("must not chown webRoot or _acme, got %v", chowned)
	}
}

func TestScanSQLiteFiles_PropagatesUnreadableDirError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses chmod 0000 directory read errors")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.MkdirAll(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	if _, err := ScanSQLiteFiles(root, map[string]bool{"_acme": true}); err == nil {
		t.Fatal("expected ScanSQLiteFiles to return error on unreadable directory")
	}

	// BuildEncryptedBackup must propagate ScanSQLiteFiles error instead of silently ignoring it
	paths := DefaultPaths(filepath.Join(root, "vpshub"))
	paths.WebRoot = root
	_, _, _, err := BuildEncryptedBackup(context.Background(), BuildEncryptedBackupArgs{
		Paths:        paths,
		WorkDir:      t.TempDir(),
		OutputPath:   filepath.Join(t.TempDir(), "out.tar.gz.vhsb"),
		Password:     "Str0ng!Backup#2026",
		Modules:      []string{ModSites},
		PanelVersion: "test",
		Arch:         "amd64",
		PublicIPFn:   func(context.Context) string { return "127.0.0.1" },
	})
	if err == nil || !strings.Contains(err.Error(), "扫描网站 SQLite 数据库失败") {
		t.Fatalf("expected BuildEncryptedBackup to propagate scan error, got: %v", err)
	}
}
