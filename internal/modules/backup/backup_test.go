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
