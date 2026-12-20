package verify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	vpshub "github.com/meijia115/2028vpshub"
	"github.com/meijia115/2028vpshub/internal/core/config"
)

func TestEmbeddedPublicKeyValid(t *testing.T) {
	pub, err := ParsePublicKeyBase64(vpshub.PublicKeyBytes)
	if err != nil {
		t.Fatalf("embedded keys/ed25519_public.key failed to parse: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("expected 32-byte public key, got %d", len(pub))
	}
}

func TestParseRejectsPEMAndBadLengths(t *testing.T) {
	if _, err := ParsePublicKeyBase64([]byte("-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----")); err == nil {
		t.Fatal("expected PEM public key to be rejected")
	}
	if _, err := ParseSignatureBase64([]byte("-----BEGIN SIG-----\nabc\n-----END SIG-----")); err == nil {
		t.Fatal("expected PEM signature to be rejected")
	}
	short := base64.StdEncoding.EncodeToString(make([]byte, 31))
	if _, err := ParsePublicKeyBase64([]byte(short)); err == nil {
		t.Fatal("expected 31-byte public key to be rejected")
	}
	shortSig := base64.StdEncoding.EncodeToString(make([]byte, 63))
	if _, err := ParseSignatureBase64([]byte(shortSig)); err == nil {
		t.Fatal("expected 63-byte signature to be rejected")
	}
}

func TestCrossLanguageWithM0Ed25519Tool(t *testing.T) {
	toolPath := filepath.Clean(filepath.Join("..", "..", "..", "scripts", "ci", "ed25519_tool.py"))
	if _, err := os.Stat(toolPath); err != nil {
		t.Fatalf("missing M0 tool %s: %v", toolPath, err)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Fatal("python3 not available for cross-language test")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl not available for cross-language test")
	}

	for _, format := range []string{"seed32", "key64"} {
		t.Run("python_sign_go_verify_"+format, func(t *testing.T) {
			dir := t.TempDir()
			pubFile := filepath.Join(dir, "pub.key")
			privFile := filepath.Join(dir, "priv.key")
			payloadFile := filepath.Join(dir, "deps-manifest.json")
			sigFile := filepath.Join(dir, "deps-manifest.sig")

			cmd := exec.Command("python3", toolPath, "keygen", "--pub-out", pubFile, "--priv-out", privFile, "--priv-format", format)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("python keygen (%s) failed: %v\n%s", format, err, string(out))
			}

			payload := []byte("{\n  \"schema_version\": 1,\n  \"note\": \"中文字节级互验签\"\n}\n")
			if err := os.WriteFile(payloadFile, payload, 0o644); err != nil {
				t.Fatal(err)
			}

			signCmd := exec.Command("python3", toolPath, "sign", "--input", payloadFile, "--output", sigFile, "--private-key-file", privFile)
			if out, err := signCmd.CombinedOutput(); err != nil {
				t.Fatalf("python sign (%s) failed: %v\n%s", format, err, string(out))
			}

			pubRaw, _ := os.ReadFile(pubFile)
			pub, err := ParsePublicKeyBase64(pubRaw)
			if err != nil {
				t.Fatalf("Go failed to parse Python pubkey: %v", err)
			}
			if err := VerifyFile(pub, payloadFile, sigFile); err != nil {
				t.Fatalf("Go failed to verify Python Ed25519 signature (%s): %v", format, err)
			}

			// 篡改 1 字节必须失败
			tampered := append([]byte(nil), payload...)
			tampered[0] = '['
			sigRaw, _ := os.ReadFile(sigFile)
			if err := VerifyBytesBase64Sig(pub, tampered, sigRaw); err == nil {
				t.Fatal("expected tampered payload to fail verification")
			}
		})
	}

	t.Run("go_sign_python_verify", func(t *testing.T) {
		dir := t.TempDir()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		payload := []byte("{\"hello\":\"vpshub-go-to-py\"}\n")
		sig := ed25519.Sign(priv, payload)

		pubFile := filepath.Join(dir, "go_pub.key")
		payloadFile := filepath.Join(dir, "panel-manifest.json")
		sigFile := filepath.Join(dir, "panel-manifest.sig")

		_ = os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644)
		_ = os.WriteFile(payloadFile, payload, 0o644)
		_ = os.WriteFile(sigFile, []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644)

		verifyCmd := exec.Command("python3", toolPath, "verify", "--input", payloadFile, "--sig", sigFile, "--public-key-file", pubFile)
		if out, err := verifyCmd.CombinedOutput(); err != nil {
			t.Fatalf("Python failed to verify Go Ed25519 signature: %v\n%s", err, string(out))
		}
	})
}

func TestManifestParseAndDownloaderNoSilentFallback(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fileData := []byte("static-binary-payload-v1")
	sum := sha256.Sum256(fileData)
	shaHex := hex.EncodeToString(sum[:])

	depsJSON := []byte(`{
  "schema_version": 1,
  "generated_at": "2026-12-20T08:00:00Z",
  "release_tag": "deps-latest",
  "source_commit": "abc123",
  "signature_algorithm": "ed25519",
  "packages": [{
    "id": "xray",
    "name": "Xray-core",
    "version": "v26.11.9",
    "repo": "XTLS/Xray-core",
    "pinned": false,
    "flavor": "native",
    "assets": [{
      "arch": "amd64",
      "filename": "xray-linux-amd64.zip",
      "upstream_asset": "Xray-linux-64.zip",
      "sha256": "` + shaHex + `",
      "size_bytes": 24,
      "static_verified": true,
      "verify_method": "readelf-static",
      "alwaysdata_path": "deps/xray-linux-amd64.zip",
      "github_path": "releases/download/deps-latest/xray-linux-amd64.zip"
    }]
  }]
}`)
	depsSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, depsJSON)) + "\n"

	panelJSON := []byte(`{
  "schema_version": 1,
  "generated_at": "2026-12-20T08:00:00Z",
  "version": "v0.1.0",
  "release_tag": "v0.1.0",
  "source_commit": "abc123",
  "signature_algorithm": "ed25519",
  "install_script": {
    "filename": "install.sh",
    "sha256": "` + shaHex + `",
    "size_bytes": 24,
    "alwaysdata_path": "install.sh",
    "github_path": "releases/download/v0.1.0/install.sh"
  },
  "binaries": [{
    "arch": "amd64",
    "filename": "vpshub-linux-amd64",
    "sha256": "` + shaHex + `",
    "size_bytes": 24,
    "static_verified": true,
    "verify_method": "readelf-static",
    "alwaysdata_path": "panel/vpshub-linux-amd64",
    "github_path": "releases/download/v0.1.0/vpshub-linux-amd64"
  }]
}`)
	panelSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, panelJSON)) + "\n"

	var githubHits atomic.Int32
	alwaysdataSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/deps/deps-manifest.json":
			http.Error(w, "simulated outage", http.StatusServiceUnavailable)
		case "/panel/panel-manifest.json":
			_, _ = w.Write(panelJSON)
		case "/panel/panel-manifest.sig":
			_, _ = w.Write([]byte(panelSig))
		case "/deps/xray-linux-amd64.zip":
			_, _ = w.Write(fileData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer alwaysdataSrv.Close()

	githubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		githubHits.Add(1)
		switch r.URL.Path {
		case "/releases/download/deps-latest/deps-manifest.json":
			_, _ = w.Write(depsJSON)
		case "/releases/download/deps-latest/deps-manifest.sig":
			_, _ = w.Write([]byte(depsSig))
		default:
			http.NotFound(w, r)
		}
	}))
	defer githubSrv.Close()

	dl := NewDownloader(pub)
	dl.AlwaysdataBaseURL = alwaysdataSrv.URL
	dl.GitHubBaseURL = githubSrv.URL

	// 1. 首选 alwaysdata 失败时，绝不能静默请求 github！
	_, _, err = dl.FetchAndVerifyDepsManifest(context.Background(), config.SourceAlwaysdata)
	if err == nil {
		t.Fatal("expected SourceError from failing alwaysdata")
	}
	var srcErr *SourceError
	if !errors.As(err, &srcErr) || srcErr.Source != config.SourceAlwaysdata || srcErr.SuggestedFallback != config.SourceGitHub {
		t.Fatalf("unexpected error type/content: %#v", err)
	}
	if githubHits.Load() != 0 {
		t.Fatalf("SILENT FALLBACK VIOLATION: github hit %d times when alwaysdata failed", githubHits.Load())
	}

	// 2. 用户显式选择 github 后正常验签解析
	deps, _, err := dl.FetchAndVerifyDepsManifest(context.Background(), config.SourceGitHub)
	if err != nil {
		t.Fatalf("explicit github fetch failed: %v", err)
	}
	_, asset, err := deps.FindAsset("xray", "amd64")
	if err != nil || asset.Filename != "xray-linux-amd64.zip" {
		t.Fatalf("unexpected asset: %+v err=%v", asset, err)
	}

	// 3. panel-manifest.json 拉取与验签
	pm, _, err := dl.FetchAndVerifyPanelManifest(context.Background(), config.SourceAlwaysdata)
	if err != nil {
		t.Fatalf("panel manifest fetch failed: %v", err)
	}
	if b, err := pm.FindBinary("amd64"); err != nil || b.Filename != "vpshub-linux-amd64" {
		t.Fatalf("unexpected panel binary: %+v err=%v", b, err)
	}

	// 4. 文件流式下载 + SHA-256 校验落盘
	dest := filepath.Join(t.TempDir(), "xray.zip")
	gotSHA, err := dl.DownloadAndVerifyFile(
		context.Background(),
		config.SourceAlwaysdata,
		asset.AlwaysdataPath,
		asset.GitHubPath,
		asset.SHA256,
		asset.SizeBytes,
		dest,
	)
	if err != nil || gotSHA != shaHex {
		t.Fatalf("download verify failed: sha=%s err=%v", gotSHA, err)
	}
	if !strings.HasSuffix(dest, "xray.zip") {
		t.Fatal("unreachable")
	}
}
