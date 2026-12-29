package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/atomic"
)

// EnsureSelfSignedCert 确保面板自签 ECDSA TLS 证书与私钥存在且有效。
// 证书严格写入 SAN（DNS: localhost + IP: 127.0.0.1, ::1 + 传入的 extraSANs + 自动探测到的本机 IP），
// 避免现代浏览器因缺少 Subject Alternative Name 报错。
func EnsureSelfSignedCert(certPath, keyPath string, extraSANs []string) (tls.Certificate, bool, error) {
	if fileExists(certPath) && fileExists(keyPath) {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err == nil {
			if len(cert.Certificate) > 0 {
				if leaf, pErr := x509.ParseCertificate(cert.Certificate[0]); pErr == nil {
					if time.Now().Add(7 * 24 * time.Hour).Before(leaf.NotAfter) {
						return cert, false, nil
					}
				}
			}
		}
	}

	certPEM, keyPEM, err := generateSelfSignedECDSACert(extraSANs)
	if err != nil {
		return tls.Certificate{}, false, err
	}

	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return tls.Certificate{}, false, fmt.Errorf("创建证书目录失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return tls.Certificate{}, false, fmt.Errorf("创建私钥目录失败: %w", err)
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    certPath,
		Content: certPEM,
		Perm:    0o644,
	}); err != nil {
		return tls.Certificate{}, false, fmt.Errorf("写入自签证书失败: %w", err)
	}
	if err := atomic.AtomicWriteAndReload(atomic.WriteOptions{
		Path:    keyPath,
		Content: keyPEM,
		Perm:    0o600,
	}); err != nil {
		return tls.Certificate{}, false, fmt.Errorf("写入自签私钥失败: %w", err)
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, false, err
	}
	return cert, true, nil
}

func generateSelfSignedECDSACert(extraSANs []string) (certPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("生成 ECDSA P-256 密钥失败: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("生成证书序列号失败: %w", err)
	}

	dnsNames, ipAddrs := collectSANs(extraSANs)
	now := time.Now().UTC()
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "VPS Hub Panel",
			Organization: []string{"VPS Hub"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("签发自签 TLS 证书失败: %w", err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("编码 ECDSA 私钥失败: %w", err)
	}

	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return certPEM, keyPEM, nil
}

func collectSANs(extraSANs []string) (dnsNames []string, ipAddrs []net.IP) {
	dnsSet := map[string]struct{}{"localhost": {}}
	ipSet := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}

	addEntry := func(raw string) {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			return
		}
		if ip := net.ParseIP(entry); ip != nil {
			ipSet[ip.String()] = ip
			return
		}
		dnsSet[strings.ToLower(entry)] = struct{}{}
	}

	for _, item := range extraSANs {
		for _, part := range strings.Split(item, ",") {
			addEntry(part)
		}
	}

	// 自动探测本机网卡 IP（跳过链路本地地址 fe80:: / 169.254.x.x）
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
				continue
			}
			ipSet[ip.String()] = ip
		}
	}

	dnsNames = make([]string, 0, len(dnsSet))
	for d := range dnsSet {
		dnsNames = append(dnsNames, d)
	}
	sort.Strings(dnsNames)

	ipKeys := make([]string, 0, len(ipSet))
	for k := range ipSet {
		ipKeys = append(ipKeys, k)
	}
	sort.Strings(ipKeys)
	ipAddrs = make([]net.IP, 0, len(ipKeys))
	for _, k := range ipKeys {
		ipAddrs = append(ipAddrs, ipSet[k])
	}
	return dnsNames, ipAddrs
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}
