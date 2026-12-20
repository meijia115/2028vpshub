package verify

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/meijia115/2028vpshub/internal/core/config"
)

// DepsManifest 对应 M0 生成的 deps-manifest.json 结构。
type DepsManifest struct {
	SchemaVersion      int          `json:"schema_version"`
	GeneratedAt        string       `json:"generated_at"`
	ReleaseTag         string       `json:"release_tag"`
	SourceCommit       string       `json:"source_commit"`
	SignatureAlgorithm string       `json:"signature_algorithm"`
	Packages           []DepPackage `json:"packages"`
}

// DepPackage 表示单个软件包条目。
type DepPackage struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Version string     `json:"version"`
	Repo    string     `json:"repo"`
	Pinned  bool       `json:"pinned"`
	Flavor  string     `json:"flavor"`
	Assets  []DepAsset `json:"assets"`
}

// DepAsset 表示软件包在某个架构下的具体资产。
type DepAsset struct {
	Arch           string `json:"arch"`
	Filename       string `json:"filename"`
	UpstreamAsset  string `json:"upstream_asset"`
	SHA256         string `json:"sha256"`
	SizeBytes      int64  `json:"size_bytes"`
	StaticVerified bool   `json:"static_verified"`
	VerifyMethod   string `json:"verify_method"`
	AlwaysdataPath string `json:"alwaysdata_path"`
	GitHubPath     string `json:"github_path"`
}

// PanelManifest 对应 M0 生成的 panel-manifest.json 结构。
type PanelManifest struct {
	SchemaVersion      int                `json:"schema_version"`
	GeneratedAt        string             `json:"generated_at"`
	Version            string             `json:"version"`
	ReleaseTag         string             `json:"release_tag"`
	SourceCommit       string             `json:"source_commit"`
	SignatureAlgorithm string             `json:"signature_algorithm"`
	InstallScript      PanelInstallScript `json:"install_script"`
	Binaries           []PanelBinary      `json:"binaries"`
}

// PanelInstallScript 描述一键安装脚本元数据。
type PanelInstallScript struct {
	Filename       string `json:"filename"`
	SHA256         string `json:"sha256"`
	SizeBytes      int64  `json:"size_bytes"`
	AlwaysdataPath string `json:"alwaysdata_path"`
	GitHubPath     string `json:"github_path"`
}

// PanelBinary 描述面板某架构的单文件静态二进制。
type PanelBinary struct {
	Arch           string `json:"arch"`
	Filename       string `json:"filename"`
	SHA256         string `json:"sha256"`
	SizeBytes      int64  `json:"size_bytes"`
	StaticVerified bool   `json:"static_verified"`
	VerifyMethod   string `json:"verify_method"`
	AlwaysdataPath string `json:"alwaysdata_path"`
	GitHubPath     string `json:"github_path"`
}

// ParseDepsManifest 解析并基础校验 deps-manifest.json。
func ParseDepsManifest(data []byte) (*DepsManifest, error) {
	var m DepsManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("解析 deps-manifest.json 失败: %w", err)
	}
	if m.SchemaVersion != 1 {
		return nil, fmt.Errorf("不支持的 deps-manifest schema_version: %d", m.SchemaVersion)
	}
	if strings.ToLower(m.SignatureAlgorithm) != "ed25519" {
		return nil, fmt.Errorf("不支持的签名算法: %q", m.SignatureAlgorithm)
	}
	if len(m.Packages) == 0 {
		return nil, fmt.Errorf("deps-manifest.json 中 packages 为空")
	}
	for _, p := range m.Packages {
		if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Version) == "" {
			return nil, fmt.Errorf("deps-manifest.json 存在缺少 id 或 version 的软件包")
		}
		for _, a := range p.Assets {
			if len(strings.TrimSpace(a.SHA256)) != 64 {
				return nil, fmt.Errorf("软件包 %s/%s 缺少合法 SHA-256", p.ID, a.Arch)
			}
		}
	}
	return &m, nil
}

// ParsePanelManifest 解析并基础校验 panel-manifest.json。
func ParsePanelManifest(data []byte) (*PanelManifest, error) {
	var m PanelManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("解析 panel-manifest.json 失败: %w", err)
	}
	if m.SchemaVersion != 1 {
		return nil, fmt.Errorf("不支持的 panel-manifest schema_version: %d", m.SchemaVersion)
	}
	if strings.ToLower(m.SignatureAlgorithm) != "ed25519" {
		return nil, fmt.Errorf("不支持的签名算法: %q", m.SignatureAlgorithm)
	}
	if strings.TrimSpace(m.Version) == "" {
		return nil, fmt.Errorf("panel-manifest.json 缺少 version")
	}
	if len(m.Binaries) == 0 {
		return nil, fmt.Errorf("panel-manifest.json 中 binaries 为空")
	}
	for _, b := range m.Binaries {
		if len(strings.TrimSpace(b.SHA256)) != 64 {
			return nil, fmt.Errorf("面板二进制 %s 缺少合法 SHA-256", b.Arch)
		}
	}
	return &m, nil
}

// FindAsset 查找指定软件包和架构（若无对应架构，兼容 "all" 通用包如 acme.sh）。
func (m *DepsManifest) FindAsset(pkgID, arch string) (*DepPackage, *DepAsset, error) {
	for i := range m.Packages {
		p := &m.Packages[i]
		if p.ID != pkgID {
			continue
		}
		for j := range p.Assets {
			if p.Assets[j].Arch == arch {
				return p, &p.Assets[j], nil
			}
		}
		for j := range p.Assets {
			if p.Assets[j].Arch == "all" {
				return p, &p.Assets[j], nil
			}
		}
		return p, nil, fmt.Errorf("软件包 %s 没有适配架构 %s 的资产", pkgID, arch)
	}
	return nil, nil, fmt.Errorf("清单中未找到软件包 %s", pkgID)
}

// FindBinary 查找指定架构的面板二进制信息。
func (m *PanelManifest) FindBinary(arch string) (*PanelBinary, error) {
	for i := range m.Binaries {
		if m.Binaries[i].Arch == arch {
			return &m.Binaries[i], nil
		}
	}
	return nil, fmt.Errorf("面板清单中未找到架构 %s 的二进制", arch)
}

// JoinSourceURL 将指定下载源根地址与相对路径拼接为完整 URL。
func JoinSourceURL(baseURL, relPath string) string {
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(relPath, "/")
}

// AlternateSource 返回另一可选镜像源名称，仅用于向用户提示确认，绝不自动切换。
func AlternateSource(source string) string {
	if source == config.SourceAlwaysdata {
		return config.SourceGitHub
	}
	return config.SourceAlwaysdata
}
