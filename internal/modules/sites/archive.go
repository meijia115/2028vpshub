package sites

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/ulikunitz/xz"
)

const (
	// MaxArchiveUploadBytes 上传压缩包大小上限（200 MiB，兼顾 1C1G 磁盘保护）。
	MaxArchiveUploadBytes = 200 * 1024 * 1024
	// MaxSingleExtractedBytes 单个解压文件上限（100 MiB）。
	MaxSingleExtractedBytes = 100 * 1024 * 1024
	// MaxTotalExtractedBytes 解压总字节数上限（512 MiB，防解压炸弹）。
	MaxTotalExtractedBytes = 512 * 1024 * 1024
	// MaxExtractedEntries 压缩包最大条目数上限。
	MaxExtractedEntries = 20000
)

// ExtractResult 返回安全解压摘要。
type ExtractResult struct {
	FilesExtracted int    `json:"files_extracted"`
	DirsCreated    int    `json:"dirs_created"`
	BytesExtracted int64  `json:"bytes_extracted"`
	StrippedPrefix string `json:"stripped_prefix,omitempty"`
}

// SafeExtractArchive 将 .zip / .tar.gz / .tar.xz 安全解压到站点根目录 destDir：
// - 严禁 ../ 路径穿越、绝对路径、反斜杠与空字节
// - 严禁软链接、硬链接、设备文件与 FIFO
// - 智能检测并剥离单层套娃顶层目录
// - 先解压到同级临时目录校验完毕再同步落盘，出错不污染原站点
func SafeExtractArchive(archivePath, originalFilename, destDir string) (ExtractResult, error) {
	lowerName := strings.ToLower(strings.TrimSpace(originalFilename))
	switch {
	case strings.HasSuffix(lowerName, ".zip"):
		return extractZipSafe(archivePath, destDir)
	case strings.HasSuffix(lowerName, ".tar.gz"), strings.HasSuffix(lowerName, ".tgz"):
		return extractTarSafe(archivePath, destDir, "gzip")
	case strings.HasSuffix(lowerName, ".tar.xz"), strings.HasSuffix(lowerName, ".txz"):
		return extractTarSafe(archivePath, destDir, "xz")
	default:
		return ExtractResult{}, errors.New("仅支持上传 .zip、.tar.gz（.tgz）或 .tar.xz（.txz）格式的网站压缩包")
	}
}

func validateArchiveEntryPath(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("检测到非法空字节路径：%q", raw)
	}
	if strings.Contains(raw, "\\") {
		return "", fmt.Errorf("检测到非法反斜杠路径：%q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("检测到绝对路径，已拦截：%q", raw)
	}
	// 拒绝类似 C:/ 的 Windows 盘符路径
	if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
		return "", fmt.Errorf("检测到盘符绝对路径，已拦截：%q", raw)
	}
	trimmed := strings.TrimPrefix(raw, "./")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" || trimmed == "." {
		return "", nil
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", fmt.Errorf("检测到路径穿越（../），已拦截：%q", raw)
		}
		if seg == "" || seg == "." {
			continue
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("检测到越界路径，已拦截：%q", raw)
	}
	return cleaned, nil
}

// detectSingleWrapperDir 判断全部有效条目是否都共同位于同一个顶层目录下；若是，则返回该顶层目录名。
func detectSingleWrapperDir(cleanPaths []string) string {
	var top string
	hasNested := false
	for _, p := range cleanPaths {
		if p == "" {
			continue
		}
		// 忽略 macOS 常见元数据目录
		if p == "__MACOSX" || strings.HasPrefix(p, "__MACOSX/") {
			continue
		}
		slash := strings.IndexByte(p, '/')
		if slash < 0 {
			// 顶层直接出现文件/单一目录：如果是多个不同顶层项就不剥离
			if top == "" {
				top = p
			} else if top != p {
				return ""
			}
			continue
		}
		curTop := p[:slash]
		hasNested = true
		if top == "" {
			top = curTop
		} else if top != curTop {
			return ""
		}
	}
	if hasNested && top != "" {
		return top
	}
	return ""
}

func stripPrefix(cleanPath, prefix string) string {
	if prefix == "" {
		return cleanPath
	}
	if cleanPath == prefix {
		return ""
	}
	return strings.TrimPrefix(cleanPath, prefix+"/")
}

func extractZipSafe(archivePath, destDir string) (ExtractResult, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("打开 zip 压缩包失败: %w", err)
	}
	defer zr.Close()

	if len(zr.File) > MaxExtractedEntries {
		return ExtractResult{}, fmt.Errorf("压缩包条目数（%d）超过安全上限 %d", len(zr.File), MaxExtractedEntries)
	}

	var cleanPaths []string
	type validItem struct {
		zf    *zip.File
		clean string
		isDir bool
	}
	items := make([]validItem, 0, len(zr.File))
	for _, f := range zr.File {
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return ExtractResult{}, fmt.Errorf("检测到恶意符号链接，已拦截：%q", f.Name)
		}
		if mode&os.ModeDevice != 0 || mode&os.ModeNamedPipe != 0 || mode&os.ModeSocket != 0 {
			return ExtractResult{}, fmt.Errorf("检测到非法特殊文件类型，已拦截：%q", f.Name)
		}
		clean, err := validateArchiveEntryPath(f.Name)
		if err != nil {
			return ExtractResult{}, err
		}
		if clean == "" {
			continue
		}
		if clean == "__MACOSX" || strings.HasPrefix(clean, "__MACOSX/") {
			continue
		}
		cleanPaths = append(cleanPaths, clean)
		items = append(items, validItem{
			zf:    f,
			clean: clean,
			isDir: f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/"),
		})
	}

	wrapper := detectSingleWrapperDir(cleanPaths)
	stageDir, err := os.MkdirTemp(filepath.Dir(destDir), ".extract-*")
	if err != nil {
		return ExtractResult{}, fmt.Errorf("创建临时解压目录失败: %w", err)
	}
	defer os.RemoveAll(stageDir)

	var res ExtractResult
	res.StrippedPrefix = wrapper

	for _, it := range items {
		rel := stripPrefix(it.clean, wrapper)
		if rel == "" {
			continue
		}
		targetPath, err := secureJoin(stageDir, rel)
		if err != nil {
			return ExtractResult{}, err
		}
		if it.isDir {
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return ExtractResult{}, err
			}
			res.DirsCreated++
			continue
		}
		rc, err := it.zf.Open()
		if err != nil {
			return ExtractResult{}, err
		}
		written, err := writeSafeFile(targetPath, rc, &res.BytesExtracted)
		_ = rc.Close()
		if err != nil {
			return ExtractResult{}, err
		}
		res.FilesExtracted++
		_ = written
	}

	if err := syncStageIntoDest(stageDir, destDir); err != nil {
		return ExtractResult{}, err
	}
	return res, nil
}

func extractTarSafe(archivePath, destDir, compression string) (ExtractResult, error) {
	maxTarStreamBytes := int64(MaxTotalExtractedBytes) + int64(MaxExtractedEntries)*1024 + 1
	openTar := func() (*tar.Reader, *io.LimitedReader, func(), error) {
		f, err := os.Open(archivePath)
		if err != nil {
			return nil, nil, nil, err
		}
		switch compression {
		case "gzip":
			gr, err := gzip.NewReader(f)
			if err != nil {
				_ = f.Close()
				return nil, nil, nil, fmt.Errorf("解压 gzip 流失败: %w", err)
			}
			lr := &io.LimitedReader{R: gr, N: maxTarStreamBytes}
			return tar.NewReader(lr), lr, func() {
				_ = gr.Close()
				_ = f.Close()
			}, nil
		case "xz":
			xr, err := xz.NewReader(f)
			if err != nil {
				_ = f.Close()
				return nil, nil, nil, fmt.Errorf("解压 xz 流失败: %w", err)
			}
			lr := &io.LimitedReader{R: xr, N: maxTarStreamBytes}
			return tar.NewReader(lr), lr, func() {
				_ = f.Close()
			}, nil
		default:
			_ = f.Close()
			return nil, nil, nil, fmt.Errorf("不支持的压缩格式: %s", compression)
		}
	}

	// 第一遍扫描：严格校验所有条目路径、类型、单文件/总体积声明上限，并判断单层套娃前缀。
	tr, lr, closeFn, err := openTar()
	if err != nil {
		return ExtractResult{}, err
	}
	var cleanPaths []string
	count := 0
	var totalDeclaredBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if lr.N <= 0 {
			closeFn()
			return ExtractResult{}, fmt.Errorf("压缩包解压流体积超过安全上限 %d MiB", MaxTotalExtractedBytes/(1024*1024))
		}
		if err != nil {
			closeFn()
			return ExtractResult{}, fmt.Errorf("读取 tar 压缩包失败: %w", err)
		}
		count++
		if count > MaxExtractedEntries {
			closeFn()
			return ExtractResult{}, fmt.Errorf("压缩包条目数超过安全上限 %d", MaxExtractedEntries)
		}
		if err := validateTarHeader(hdr); err != nil {
			closeFn()
			return ExtractResult{}, err
		}
		if hdr.Size > MaxSingleExtractedBytes {
			closeFn()
			return ExtractResult{}, fmt.Errorf("压缩包条目 %q 声明大小超过单文件上限 %d MiB", hdr.Name, MaxSingleExtractedBytes/(1024*1024))
		}
		if hdr.Size > 0 {
			totalDeclaredBytes += hdr.Size
			if totalDeclaredBytes > MaxTotalExtractedBytes {
				closeFn()
				return ExtractResult{}, fmt.Errorf("压缩包声明总解压大小超过安全上限 %d MiB", MaxTotalExtractedBytes/(1024*1024))
			}
		}
		clean, err := validateArchiveEntryPath(hdr.Name)
		if err != nil {
			closeFn()
			return ExtractResult{}, err
		}
		if clean == "" || clean == "__MACOSX" || strings.HasPrefix(clean, "__MACOSX/") {
			continue
		}
		cleanPaths = append(cleanPaths, clean)
	}
	if lr.N <= 0 {
		closeFn()
		return ExtractResult{}, fmt.Errorf("压缩包解压流体积超过安全上限 %d MiB", MaxTotalExtractedBytes/(1024*1024))
	}
	closeFn()

	wrapper := detectSingleWrapperDir(cleanPaths)
	stageDir, err := os.MkdirTemp(filepath.Dir(destDir), ".extract-*")
	if err != nil {
		return ExtractResult{}, fmt.Errorf("创建临时解压目录失败: %w", err)
	}
	defer os.RemoveAll(stageDir)

	// 第二遍流式解压写入隔离临时目录。
	tr, _, closeFn, err = openTar()
	if err != nil {
		return ExtractResult{}, err
	}
	defer closeFn()

	var res ExtractResult
	res.StrippedPrefix = wrapper

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ExtractResult{}, fmt.Errorf("读取 tar 压缩包失败: %w", err)
		}
		if err := validateTarHeader(hdr); err != nil {
			return ExtractResult{}, err
		}
		clean, err := validateArchiveEntryPath(hdr.Name)
		if err != nil {
			return ExtractResult{}, err
		}
		if clean == "" || clean == "__MACOSX" || strings.HasPrefix(clean, "__MACOSX/") {
			continue
		}
		// 忽略 PAX 扩展头（非文件系统条目）
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		rel := stripPrefix(clean, wrapper)
		if rel == "" {
			continue
		}
		targetPath, err := secureJoin(stageDir, rel)
		if err != nil {
			return ExtractResult{}, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return ExtractResult{}, err
			}
			res.DirsCreated++
		case tar.TypeReg, tar.TypeRegA:
			if _, err := writeSafeFile(targetPath, tr, &res.BytesExtracted); err != nil {
				return ExtractResult{}, err
			}
			res.FilesExtracted++
		}
	}

	if err := syncStageIntoDest(stageDir, destDir); err != nil {
		return ExtractResult{}, err
	}
	return res, nil
}

func validateTarHeader(hdr *tar.Header) error {
	switch hdr.Typeflag {
	case tar.TypeReg, tar.TypeRegA, tar.TypeDir, tar.TypeXHeader, tar.TypeXGlobalHeader:
		return nil
	case tar.TypeSymlink:
		return fmt.Errorf("检测到恶意符号链接（symlink），已拦截：%q", hdr.Name)
	case tar.TypeLink:
		return fmt.Errorf("检测到恶意硬链接（hardlink），已拦截：%q", hdr.Name)
	default:
		return fmt.Errorf("检测到不支持的特殊文件类型（%d），已拦截：%q", hdr.Typeflag, hdr.Name)
	}
}

func secureJoin(baseDir, rel string) (string, error) {
	baseAbs, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	full := filepath.Join(baseAbs, filepath.FromSlash(rel))
	fullAbs, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	if fullAbs != baseAbs && !strings.HasPrefix(fullAbs, baseAbs+string(os.PathSeparator)) {
		return "", fmt.Errorf("解压目标路径越界，已拦截：%q", rel)
	}
	return fullAbs, nil
}

func writeSafeFile(targetPath string, r io.Reader, totalBytes *int64) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		return 0, err
	}
	out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	limited := io.LimitReader(r, MaxSingleExtractedBytes+1)
	n, err := io.Copy(out, limited)
	if err != nil {
		return 0, err
	}
	if n > MaxSingleExtractedBytes {
		return 0, fmt.Errorf("单个文件解压体积超过安全上限（%d MiB）", MaxSingleExtractedBytes/1024/1024)
	}
	*totalBytes += n
	if *totalBytes > MaxTotalExtractedBytes {
		return 0, fmt.Errorf("压缩包解压总体积超过安全上限（%d MiB）", MaxTotalExtractedBytes/1024/1024)
	}
	return n, nil
}

// syncStageIntoDest 将验证通过的临时解压内容合并写入站点根目录 /var/www/<domain>。
func syncStageIntoDest(stageDir, destDir string) error {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	return filepath.WalkDir(stageDir, func(src string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(stageDir, src)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		dst, err := secureJoin(destDir, filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		if d.IsDir() {
			if info, lerr := os.Lstat(dst); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("检测到符号链接目标目录，已拒绝写入：%s", dst)
			}
			return os.MkdirAll(dst, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if info, lerr := os.Lstat(dst); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("检测到符号链接目标文件，已拒绝覆盖：%s", dst)
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, in); err != nil {
			_ = out.Close()
			return err
		}
		return out.Close()
	})
}
