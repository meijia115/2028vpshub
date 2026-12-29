package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"golang.org/x/crypto/argon2"
)

const (
	magicHeader = "VPSHUBB1"
	formatVer   = byte(0x01)

	defaultArgonTime    uint32 = 3
	defaultArgonMemKiB  uint32 = 64 * 1024 // 64 MiB，适配 1C1G 低内存主机
	defaultArgonThreads uint8  = 1
	saltSize                   = 24
	nonceSize                  = 12
	defaultChunkSize    uint32 = 1024 * 1024 // 1 MiB 流式分块，绝不整包读入内存
	maxChunkSize        uint32 = 8 * 1024 * 1024
	headerSize                 = 8 + 1 + 3 + 4 + 4 + 1 + 3 + saltSize + 4 + nonceSize // 64 字节固定头
)

// PasswordCheckResult 描述密码复杂度校验结果。
type PasswordCheckResult struct {
	Valid      bool     `json:"valid"`
	Score      int      `json:"score"` // 0-4
	Length     int      `json:"length"`
	Categories int      `json:"categories"`
	Message    string   `json:"message"`
	Issues     []string `json:"issues,omitempty"`
}

// ValidatePassword 校验备份加密密码复杂度（至少 12 位，大小写/数字/符号至少满足 3 类）。
func ValidatePassword(pw string) PasswordCheckResult {
	res := PasswordCheckResult{
		Length: len([]rune(pw)),
	}
	if strings.TrimSpace(pw) == "" {
		res.Message = "备份密码不能为空"
		res.Issues = append(res.Issues, "请输入备份密码")
		return res
	}
	if res.Length < 12 {
		res.Issues = append(res.Issues, "长度至少 12 位")
	}
	if res.Length > 128 {
		res.Issues = append(res.Issues, "长度不能超过 128 位")
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, r := range pw {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	cats := 0
	if hasUpper {
		cats++
	}
	if hasLower {
		cats++
	}
	if hasDigit {
		cats++
	}
	if hasSymbol {
		cats++
	}
	res.Categories = cats
	if cats < 3 {
		res.Issues = append(res.Issues, "需至少包含大写字母、小写字母、数字、特殊符号中的 3 类")
	}
	score := 0
	if res.Length >= 12 {
		score++
	}
	if res.Length >= 16 {
		score++
	}
	if cats >= 3 {
		score++
	}
	if cats == 4 {
		score++
	}
	res.Score = score
	if len(res.Issues) == 0 {
		res.Valid = true
		if score >= 4 {
			res.Message = "密码强度：极强（请务必离线抄录，遗忘后无法解密）"
		} else {
			res.Message = "密码强度：合格（建议离线抄录备份密码）"
		}
	} else {
		res.Message = "密码强度不足：" + strings.Join(res.Issues, "，")
	}
	return res
}

type fileHeader struct {
	version   byte
	time      uint32
	memKiB    uint32
	threads   uint8
	salt      [saltSize]byte
	chunkSize uint32
	baseNonce [nonceSize]byte
	raw       [headerSize]byte
}

func (h *fileHeader) marshal() []byte {
	var buf [headerSize]byte
	copy(buf[0:8], magicHeader)
	buf[8] = h.version
	// buf[9:12] reserved zeros
	binary.BigEndian.PutUint32(buf[12:16], h.time)
	binary.BigEndian.PutUint32(buf[16:20], h.memKiB)
	buf[20] = h.threads
	// buf[21:24] padding zeros
	copy(buf[24:48], h.salt[:])
	binary.BigEndian.PutUint32(buf[48:52], h.chunkSize)
	copy(buf[52:64], h.baseNonce[:])
	h.raw = buf
	return buf[:]
}

func parseHeader(r io.Reader) (*fileHeader, error) {
	var raw [headerSize]byte
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, errors.New("备份文件过小或头部损坏")
		}
		return nil, err
	}
	if string(raw[0:8]) != magicHeader {
		return nil, errors.New("不是有效的 VPS Hub 加密备份包（魔数头不匹配）")
	}
	if raw[8] != formatVer {
		return nil, fmt.Errorf("不支持的备份包格式版本：%d", raw[8])
	}
	h := &fileHeader{
		version:   raw[8],
		time:      binary.BigEndian.Uint32(raw[12:16]),
		memKiB:    binary.BigEndian.Uint32(raw[16:20]),
		threads:   raw[20],
		chunkSize: binary.BigEndian.Uint32(raw[48:52]),
		raw:       raw,
	}
	copy(h.salt[:], raw[24:48])
	copy(h.baseNonce[:], raw[52:64])
	if h.time == 0 || h.time > 10 || h.memKiB < 8*1024 || h.memKiB > 128*1024 || h.threads == 0 || h.threads > 4 {
		return nil, errors.New("备份包 KDF 参数异常或超出安全范围")
	}
	if h.chunkSize == 0 || h.chunkSize > maxChunkSize {
		return nil, errors.New("备份包分块大小参数异常")
	}
	return h, nil
}

var kdfSem = make(chan struct{}, 2)

func deriveChunkAEAD(password string, h *fileHeader) (cipher.AEAD, error) {
	kdfSem <- struct{}{}
	key := argon2.IDKey([]byte(password), h.salt[:], h.time, h.memKiB, h.threads, 32)
	<-kdfSem
	block, err := aes.NewCipher(key)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func buildChunkNonce(base [nonceSize]byte, idx uint64) []byte {
	var nonce [nonceSize]byte
	copy(nonce[:], base[:])
	var idxBytes [8]byte
	binary.BigEndian.PutUint64(idxBytes[:], idx)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idxBytes[i]
	}
	return nonce[:]
}

func buildChunkAAD(hdr []byte, idx uint64, isLast byte) []byte {
	aad := make([]byte, len(hdr)+9)
	copy(aad, hdr)
	binary.BigEndian.PutUint64(aad[len(hdr):len(hdr)+8], idx)
	aad[len(hdr)+8] = isLast
	return aad
}

// EncryptStream 使用 Argon2id + 分块流式 AES-256-GCM 加密输入流，并返回密文总字节数与 SHA-256。
func EncryptStream(src io.Reader, dst io.Writer, password string, chunkSize uint32) (int64, string, error) {
	if chunkSize == 0 {
		chunkSize = defaultChunkSize
	}
	if chunkSize > maxChunkSize {
		chunkSize = maxChunkSize
	}
	if password == "" {
		return 0, "", errors.New("加密密码不能为空")
	}

	var h fileHeader
	h.version = formatVer
	h.time = defaultArgonTime
	h.memKiB = defaultArgonMemKiB
	h.threads = defaultArgonThreads
	h.chunkSize = chunkSize
	if _, err := io.ReadFull(rand.Reader, h.salt[:]); err != nil {
		return 0, "", err
	}
	if _, err := io.ReadFull(rand.Reader, h.baseNonce[:]); err != nil {
		return 0, "", err
	}
	hdrBytes := h.marshal()

	aead, err := deriveChunkAEAD(password, &h)
	if err != nil {
		return 0, "", err
	}

	hasher := sha256.New()
	mw := io.MultiWriter(dst, hasher)
	var written int64

	n, err := mw.Write(hdrBytes)
	written += int64(n)
	if err != nil {
		return written, "", err
	}

	plainBuf := make([]byte, chunkSize)
	nextBuf := make([]byte, chunkSize)
	var idx uint64

	readFullOrEOF := func(buf []byte) (int, bool, error) {
		n, err := io.ReadFull(src, buf)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return n, true, nil
		}
		if err != nil {
			return 0, false, err
		}
		return n, false, nil
	}

	curN, curEOF, err := readFullOrEOF(plainBuf)
	if err != nil {
		return written, "", err
	}

	var framePrefix [5]byte
	for {
		var isLast byte
		var nextN int
		var nextEOF bool
		if curEOF {
			isLast = 1
		} else {
			nextN, nextEOF, err = readFullOrEOF(nextBuf)
			if err != nil {
				return written, "", err
			}
			if nextN == 0 && nextEOF {
				isLast = 1
			}
		}

		nonce := buildChunkNonce(h.baseNonce, idx)
		aad := buildChunkAAD(h.raw[:], idx, isLast)
		ct := aead.Seal(nil, nonce, plainBuf[:curN], aad)

		binary.BigEndian.PutUint32(framePrefix[0:4], uint32(len(ct)))
		framePrefix[4] = isLast
		if n, err := mw.Write(framePrefix[:]); err != nil {
			return written, "", err
		} else {
			written += int64(n)
		}
		if n, err := mw.Write(ct); err != nil {
			return written, "", err
		} else {
			written += int64(n)
		}

		if isLast == 1 {
			break
		}
		idx++
		plainBuf, nextBuf = nextBuf, plainBuf
		curN, curEOF = nextN, nextEOF
	}

	return written, hex.EncodeToString(hasher.Sum(nil)), nil
}

// DecryptStream 流式解密 AES-256-GCM 分块备份包，严防密码错误、篡改与截断攻击。
func DecryptStream(src io.Reader, dst io.Writer, password string) (int64, error) {
	if password == "" {
		return 0, &BackupError{
			HTTPStatus: 400,
			Code:       ErrCodePasswordRequired,
			Message:    "请输入备份解密密码",
		}
	}
	h, err := parseHeader(src)
	if err != nil {
		return 0, err
	}
	aead, err := deriveChunkAEAD(password, h)
	if err != nil {
		return 0, err
	}

	var framePrefix [5]byte
	var idx uint64
	var total int64
	maxCT := int(h.chunkSize) + aead.Overhead()
	ctBuf := make([]byte, maxCT)

	for {
		if _, err := io.ReadFull(src, framePrefix[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return total, errors.New("备份包内容不完整（可能传输中断或被截断）")
			}
			return total, err
		}
		ctLen := binary.BigEndian.Uint32(framePrefix[0:4])
		isLast := framePrefix[4]
		if ctLen > uint32(maxCT) || (isLast != 0 && isLast != 1) {
			return total, errors.New("备份包数据块格式损坏")
		}
		ct := ctBuf[:ctLen]
		if _, err := io.ReadFull(src, ct); err != nil {
			return total, errors.New("备份包数据块读取不完整")
		}
		nonce := buildChunkNonce(h.baseNonce, idx)
		aad := buildChunkAAD(h.raw[:], idx, isLast)
		plain, err := aead.Open(nil, nonce, ct, aad)
		if err != nil {
			return total, &BackupError{
				HTTPStatus: 400,
				Code:       ErrCodeWrongPassword,
				Message:    "解密密码错误或备份包已被篡改损坏",
			}
		}
		if len(plain) > 0 {
			n, err := dst.Write(plain)
			total += int64(n)
			if err != nil {
				return total, err
			}
		}
		if isLast == 1 {
			// 确保尾部没有多余垃圾字节
			var trailing [1]byte
			if n, _ := src.Read(trailing[:]); n > 0 {
				return total, errors.New("备份包末尾存在异常附加数据")
			}
			return total, nil
		}
		idx++
	}
}

// ComputeFileSHA256 计算文件 SHA-256 十六进制摘要与字节大小。
func ComputeFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
