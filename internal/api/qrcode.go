package api

import (
	"encoding/base64"
	"fmt"

	qrcode "github.com/skip2/go-qrcode"
)

// GenerateQRDataURL 使用纯 Go 的 go-qrcode 离线生成高对比度 PNG 二维码 Data URL。
func GenerateQRDataURL(content string, size int) (string, error) {
	if size <= 0 {
		size = 240
	}
	pngBytes, err := qrcode.Encode(content, qrcode.Medium, size)
	if err != nil {
		return "", fmt.Errorf("生成二维码失败: %w", err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes), nil
}
