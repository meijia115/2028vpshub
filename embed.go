package vpshub

import "embed"

// WebFS 内嵌原生 HTML/CSS/JS 前端静态资源（零构建链）。
//
//go:embed all:web
var WebFS embed.FS

// PublicKeyBytes 内嵌仓库唯一真相源 Ed25519 公钥（单行 Base64，32 字节原始公钥）。
//
//go:embed keys/ed25519_public.key
var PublicKeyBytes []byte
