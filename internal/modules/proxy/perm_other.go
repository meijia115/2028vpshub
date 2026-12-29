//go:build !unix

package proxy

import "os"

func checkCertGroupAccess(svcUser, keyPath string, info os.FileInfo) string {
	return ""
}
