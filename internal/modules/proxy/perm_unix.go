//go:build unix

package proxy

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func checkCertGroupAccess(svcUser, keyPath string, info os.FileInfo) string {
	mode := info.Mode().Perm()
	if mode&0o004 != 0 {
		return ""
	}
	u, err := user.Lookup(svcUser)
	if err != nil {
		return ""
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	fileUID := strconv.FormatUint(uint64(st.Uid), 10)
	fileGID := strconv.FormatUint(uint64(st.Gid), 10)
	if fileUID == u.Uid && mode&0o400 != 0 {
		return ""
	}
	if mode&0o040 != 0 {
		if gids, gerr := u.GroupIds(); gerr == nil {
			for _, g := range gids {
				if g == fileGID {
					return ""
				}
			}
		} else if u.Gid == fileGID {
			return ""
		}
	}
	return fmt.Sprintf("当前 systemd 运行用户为 %s（uid=%s），私钥 %s（权限 %04o，属主 %s:%s）可能不可读，请放开对应用户组读权限或对齐所属组", svcUser, u.Uid, keyPath, mode, fileUID, fileGID)
}
