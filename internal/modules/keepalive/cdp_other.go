//go:build !unix

package keepalive

import (
	"os/exec"
	"path/filepath"
)

func configureChromiumExec(binaryPath, profileDir string, args []string, id DeviceIdentity) (*exec.Cmd, bool) {
	cmd := exec.Command(binaryPath, args...)
	cmd.Env = []string{
		"HOME=" + profileDir,
		"XDG_CACHE_HOME=" + filepath.Join(profileDir, ".cache"),
		"XDG_CONFIG_HOME=" + filepath.Join(profileDir, ".config"),
		"LANG=" + defaultLocale(id.Locale),
		"TZ=" + defaultTimezone(id.Timezone),
	}
	return cmd, false
}
