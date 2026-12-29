//go:build !unix

package dashboard

import "errors"

func statfsAvailBytes(dir string) (uint64, error) {
	return 0, errors.New("unsupported platform")
}
