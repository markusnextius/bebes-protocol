//go:build !linux

package gateway

import (
	"errors"
	"os"
)

func OpenTUN(name string, expected [4]byte, mtu int) (*os.File, error) {
	return nil, errors.New("the reference CLI packet adapter requires Linux TUN")
}
