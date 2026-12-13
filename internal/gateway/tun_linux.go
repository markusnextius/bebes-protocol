//go:build linux

package gateway

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"syscall"
	"unsafe"
)

// OpenTUN attaches a single queue to an existing, configured IFF_TUN|IFF_NO_PI interface.
func OpenTUN(name string, expected [4]byte, mtu int) (*os.File, error) {
	if len(name) == 0 || len(name) >= syscall.IFNAMSIZ {
		return nil, fmt.Errorf("invalid TUN interface name")
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("prepare the named TUN first: %w", err)
	}
	if iface.Flags&net.FlagUp == 0 || iface.MTU != mtu {
		return nil, fmt.Errorf("%s must be UP with MTU %d", name, mtu)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	found := false
	for _, addr := range addrs {
		ip, _, err := net.ParseCIDR(addr.String())
		if err == nil && ip.Equal(net.IP(expected[:])) {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("%s needs local address %s", name, net.IP(expected[:]))
	}
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	// struct ifreq is 40 bytes on the supported 64-bit Linux targets.
	var req [40]byte
	copy(req[:syscall.IFNAMSIZ], name)
	binary.NativeEndian.PutUint16(req[syscall.IFNAMSIZ:], syscall.IFF_TUN|syscall.IFF_NO_PI)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.TUNSETIFF, uintptr(unsafe.Pointer(&req))); errno != 0 {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("attach TUN: %w", errno)
	}
	return os.NewFile(uintptr(fd), name), nil
}
