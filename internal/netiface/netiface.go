package netiface

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Resolve returns the interfaces to use for multicast based on either ifaceName or localIP.
// If both are empty/invalid, it returns nil, nil meaning "let library pick".
func Resolve(ifaceName string, localIP string) ([]net.Interface, error) {
	ifaceName = strings.TrimSpace(ifaceName)
	localIP = strings.TrimSpace(localIP)

	if ifaceName == "" && localIP == "" {
		return nil, nil
	}

	if ifaceName != "" {
		ifi, err := net.InterfaceByName(ifaceName)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceName, err)
		}
		return []net.Interface{*ifi}, nil
	}

	ip, err := netip.ParseAddr(localIP)
	if err != nil {
		return nil, fmt.Errorf("local-ip %q: %w", localIP, err)
	}
	ip = ip.Unmap()

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			if p.Addr().Unmap() == ip {
				return []net.Interface{ifi}, nil
			}
		}
	}

	return nil, fmt.Errorf("no interface has address %s", ip.String())
}

