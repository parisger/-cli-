package main

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func main() {
	const (
		group = "224.0.0.251:5353"
		name  = "_services._dns-sd._udp.local."
	)

	var localIP string
	flag.StringVar(&localIP, "local-ip", "", "bind outgoing socket to local IPv4, e.g. 192.168.0.149")
	flag.Parse()

	bindAddr := "0.0.0.0:0"
	if strings.TrimSpace(localIP) != "" {
		ip, err := netip.ParseAddr(strings.TrimSpace(localIP))
		if err != nil {
			fatal(err)
		}
		ip = ip.Unmap()
		if !ip.Is4() {
			fatal(fmt.Errorf("local-ip must be IPv4, got %s", ip.String()))
		}
		bindAddr = ip.String() + ":0"
	}

	lc := net.ListenConfig{}
	pc, err := lc.ListenPacket(nil, "udp4", bindAddr)
	if err != nil {
		fatal(err)
	}
	defer pc.Close()

	dst, err := net.ResolveUDPAddr("udp4", group)
	if err != nil {
		fatal(err)
	}

	// Build a standard mDNS PTR query.
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypePTR)
	m.RecursionDesired = false

	b, err := m.Pack()
	if err != nil {
		fatal(err)
	}

	if _, err := pc.WriteTo(b, dst); err != nil {
		fatal(err)
	}

	fmt.Println("sent query:", name, "->", group)
	fmt.Println("listening for responses for 4s...")

	_ = pc.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, 65535)
	seen := 0

	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			fatal(err)
		}

		var resp dns.Msg
		if err := resp.Unpack(buf[:n]); err != nil {
			continue
		}
		// Only count responses containing answers/additionals.
		if len(resp.Answer) == 0 && len(resp.Extra) == 0 {
			continue
		}
		seen++
		fmt.Printf("recv #%d from %s: answers=%d extra=%d\n", seen, from.String(), len(resp.Answer), len(resp.Extra))
	}

	if seen == 0 {
		fmt.Println("result: no mDNS responses observed (0 packets with answers)")
	} else {
		fmt.Println("result: mDNS responses observed:", seen)
	}
}

func fatal(err error) {
	fmt.Println("error:", err)
	time.Sleep(50 * time.Millisecond)
	panic(err)
}

