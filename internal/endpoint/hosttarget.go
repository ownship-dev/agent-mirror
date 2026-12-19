package endpoint

import (
	"errors"
	"fmt"
	"net"
	"strconv"
)

// HostURL checks an endpoint's host:port is on this machine and returns its address. A remote
// address would make the agent an open relay into the owner's network.
func HostURL(target string, local func() []net.IP) (string, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return "", fmt.Errorf("host target %q: %w", target, err)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("host target %q: bad port", target)
	}
	if host == "localhost" {
		return "http://" + net.JoinHostPort("127.0.0.1", port), nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", errors.New("host target must be an IP address on this machine")
	}
	if ip.IsLoopback() {
		return "http://" + net.JoinHostPort(ip.String(), port), nil
	}
	for _, own := range local() {
		if own.Equal(ip) {
			return "http://" + net.JoinHostPort(ip.String(), port), nil
		}
	}
	return "", fmt.Errorf("host target %s is not an address of this machine", ip)
}

// LocalIPs lists the machine's own interface addresses.
func LocalIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP)
		}
	}
	return out
}
