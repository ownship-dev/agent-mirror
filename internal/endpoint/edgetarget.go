package endpoint

import (
	"net"
	"net/url"
	"strconv"
)

func portOf(target string) uint32 {
	u, err := url.Parse(target)
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(u.Port())
	if p == 0 && u.Scheme == "http" {
		p = 80
	}
	return uint32(p)
}

func edgeHostPort(target string, port uint32) string {
	u, err := url.Parse(target)
	if err != nil || u.Hostname() == "" || port == 0 {
		return ""
	}
	return net.JoinHostPort(u.Hostname(), strconv.Itoa(int(port)))
}
