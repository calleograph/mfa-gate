//go:build !windows

package main

import (
	"fmt"
	"net"
	"os"
	"strings"
)

// pushedDNS — параметры сервера: OpenVPN передаёт их сценарию в foreign_option_1, foreign_option_2, …
func pushedDNS() (servers []string, domain string) {
	for i := 1; ; i++ {
		f := strings.Fields(os.Getenv(fmt.Sprintf("foreign_option_%d", i)))
		if len(f) == 0 {
			return
		}
		if len(f) == 3 && f[1] == "DNS" && net.ParseIP(f[2]) != nil {
			servers = append(servers, f[2])
		}
		if len(f) == 3 && f[1] == "DOMAIN" && hostRe.MatchString(f[2]) {
			domain = f[2]
		}
	}
}
