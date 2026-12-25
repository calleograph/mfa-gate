package main

import (
	"errors"
	"os"
	"os/exec"
)

const runDir = "/run/mfa-gate-vpn"

func openvpnPath() (string, error) {
	for _, p := range []string{"/usr/sbin/openvpn", "/usr/bin/openvpn"} {
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", errors.New("не установлен пакет openvpn")
}

func platformOptions() []string { return dnsScript() }

// dns-up вызывает OpenVPN: DNS компании действует только на интерфейсе VPN и исчезает вместе с ним.
func platformCommand(cmd string) bool {
	if cmd == "dns-up" {
		servers, domain := pushedDNS()
		dev := os.Getenv("dev")
		if len(servers) > 0 {
			exec.Command("resolvectl", append([]string{"dns", dev}, servers...)...).Run()
			if domain != "" {
				exec.Command("resolvectl", "domain", dev, domain).Run()
			} else {
				exec.Command("resolvectl", "domain", dev, "~.").Run()
			}
		}
	}
	return cmd == "dns-up" || cmd == "dns-down"
}
