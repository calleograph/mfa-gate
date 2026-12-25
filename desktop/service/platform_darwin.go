package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const runDir = "/var/run/mfa-gate-vpn"
const dnsKey = "State:/Network/Service/mfa-gate-vpn/DNS"

func openvpnPath() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	p := filepath.Join(filepath.Dir(self), "openvpn")
	if _, err := os.Stat(p); err != nil {
		return "", errors.New("в приложении нет openvpn — переустановите его")
	}
	return p, nil
}

func platformOptions() []string { return dnsScript() }

func platformCommand(cmd string) bool {
	switch cmd {
	case "dns-up":
		servers, domain := pushedDNS()
		if len(servers) > 0 { // пустое имя в SupplementalMatchDomains — все запросы
			scutil("d.init\nd.add ServerAddresses * " + strings.Join(servers, " ") + "\nd.add SupplementalMatchDomains * " + quote(domain) + "\nset " + dnsKey + "\n")
		}
	case "dns-down":
		scutil("remove " + dnsKey + "\n")
	default:
		return false
	}
	return true
}

func scutil(script string) {
	c := exec.Command("/usr/sbin/scutil")
	c.Stdin = strings.NewReader(script)
	c.Run()
}
