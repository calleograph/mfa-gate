package main

import (
	"errors"
	"fmt"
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
			if domain == "" {
				domain = "~."
			}
			resolvectl(append([]string{"dns", dev}, servers...)...)
			resolvectl("domain", dev, domain)
		}
	}
	return cmd == "dns-up" || cmd == "dns-down"
}

// полный путь: OpenVPN запускает сценарий без PATH; ошибка попадёт в журнал подключения, но не оборвёт его
func resolvectl(args ...string) {
	if out, err := exec.Command("/usr/bin/resolvectl", args...).CombinedOutput(); err != nil {
		fmt.Printf("DNS не настроен: %v %s\n", err, out)
	}
}
