package main

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Profile — то, что служба берёт из файла .ovpn. Остальное отбрасывается: служба работает с правами администратора, а файл приносит обычный
// пользователь, поэтому команды и пути из профиля не должны до неё доходить.
type Profile struct {
	Host, Proto, ServerName, CA, TLSCrypt string
	Port                                  int
}

var (
	hostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	blockRe = map[string]*regexp.Regexp{
		"ca":        regexp.MustCompile(`^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----$`),
		"tls-crypt": regexp.MustCompile(`^-----BEGIN OpenVPN Static key V1-----\n[0-9a-f\n]+\n-----END OpenVPN Static key V1-----$`),
	}
	errProfile = errors.New("это не профиль MFA Gate: скачайте его в личном кабинете или попросите у администратора")
)

func ParseProfile(text string) (*Profile, error) {
	if len(text) > 64<<10 {
		return nil, errProfile
	}
	p := &Profile{Proto: "udp", Port: 1194}
	blocks := map[string]string{}
	var open string
	var body []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if open != "" {
			if line == "</"+open+">" {
				blocks[open], open, body = strings.Join(body, "\n"), "", nil
			} else if line != "" {
				body = append(body, line)
			}
			continue
		}
		if len(line) > 2 && line[0] == '<' && line[len(line)-1] == '>' {
			open = line[1 : len(line)-1]
			continue
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "remote":
			p.Host = f[1]
			if len(f) > 2 {
				p.Port, _ = strconv.Atoi(f[2])
			}
		case "proto":
			p.Proto = strings.TrimSuffix(f[1], "-client")
		case "verify-x509-name":
			p.ServerName = f[1]
		}
	}
	p.CA, p.TLSCrypt = blocks["ca"], blocks["tls-crypt"]
	if !(hostRe.MatchString(p.Host) || net.ParseIP(p.Host) != nil) || p.Port < 1 || p.Port > 65535 || (p.Proto != "udp" && p.Proto != "tcp") ||
		!nameRe.MatchString(p.ServerName) || !blockRe["ca"].MatchString(p.CA) || !blockRe["tls-crypt"].MatchString(p.TLSCrypt) {
		return nil, errProfile
	}
	return p, nil
}

// Config — конфигурация OpenVPN; передаётся процессу через stdin и не попадает на диск.
func (p *Profile) Config(management string, extra ...string) string {
	proto := p.Proto
	if proto == "tcp" {
		proto = "tcp-client"
	} else {
		extra = append(extra, "explicit-exit-notify 1")
	}
	lines := append([]string{
		"client", "dev tun", "proto " + proto, fmt.Sprintf("remote %s %d", p.Host, p.Port), "nobind", "persist-tun", "resolv-retry 20",
		"connect-timeout 10", "connect-retry 2 10", "remote-cert-tls server", "verify-x509-name " + p.ServerName + " name", "tls-version-min 1.2",
		"data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305", "auth-user-pass", "auth-retry interact", "hand-window 120",
		"setenv IV_GUI_VER MFA_Gate_" + version, "management " + management, "management-client", "management-query-passwords", "management-hold", "verb 3",
	}, extra...)
	return strings.Join(lines, "\n") + "\n<ca>\n" + p.CA + "\n</ca>\n<tls-crypt>\n" + p.TLSCrypt + "\n</tls-crypt>\n"
}
