package main

import (
	"strings"
	"testing"
)

const goodProfile = `# Профиль VPN «Компания»
client
proto udp
remote vpn.example.org 1194
verify-x509-name mfa-gate-vpn name
<ca>
-----BEGIN CERTIFICATE-----
QUJD
-----END CERTIFICATE-----
</ca>
<tls-crypt>
-----BEGIN OpenVPN Static key V1-----
00ff
-----END OpenVPN Static key V1-----
</tls-crypt>
`

// Профиль приносит обычный пользователь, а выполняет служба с правами администратора: чужие параметры не должны пройти.
func TestProfileKeepsOnlyKnownFields(t *testing.T) {
	p, err := ParseProfile("up /tmp/evil.sh\r\nscript-security 3\nplugin /tmp/x.so\nlog /etc/passwd\n" + goodProfile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.Config("127.0.0.1 7505")
	for _, bad := range []string{"evil", "script-security", "plugin", "passwd"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("в конфигурацию попало %q", bad)
		}
	}
	if !strings.Contains(cfg, "remote vpn.example.org 1194\n") || !strings.Contains(cfg, "explicit-exit-notify") {
		t.Error(cfg)
	}
	tcp, err := ParseProfile(strings.Replace(goodProfile, "proto udp", "proto tcp", 1))
	if err != nil || strings.Contains(tcp.Config("m"), "explicit-exit-notify") || !strings.Contains(tcp.Config("m"), "proto tcp-client\n") {
		t.Error("TCP", err)
	}
	for name, bad := range map[string][2]string{
		"адрес-параметр":  {"remote vpn.example.org", "remote --up"},
		"порт":            {"1194", "99999"},
		"имя сертификата": {"mfa-gate-vpn name", "a\"b name"},
		"команда в ca":    {"QUJD", "QUJD\nup /tmp/x"},
		"команда в ключе": {"00ff", "00ff\n</tls-crypt\nup x"},
		"нет ca":          {"<ca>", "<cb>"},
		"другой протокол": {"proto udp", "proto unix"},
	} {
		if _, err := ParseProfile(strings.Replace(goodProfile, bad[0], bad[1], 1)); err == nil {
			t.Errorf("%s: профиль принят", name)
		}
	}
}

func TestChallenge(t *testing.T) {
	state, methods, _, ok := parseChallenge("CRV1:R,E:abc.push,totp:dXNlcg==:Введите код: сейчас")
	if !ok || state != "abc.push,totp" || strings.Join(methods, "+") != "push+totp" {
		t.Error(state, methods, ok)
	}
	if _, methods, _, ok = parseChallenge("CRV1:R,E:abc:dXNlcg==:Код"); !ok || methods[0] != "totp" {
		t.Error("запрос без списка способов", methods, ok)
	}
	if _, _, text, _ := parseChallenge("CRV1:R,E:abc.sms_code:dXNlcg==:Код не подошёл"); text != "Код не подошёл" {
		t.Error("код из SMS: текст сервера", text)
	}
	if _, _, _, ok = parseChallenge("Неверный логин или пароль"); ok {
		t.Error("обычный отказ принят за запрос")
	}
	if got := quote("a\"b\\c\nsignal SIGTERM"); got != `"a\"b\\csignal SIGTERM"` {
		t.Error("экранирование", got)
	}
}
