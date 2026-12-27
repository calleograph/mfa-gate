package main

import (
	"bufio"
	"crypto/x509"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// Config — /etc/mfa-gate/login.conf или %ProgramData%\MFA Gate\login.conf: строки «ключ = значение».
type Config struct {
	URL         string // один адрес или несколько через запятую: следующий — если предыдущий не отвечает
	Key         string // key_id:secret
	CA          string // путь к сертификату своего удостоверяющего центра
	Password    string // local — пароль проверила сама система; mfa-gate — проверяет MFA Gate
	Unavailable string // deny | allow: что делать, если MFA Gate не отвечает
	Skip        []string
	SkipGroups  []string // Linux: группы системы или домена
	SkipNets    []string // сети, откуда второй фактор не спрашивают
	Services    []string // Linux: ssh, sudo, su, console, desktop, xrdp
	Keys        string   // Linux: skip | mfa — вход по ключу SSH
	Console     string   // Windows: skip | mfa — вход с консоли, а не по RDP
	Smartcard   string   // Windows: deny | allow — вход по смарт-карте рядом со вторым фактором
	UAC         string   // Windows: skip | mfa — запрос пароля администратора
}

func defaults() *Config {
	return &Config{Password: "local", Unavailable: "deny", Services: []string{"ssh"}, Keys: "skip", Console: "skip", Smartcard: "deny", UAC: "skip"}
}

func list(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// commaList: в именах групп домена бывают пробелы.
func commaList(s string) (out []string) {
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (c *Config) urls() []string {
	out := list(c.URL)
	for i := range out {
		out[i] = strings.TrimRight(out[i], "/")
	}
	return out
}

func loadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := defaults()
	for s := bufio.NewScanner(f); s.Scan(); {
		line := strings.TrimSpace(strings.TrimPrefix(s.Text(), "\ufeff"))
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("непонятная строка: %s", strings.Fields(line)[0])
		}
		v = strings.TrimSpace(v)
		switch k = strings.TrimSpace(k); k {
		case "url":
			c.URL = v
		case "key":
			c.Key = v
		case "ca":
			c.CA = v
		case "password":
			c.Password = v
		case "unavailable":
			c.Unavailable = v
		case "skip_users":
			c.Skip = list(v)
		case "skip_groups":
			c.SkipGroups = commaList(v)
		case "skip_networks":
			c.SkipNets = list(v)
		case "services":
			c.Services = list(v)
		case "keys":
			c.Keys = v
		case "console":
			c.Console = v
		case "smartcard":
			c.Smartcard = v
		case "uac":
			c.UAC = v
		default:
			return nil, fmt.Errorf("неизвестная настройка %q", k)
		}
	}
	return c, c.check()
}

func (c *Config) check() error {
	urls := c.urls()
	if len(urls) == 0 {
		urls = []string{""}
	}
	for _, s := range urls {
		if u, err := url.Parse(s); err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("url: нужен адрес вида https://mfa.example.org, несколько — через запятую")
		}
	}
	c.URL = strings.Join(urls, ",")
	if id, secret, ok := strings.Cut(c.Key, ":"); !ok || id == "" || secret == "" {
		return errors.New("key: нужны идентификатор и секрет ключа API через двоеточие")
	}
	if c.Password != "local" && c.Password != "mfa-gate" {
		return errors.New("password: local или mfa-gate")
	}
	if c.Unavailable != "deny" && c.Unavailable != "allow" {
		return errors.New("unavailable: deny или allow")
	}
	for _, s := range c.SkipNets {
		if _, err := parseNet(s); err != nil {
			return fmt.Errorf("skip-networks: %q — не сеть, нужно как 192.0.2.0/24", s)
		}
	}
	return nil
}

func (c *Config) pool() (*x509.CertPool, error) {
	if c.CA == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(c.CA)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("ca: в файле нет сертификата")
	}
	return pool, nil
}

func parseNet(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err
}

// userGroups спрашивает систему, а не /etc/group: группы домена видны только через неё.
var userGroups = func(login string) []string {
	out, err := exec.Command("/usr/bin/id", "-Gnz", "--", login).Output()
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
}

func has(items []string, v string) bool {
	for _, s := range items {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

// exempt: вход без второго фактора — по учётной записи, группе или сети. Адрес с «?» назвала сама программа клиента: ему не верим.
func (c *Config) exempt(login, source string) bool {
	if has(c.Skip, login) {
		return true
	}
	if a, err := netip.ParseAddr(source); err == nil {
		for _, s := range c.SkipNets {
			if p, err := parseNet(s); err == nil && p.Contains(a.Unmap().WithZone("")) {
				return true
			}
		}
	}
	if len(c.SkipGroups) > 0 {
		for _, g := range userGroups(login) {
			if has(c.SkipGroups, g) {
				return true
			}
		}
	}
	return false
}
