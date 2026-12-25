package main

import (
	"bufio"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// Config — /etc/mfa-gate/login.conf или %ProgramData%\MFA Gate\login.conf: строки «ключ = значение».
type Config struct {
	URL         string
	Key         string // key_id:secret
	CA          string // путь к сертификату своего удостоверяющего центра
	Password    string // local — пароль проверила сама система; mfa-gate — проверяет MFA Gate
	Unavailable string // deny | allow: что делать, если MFA Gate не отвечает
	Skip        []string
	Keys        string // Linux: skip | mfa — вход по ключу SSH
	Console     string // Windows: skip | mfa — вход с консоли, а не по RDP
}

func loadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := &Config{Password: "local", Unavailable: "deny", Keys: "skip", Console: "skip"}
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
			c.URL = strings.TrimRight(v, "/")
		case "key":
			c.Key = v
		case "ca":
			c.CA = v
		case "password":
			c.Password = v
		case "unavailable":
			c.Unavailable = v
		case "skip_users":
			c.Skip = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
		case "keys":
			c.Keys = v
		case "console":
			c.Console = v
		default:
			return nil, fmt.Errorf("неизвестная настройка %q", k)
		}
	}
	return c, c.check()
}

func (c *Config) check() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("url: нужен адрес вида https://mfa.example.org")
	}
	if id, secret, ok := strings.Cut(c.Key, ":"); !ok || id == "" || secret == "" {
		return errors.New("key: нужны идентификатор и секрет ключа API через двоеточие")
	}
	if c.Password != "local" && c.Password != "mfa-gate" {
		return errors.New("password: local или mfa-gate")
	}
	if c.Unavailable != "deny" && c.Unavailable != "allow" {
		return errors.New("unavailable: deny или allow")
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

// skipped: учётная запись из skip_users входит без второго фактора.
func (c *Config) skipped(login string) bool {
	for _, s := range c.Skip {
		if strings.EqualFold(s, login) {
			return true
		}
	}
	return false
}
