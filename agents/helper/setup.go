package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const usage = `mfa-gate-login — второй фактор MFA Gate для входа на этот сервер

  setup    настроить (спросит адрес MFA Gate и ключ API) или изменить настройки
  test     проверить связь с MFA Gate и ключ
  remove   убрать второй фактор, вернуть обычный вход
  version

Ключи setup:
  --url https://mfa.example.org   адрес MFA Gate
  --key key_id:secret             ключ API (панель → «API-клиенты»)
  --ca файл                       сертификат своего удостоверяющего центра
  --unavailable deny|allow        если MFA Gate не отвечает: не пускать (по умолчанию) или пускать по паролю
  --skip-users имя,имя            кому второй фактор не нужен (запасной администратор)`

func manage(cmd string, args []string) error {
	path := configPath()
	if cmd == "remove" {
		if err := uninstall(); err != nil {
			return err
		}
		fmt.Println("Второй фактор убран, вход — как раньше. Настройки остались в", path)
		return nil
	}
	cfg, err := loadConfig(path)
	if cmd == "test" {
		if err == nil {
			err = probe(cfg)
		}
		if err == nil {
			fmt.Println("MFA Gate отвечает, ключ принят:", cfg.URL)
		}
		return err
	}
	if cfg == nil {
		cfg = &Config{Password: "local", Unavailable: "deny", Keys: "skip", Console: "skip"}
	}
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.StringVar(&cfg.URL, "url", cfg.URL, "")
	fs.StringVar(&cfg.Key, "key", cfg.Key, "")
	fs.StringVar(&cfg.CA, "ca", cfg.CA, "")
	fs.StringVar(&cfg.Unavailable, "unavailable", cfg.Unavailable, "")
	skip := fs.String("skip-users", strings.Join(cfg.Skip, ","), "")
	platformFlags(fs, cfg)
	fs.Usage = func() { fmt.Println(usage + platformUsage) }
	if err := fs.Parse(args); err != nil {
		return errors.New("проверьте ключи команды")
	}
	in := bufio.NewReader(os.Stdin)
	for _, q := range []struct {
		value *string
		text  string
	}{{&cfg.URL, "Адрес MFA Gate (https://…): "}, {&cfg.Key, "Ключ API (key_id:secret): "}} {
		if *q.value == "" {
			fmt.Print(q.text)
			s, _ := in.ReadString('\n')
			*q.value = strings.TrimSpace(s)
		}
	}
	cfg.URL, cfg.Skip = strings.TrimRight(cfg.URL, "/"), strings.FieldsFunc(*skip, func(r rune) bool { return r == ',' || r == ' ' })
	if err := cfg.check(); err != nil {
		return err
	}
	if cfg.CA != "" {
		if cfg.CA, err = filepath.Abs(cfg.CA); err != nil {
			return err
		}
	}
	if err := probe(cfg); err != nil { // вход меняем, только когда связь и ключ проверены: иначе сервер закрылся бы для всех
		return fmt.Errorf("%w\nВход на сервер не изменён", err)
	}
	if strings.HasPrefix(cfg.URL, "http://") {
		fmt.Println("Внимание: адрес без HTTPS — ключ и коды идут по сети открытым текстом. Подходит только для проверки.")
	}
	if err := saveConfig(path, cfg); err != nil {
		return err
	}
	if err := install(cfg); err != nil {
		return err
	}
	fmt.Println(done)
	return nil
}

func (c *Config) text() string {
	return fmt.Sprintf("# Второй фактор MFA Gate. Менять командой: mfa-gate-login setup\nurl = %s\nkey = %s\nca = %s\npassword = %s\nunavailable = %s\nskip_users = %s\nkeys = %s\nconsole = %s\n",
		c.URL, c.Key, c.CA, c.Password, c.Unavailable, strings.Join(c.Skip, ","), c.Keys, c.Console)
}

// probe: несуществующий запрос. 404 — сервер на месте и ключ принят.
func probe(cfg *Config) error {
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	_, err = c.call("GET", "access-requests/00000000-0000-0000-0000-000000000000", nil)
	if errors.Is(err, errNotFound) {
		return nil
	}
	if err == nil {
		err = errors.New("по этому адресу отвечает не MFA Gate")
	}
	return err
}
