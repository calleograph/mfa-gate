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
  test     проверить связь с MFA Gate, ключ и включён ли второй фактор
  remove   убрать второй фактор, вернуть обычный вход
  version

Ключи setup:
  --url https://mfa.example.org   адрес MFA Gate; несколько через запятую: следующий — если предыдущий не отвечает
  --key key_id:secret             ключ API (панель → «API-клиенты»)
  --ca файл                       сертификат своего удостоверяющего центра
  --unavailable deny|allow        если MFA Gate не отвечает: не пускать (по умолчанию) или пускать по паролю
  --skip-users имя,имя            кому второй фактор не нужен (запасной администратор)
  --skip-networks сеть,сеть       откуда второй фактор не спрашивать, например 192.0.2.0/24; адрес неизвестен — спрашивать`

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
			err = verify(cfg)
		}
		return err
	}
	old, oldErr := os.ReadFile(path)
	if cfg == nil {
		cfg = defaults()
	}
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.StringVar(&cfg.URL, "url", cfg.URL, "")
	fs.StringVar(&cfg.Key, "key", cfg.Key, "")
	fs.StringVar(&cfg.CA, "ca", cfg.CA, "")
	fs.StringVar(&cfg.Unavailable, "unavailable", cfg.Unavailable, "")
	skip := fs.String("skip-users", strings.Join(cfg.Skip, ","), "")
	nets := fs.String("skip-networks", strings.Join(cfg.SkipNets, ","), "")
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
	cfg.Skip, cfg.SkipNets = list(*skip), list(*nets)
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
	if strings.Contains(cfg.URL, "http://") {
		fmt.Println("Внимание: адрес без HTTPS — ключ и коды идут по сети открытым текстом. Подходит только для проверки.")
	}
	if err := saveConfig(path, cfg); err != nil {
		return err
	}
	if err := install(cfg); err != nil {
		if oldErr == nil { // вход остался прежним — и настройки должны
			err = errors.Join(err, os.WriteFile(path, old, 0o600))
		}
		return err
	}
	fmt.Println(done(cfg))
	return nil
}

func (c *Config) text() string {
	return fmt.Sprintf("# Второй фактор MFA Gate. Менять командой: mfa-gate-login setup\nurl = %s\nkey = %s\nca = %s\npassword = %s\nunavailable = %s\nskip_users = %s\nskip_groups = %s\nskip_networks = %s\nservices = %s\nkeys = %s\nconsole = %s\nsmartcard = %s\nuac = %s\n",
		c.URL, c.Key, c.CA, c.Password, c.Unavailable, strings.Join(c.Skip, ","), strings.Join(c.SkipGroups, ","), strings.Join(c.SkipNets, ","), strings.Join(c.Services, ","), c.Keys, c.Console, c.Smartcard, c.UAC)
}

// probe: несуществующий запрос. 404 — сервер на месте и ключ принят. Из нескольких адресов должен отвечать хотя бы один, остальные — не чужие.
func probe(cfg *Config) (err error) {
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	alive := false
	for _, base := range cfg.urls() {
		_, e := c.callOne(base, "GET", "access-requests/00000000-0000-0000-0000-000000000000", nil)
		switch {
		case errors.Is(e, errNotFound):
			alive = true
			fmt.Println("MFA Gate отвечает, ключ принят:", base)
		case e == nil:
			return errors.New(base + ": по этому адресу отвечает не MFA Gate")
		case !errors.Is(e, errUnavailable):
			return fmt.Errorf("%s: %w", base, e)
		default:
			err = fmt.Errorf("%s: %w", base, e)
			fmt.Println("Внимание:", err)
		}
	}
	if alive {
		return nil
	}
	return err
}
