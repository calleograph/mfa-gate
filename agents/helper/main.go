// mfa-gate-login — второй фактор MFA Gate для входа на серверы: его запускают модуль PAM (SSH) и поставщик входа Windows (RDP).
package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

var version = "dev"

func configPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "MFA Gate", "login.conf")
	}
	return "/etc/mfa-gate/login.conf"
}

// ask — один вход. local — пароль уже проверен системой, auto — вопросы задать нельзя. Код возврата: 0 — пустить, 1 — отказать.
func ask(args []string) int {
	t := &caller{bufio.NewReader(os.Stdin), os.Stdout, has(args, "auto")}
	user, _ := t.line()
	source, _ := t.line()
	password, err := t.line()
	if err != nil || user == "" {
		return 1
	}
	cfg, err := loadConfig(configPath())
	if err == nil {
		if has(args, "local") { // этой службе пароль проверяет сама система, что бы ни стояло в настройках
			cfg.Password = "local"
		}
		if cfg.Password == "local" && cfg.exempt(user, source) {
			t.say("OK", "skip")
			return 0
		}
		var c *client
		if c, err = newClient(cfg); err == nil {
			err = login(c, t, user, source, password)
		}
	}
	if err == nil {
		t.say("OK", "mfa")
		return 0
	}
	// без проверки пароля самой системой «впустить при сбое» означало бы вход без пароля
	if errors.Is(err, errUnavailable) && cfg.Unavailable == "allow" && cfg.Password == "local" {
		fmt.Fprintln(os.Stderr, "вход без второго фактора:", err)
		t.say("OK", "unavailable")
		return 0
	}
	fmt.Fprintln(os.Stderr, user+":", err)
	t.say("DENY", err.Error())
	return 1
}

func main() {
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "ask":
		os.Exit(ask(os.Args[2:]))
	case "setup", "remove", "test":
		if err := manage(cmd, os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "ошибка:", err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
	default:
		fmt.Println(usage)
		os.Exit(2)
	}
}
