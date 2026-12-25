package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	pamFile  = "/etc/pam.d/sshd"
	sshdConf = "/etc/ssh/sshd_config.d/00-mfa-gate.conf"
	begin    = "# >>> mfa-gate: второй фактор, убрать — mfa-gate-login remove"
	end      = "# <<< mfa-gate"

	platformUsage = `
  --password local|mfa-gate       кто проверяет пароль: этот сервер (по умолчанию) или MFA Gate (доменный пароль, сервер не в домене)
  --keys skip|mfa                 вход по ключу SSH: без второго фактора (по умолчанию) или тоже с ним`
	done = `
Готово: вход по SSH с паролем требует второй фактор.
НЕ ЗАКРЫВАЙТЕ это окно. Откройте второе, войдите на сервер и убедитесь, что вас пускает.
Не пускает — выполните здесь: sudo mfa-gate-login remove`
)

func platformFlags(fs *flag.FlagSet, cfg *Config) {
	fs.StringVar(&cfg.Password, "password", cfg.Password, "")
	fs.StringVar(&cfg.Keys, "keys", cfg.Keys, "")
}

func saveConfig(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return replace(path, cfg.text(), 0o600)
}

// replace пишет рядом и переименовывает: сбой посреди записи не оставит сервер без входа.
func replace(path, text string, mode os.FileMode) error {
	tmp := path + ".mfa-gate-new"
	if err := os.WriteFile(tmp, []byte(text), mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// pamWith возвращает /etc/pam.d/sshd с нашими строками вокруг общей проверки пароля; без cfg — без них.
func pamWith(text string, cfg *Config) (string, error) {
	var lines []string
	skip := false
	for _, l := range strings.Split(text, "\n") {
		if l == begin {
			skip = true
		}
		if !skip {
			lines = append(lines, l)
		}
		if l == end {
			skip = false
		}
	}
	if cfg == nil {
		return strings.Join(lines, "\n"), nil
	}
	const module = "pam_mfa_gate.so"
	for i, l := range lines {
		if f := strings.Fields(l); len(f) < 2 || !(f[0] == "@include" && f[1] == "common-auth" || f[0] == "auth" && (f[1] == "substack" || f[1] == "include")) {
			continue
		}
		before := []string{begin, "auth [success=done ignore=ignore default=die] " + module + " after_key"}
		after := []string{begin, "auth required " + module, end}
		if cfg.Password == "mfa-gate" { // пароль проверяет MFA Gate, местный не спрашиваем
			before, after = append(before, "auth [success=done default=die] "+module+" password"), nil
		}
		out := append([]string{}, lines[:i]...)
		out = append(append(append(append(out, before...), end), l), after...)
		return strings.Join(append(out, lines[i+1:]...), "\n"), nil
	}
	return "", errors.New("в " + pamFile + " нет строки common-auth — эта система не поддерживается")
}

func sshdText(cfg *Config) string {
	s := "# MFA Gate: вход с паролем идёт через PAM, где спрашивается второй фактор\nUsePAM yes\nKbdInteractiveAuthentication yes\nPasswordAuthentication no\n"
	if cfg.Keys == "mfa" {
		s += "AuthenticationMethods publickey,keyboard-interactive keyboard-interactive\n"
	}
	return s
}

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s: %s", name, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func reload() error {
	for _, unit := range []string{"ssh", "sshd"} {
		if _, err := run("systemctl", "reload-or-restart", unit+".service"); err == nil {
			return nil
		}
	}
	return errors.New("не удалось перечитать настройки sshd: systemctl reload ssh")
}

func install(cfg *Config) error {
	if cfg.Keys != "skip" && cfg.Keys != "mfa" {
		return errors.New("--keys: skip или mfa")
	}
	old, err := os.ReadFile(pamFile)
	if err != nil {
		return err
	}
	pam, err := pamWith(string(old), cfg)
	if err != nil {
		return err
	}
	prev, prevErr := os.ReadFile(sshdConf) // повторная настройка: при ошибке остаётся прежняя защита
	if err := replace(sshdConf, sshdText(cfg), 0o644); err != nil {
		return err
	}
	// другой файл настроек мог перекрыть наши строки — тогда второй фактор обошли бы обычным паролем
	eff, err := run("sshd", "-T")
	if err == nil && !(strings.Contains(eff, "\npasswordauthentication no") && strings.Contains(eff, "\nkbdinteractiveauthentication yes") && strings.Contains(eff, "\nusepam yes")) {
		err = errors.New("настройки sshd перекрыты: проверьте строку «Include /etc/ssh/sshd_config.d/*.conf» в начале /etc/ssh/sshd_config")
	}
	if err == nil {
		err = replace(pamFile, pam, 0o644)
	}
	if err != nil {
		if prevErr == nil {
			return errors.Join(err, replace(sshdConf, string(prev), 0o644))
		}
		os.Remove(sshdConf)
		return err
	}
	if err := reload(); err != nil {
		return err
	}
	if cfg.Keys == "skip" {
		fmt.Println("Вход по ключу SSH — без второго фактора. Чтобы требовать его и там: mfa-gate-login setup --keys mfa")
	}
	return nil
}

func uninstall() error {
	old, err := os.ReadFile(pamFile)
	if err != nil {
		return err
	}
	pam, _ := pamWith(string(old), nil)
	if err := replace(pamFile, pam, 0o644); err != nil {
		return err
	}
	if err := os.Remove(sshdConf); err != nil && !os.IsNotExist(err) {
		return err
	}
	return reload()
}
