package main

import (
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

//go:embed provider.dll
var provider []byte

const (
	clsid     = "{6D1F9C52-0B7E-4B39-9D0A-5A3C8E7F4210}"
	auth      = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\`
	classKey  = `HKLM\SOFTWARE\Classes\CLSID\` + clsid
	loginKey  = `HKLM\SOFTWARE\MFA Gate\Login`
	uninstKey = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\MFA Gate Login`

	platformUsage = `
  --console skip|mfa              вход с консоли, не по RDP: обычный (по умолчанию) или тоже со вторым фактором
  --allow-smartcard=true|false    оставить на экране вход по смарт-карте; он идёт без второго фактора MFA Gate (по умолчанию скрыт)
  --uac skip|mfa                  запрос пароля администратора (UAC): обычный (по умолчанию) или тоже со вторым фактором`
	doneText = `
Готово: вход по удалённому рабочему столу требует второй фактор.
НЕ ЗАКРЫВАЙТЕ этот сеанс. Подключитесь ещё раз с другого компьютера и убедитесь, что вас пускает.
Не пускает — выполните здесь (PowerShell): & "$env:ProgramFiles\MFA Gate\mfa-gate-login.exe" remove`
)

var keys = []string{auth + `Credential Provider Filters\` + clsid, auth + `Credential Providers\` + clsid, classKey, loginKey, uninstKey}

func platformFlags(fs *flag.FlagSet, cfg *Config) {
	fs.StringVar(&cfg.Console, "console", cfg.Console, "")
	fs.StringVar(&cfg.UAC, "uac", cfg.UAC, "")
	fs.BoolFunc("allow-smartcard", "", func(s string) error {
		allow, err := strconv.ParseBool(s)
		cfg.Smartcard = map[bool]string{true: "allow", false: "deny"}[allow]
		return err
	})
}

func done(cfg *Config) string {
	if cfg.UAC == "mfa" {
		return doneText + "\nЗапрос пароля администратора (UAC) тоже требует второй фактор. Не закрывайте это окно PowerShell, пока не проверите запуск программы от имени администратора: без него remove не выполнить."
	}
	return doneText
}

func verify(*Config) error {
	if run("reg", "query", keys[0]) != nil {
		return errors.New("второй фактор не включён — выполните mfa-gate-login setup")
	}
	fmt.Println("Второй фактор включён")
	return nil
}

func flag01(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

func programDir() string { return filepath.Join(os.Getenv("ProgramFiles"), "MFA Gate") }

func run(name string, args ...string) error {
	if out, err := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", name+".exe"), args...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %s", name, strings.TrimSpace(string(out)))
	}
	return nil
}

// saveConfig: ключ API видят только SYSTEM и администраторы — каталог закрывается до записи файла.
func saveConfig(path string, cfg *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := run("icacls", dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(cfg.text()), 0o600)
}

// put заменяет файл, даже если его держит открытым процесс входа: занятый файл можно переименовать, но не перезаписать.
func put(path string, data []byte) error {
	old := path + ".old"
	os.Remove(old)
	if err := os.Rename(path, old); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.WriteFile(path, data, 0o755); err != nil {
		os.Rename(old, path)
		return err
	}
	os.Remove(old)
	return nil
}

func install(cfg *Config) error {
	if cfg.Console != "skip" && cfg.Console != "mfa" {
		return errors.New("--console: skip или mfa")
	}
	if cfg.UAC != "skip" && cfg.UAC != "mfa" {
		return errors.New("--uac: skip или mfa")
	}
	dir := programDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	exe, dll := filepath.Join(dir, "mfa-gate-login.exe"), filepath.Join(dir, "MfaGateProvider.dll")
	if !strings.EqualFold(self, exe) {
		data, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := put(exe, data); err != nil {
			return err
		}
	}
	if err := put(dll, provider); err != nil {
		return err
	}
	// фильтр прячет обычный вход, поэтому включается последним, когда поставщик уже на месте
	for _, v := range [][]string{
		{classKey, "/ve", "REG_SZ", "MFA Gate"}, {classKey + `\InprocServer32`, "/ve", "REG_SZ", dll}, {classKey + `\InprocServer32`, "ThreadingModel", "REG_SZ", "Apartment"},
		{loginKey, "Console", "REG_DWORD", flag01(cfg.Console == "mfa")}, {loginKey, "Smartcard", "REG_DWORD", flag01(cfg.Smartcard == "allow")},
		{loginKey, "UAC", "REG_DWORD", flag01(cfg.UAC == "mfa")},
		{uninstKey, "DisplayName", "REG_SZ", "MFA Gate — вход в Windows"}, {uninstKey, "DisplayVersion", "REG_SZ", version}, {uninstKey, "Publisher", "REG_SZ", "MFA Gate"},
		{uninstKey, "UninstallString", "REG_SZ", `"` + exe + `" remove`}, {uninstKey, "NoModify", "REG_DWORD", "1"},
		{keys[1], "/ve", "REG_SZ", "MFA Gate"}, {keys[0], "/ve", "REG_SZ", "MFA Gate"},
	} {
		args := []string{"add", v[0], "/f", "/t", v[2], "/d", v[3]}
		if v[1] == "/ve" {
			args = append(args, "/ve")
		} else {
			args = append(args, "/v", v[1])
		}
		if err := run("reg", args...); err != nil {
			return err
		}
	}
	if run("reg", "query", `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, "/v", "DisableRestrictedAdmin") == nil {
		fmt.Println("Внимание: в реестре задан DisableRestrictedAdmin. Если его значение 0, вход в режиме Restricted Admin идёт мимо второго фактора — удалите параметр.")
	}
	return nil
}

func uninstall() error {
	for _, k := range keys { // первым — фильтр: сразу возвращается обычный вход
		if run("reg", "query", k) != nil {
			continue
		}
		if err := run("reg", "delete", k, "/f"); err != nil {
			return err
		}
	}
	dir := programDir()
	for _, name := range []string{"MfaGateProvider.dll", "mfa-gate-login.exe"} { // занятые файлы останутся до перезагрузки, вреда от них нет
		path := filepath.Join(dir, name)
		if os.Remove(path) != nil {
			os.Rename(path, path+".old")
		}
	}
	return nil
}
