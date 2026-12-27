package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const (
	pamDir = "/etc/pam.d"
	begin  = "# >>> mfa-gate: второй фактор, убрать — mfa-gate-login remove"
	end    = "# <<< mfa-gate"
	was    = "# mfa-gate, прежняя строка: "
	module = "pam_mfa_gate.so"

	platformUsage = `
  --services ssh,sudo,su,console,desktop,xrdp   где спрашивать второй фактор (по умолчанию ssh); указывайте весь набор
  --skip-groups группа,группа     группы системы или домена, которым второй фактор не нужен
  --password local|mfa-gate       кто проверяет пароль в ssh, sudo и xrdp: этот сервер (по умолчанию) или MFA Gate (доменный пароль, сервер не в домене)
  --keys skip|mfa                 вход по ключу SSH: без второго фактора (по умолчанию) или тоже с ним`
)

type service struct {
	name, title string
	files       []string // в /etc/pam.d; каких нет в системе, те пропускаются
}

var services = []service{
	{"ssh", "вход по SSH с паролем", []string{"sshd"}},
	{"sudo", "sudo", []string{"sudo", "sudo-i"}},
	{"su", "su", []string{"su", "su-l"}},
	{"console", "вход с консоли", []string{"login"}},
	{"desktop", "графический вход", []string{"gdm-password", "lightdm", "sddm", "fly-dm"}},
	{"xrdp", "удалённый рабочий стол xrdp", []string{"xrdp-sesman"}},
}

func platformFlags(fs *flag.FlagSet, cfg *Config) {
	fs.StringVar(&cfg.Password, "password", cfg.Password, "")
	fs.StringVar(&cfg.Keys, "keys", cfg.Keys, "")
	fs.Func("services", "", func(s string) error { cfg.Services = list(s); return nil })
	fs.Func("skip-groups", "", func(s string) error { cfg.SkipGroups = commaList(s); return nil })
}

func titles(cfg *Config) string {
	var out []string
	for _, s := range services {
		if slices.Contains(cfg.Services, s.name) {
			out = append(out, s.title)
		}
	}
	return strings.Join(out, ", ")
}

func done(cfg *Config) string {
	text := "\nГотово, второй фактор требуют: " + titles(cfg) + ".\n"
	if slices.Contains(cfg.Services, "sudo") {
		text += "sudo: команды с NOPASSWD и повтор в течение нескольких минут после пароля (timestamp_timeout) второй фактор не спрашивают — так же, как и пароль.\n"
	}
	return text + `НЕ ЗАКРЫВАЙТЕ это окно. Откройте второе, войдите и убедитесь, что вас пускает.
Не пускает — выполните здесь: sudo mfa-gate-login remove (если sudo уже не пускает — вернитесь в окно, где открыт root)`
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

// changes — изменённые файлы с прежним содержимым: при любой ошибке возвращаются все.
type changes []func() error

func (c *changes) put(path, text string) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	mode := os.FileMode(0o644)
	old, err := os.ReadFile(path)
	if err == nil {
		if string(old) == text {
			return nil
		}
		if st, err := os.Stat(path); err == nil {
			mode = st.Mode().Perm()
		}
		*c = append(*c, func() error { return replace(path, string(old), mode) })
	} else if os.IsNotExist(err) {
		*c = append(*c, func() error { return os.Remove(path) })
	} else {
		return err
	}
	return replace(path, text, mode)
}

func (c *changes) remove(path string) error {
	old, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	*c = append(*c, func() error { return replace(path, string(old), 0o644) })
	return os.Remove(path)
}

func (c *changes) undo(err error) error {
	for _, back := range slices.Backward(*c) {
		err = errors.Join(err, back())
	}
	return err
}

// strip убирает наши строки: файл становится прежним до последнего знака.
func strip(text string) (string, error) {
	var lines []string
	ours := false
	for _, l := range strings.Split(text, "\n") {
		if l == begin {
			ours = true
		}
		if !ours {
			lines = append(lines, l)
		} else if old, ok := strings.CutPrefix(l, was); ok {
			lines = append(lines, old)
		}
		if l == end {
			ours = false
		}
	}
	if ours {
		return "", errors.New("нет строки «" + end + "»: уберите строки MFA Gate вручную")
	}
	return strings.Join(lines, "\n"), nil
}

// gateText — общая проверка пароля в своём файле. В семействе RHEL после неверного пароля PAM идёт дальше по списку, и запрос
// ушёл бы на телефон. «sufficient» здесь выходит из файла, только если пароль верен; иначе следующая строка ставит отметку для модуля.
func gateText(target string) string {
	return "# MFA Gate: создан командой mfa-gate-login setup, убирается командой remove\nauth substack " + target +
		"\nauth sufficient pam_permit.so\nauth requisite " + module + " failed\n"
}

// pamWith добавляет второй фактор после общей проверки пароля. gate — чью проверку надо вынести в свой файл (пусто — не надо).
func pamWith(text, file string, cfg *Config) (out, gate string, err error) {
	if text, err = strip(text); err != nil {
		return "", "", err
	}
	own := module
	switch file {
	case "su", "su-l":
		own += " caller"
	case "sddm", "xrdp-sesman": // их экран знает только логин и пароль
		own += " auto"
	}
	lines := strings.Split(text, "\n")
	userpass := false
	for i, l := range lines {
		f := strings.Fields(l)
		if file == "sshd" && len(f) == 3 && f[0] == "auth" && f[2] == "pam_userpass.so" { // ALT: пароль без диалога, а второму фактору нужен диалог
			lines[i], userpass = strings.Join([]string{begin, was + l, end}, "\n"), true
			continue
		}
		debian := len(f) == 2 && f[0] == "@include" && f[1] == "common-auth"
		if !debian && !(len(f) == 3 && f[0] == "auth" && (f[1] == "substack" || f[1] == "include")) {
			continue
		}
		if !debian && (f[2] == "sudo" || f[2] == "su") { // sudo-i и su-l: второй фактор уже в общем файле
			return text, "", nil
		}
		var before, after []string
		if file == "sshd" {
			before = []string{"auth [success=done ignore=ignore default=die] " + module + " after_key"}
		}
		remote := cfg.Password == "mfa-gate" && (file == "sshd" || strings.HasPrefix(file, "sudo") || file == "xrdp-sesman")
		if remote { // пароль проверяет MFA Gate, местный не спрашиваем
			before = append(before, "auth [success=done default=die] "+own+" password")
		} else {
			after = []string{begin, "auth required " + own, end}
		}
		if len(before) > 0 {
			before = append(append([]string{begin}, before...), end)
		}
		if !debian && !remote {
			gate = f[2]
			if userpass {
				gate = strings.TrimSuffix(gate, "-use_first_pass")
			}
			l = strings.Join([]string{begin, was + l, "auth substack mfa-gate-" + filepath.Base(gate), end}, "\n")
		}
		return strings.Join(slices.Concat(lines[:i], before, []string{l}, after, lines[i+1:]), "\n"), gate, nil
	}
	return "", "", errors.New("в " + pamDir + "/" + file + " нет общей проверки пароля (common-auth, system-auth) — эта система не поддерживается")
}

// plan — какими должны стать файлы PAM: ключ — путь. Без cfg — прежними.
func plan(cfg *Config) (map[string]string, error) {
	out := map[string]string{}
	for _, s := range services {
		found, wanted := false, cfg != nil && slices.Contains(cfg.Services, s.name)
		for _, file := range s.files {
			path := filepath.Join(pamDir, file)
			old, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			found = true
			text, gate := "", ""
			if wanted {
				text, gate, err = pamWith(string(old), file, cfg)
			} else {
				text, err = strip(string(old))
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			out[path] = text
			if gate != "" {
				out[filepath.Join(pamDir, "mfa-gate-"+filepath.Base(gate))] = gateText(gate)
			}
		}
		if wanted && !found {
			return nil, fmt.Errorf("%s: на этом сервере нет (не найден %s/%s)", s.name, pamDir, strings.Join(s.files, ", "))
		}
	}
	return out, nil
}

func gates() []string {
	files, _ := filepath.Glob(pamDir + "/mfa-gate-*")
	return files
}

// sshdFiles: общий файл настроек sshd и наш отдельный. В ALT каталог свой.
func sshdFiles() (common, own string) {
	common = "/etc/ssh/sshd_config"
	if _, err := os.Stat("/etc/openssh/sshd_config"); err == nil {
		common = "/etc/openssh/sshd_config"
	}
	return common, common + ".d/00-mfa-gate.conf"
}

// sshd пишет наши строки в отдельный файл, а если sshd его не читает (OpenSSH до 8.2, ALT) — в начало общего: действует первое значение.
func (c *changes) sshd(cfg *Config) (ours bool, err error) {
	common, own := sshdFiles()
	old, err := os.ReadFile(common)
	if os.IsNotExist(err) && cfg == nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	text, err := strip(string(old))
	if err != nil {
		return false, fmt.Errorf("%s: %w", common, err)
	}
	separate := slices.ContainsFunc(strings.Split(text, "\n"), func(l string) bool {
		f := strings.Fields(l)
		return len(f) > 1 && strings.EqualFold(f[0], "include") && strings.Contains(l, "sshd_config.d/")
	})
	before := len(*c)
	switch {
	case cfg == nil:
		err = c.remove(own)
	case separate:
		err = c.put(own, sshdText(cfg))
	default:
		text = begin + "\n" + sshdText(cfg) + end + "\n" + text
	}
	if err == nil {
		err = c.put(common, text)
	}
	return len(*c) > before, err
}

func sshdText(cfg *Config) string {
	s := "# MFA Gate: вход с паролем идёт через PAM, где спрашивается второй фактор\nUsePAM yes\nKbdInteractiveAuthentication yes\nChallengeResponseAuthentication yes\nPasswordAuthentication no\n" // ChallengeResponse — то же самое для OpenSSH до 8.7
	if cfg.Keys == "mfa" {
		s += "AuthenticationMethods publickey,keyboard-interactive keyboard-interactive\n"
	}
	return s
}

// sshdCheck: другой файл настроек мог перекрыть наши строки — тогда второй фактор обошли бы обычным паролем.
func sshdCheck() error {
	eff, err := run("sshd", "-T")
	if err == nil && !(strings.Contains(eff, "\npasswordauthentication no") && strings.Contains(eff, "\nkbdinteractiveauthentication yes") && strings.Contains(eff, "\nusepam yes")) {
		err = errors.New("настройки sshd перекрыты: строка «Include …/sshd_config.d/*.conf» должна стоять в начале sshd_config")
	}
	return err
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
		if _, err := run("systemctl", "try-reload-or-restart", unit+".service"); err == nil {
			return nil
		}
	}
	return errors.New("не удалось перечитать настройки sshd: systemctl reload ssh")
}

func install(cfg *Config) error {
	if cfg.Keys != "skip" && cfg.Keys != "mfa" {
		return errors.New("--keys: skip или mfa")
	}
	if len(cfg.Services) == 0 {
		return errors.New("--services: назовите хотя бы одну службу; убрать второй фактор совсем — mfa-gate-login remove")
	}
	for _, name := range cfg.Services {
		if !slices.ContainsFunc(services, func(s service) bool { return s.name == name }) {
			return fmt.Errorf("--services: нет службы %q, есть ssh, sudo, su, console, desktop, xrdp", name)
		}
	}
	if err := moduleReady(); err != nil {
		return err
	}
	if err := selinux(cfg); err != nil {
		return err
	}
	warn(cfg)
	if err := apply(cfg); err != nil {
		return err
	}
	if slices.Contains(cfg.Services, "ssh") && cfg.Keys == "skip" {
		fmt.Println("Вход по ключу SSH — без второго фактора. Чтобы требовать его и там: mfa-gate-login setup --keys mfa")
	}
	return nil
}

// moduleReady: строка PAM без самого модуля закрыла бы вход.
func moduleReady() error {
	for _, dir := range []string{"/usr/lib/*/security/", "/lib/*/security/", "/usr/lib64/security/", "/lib64/security/", "/usr/lib/security/"} {
		if found, _ := filepath.Glob(dir + module); len(found) > 0 {
			return nil
		}
	}
	return errors.New("не установлен модуль " + module + ": поставьте пакет mfa-gate-login")
}

// selinux: у sshd и login нет права на исходящие соединения, хотя сама настройка из консоли до MFA Gate достучалась. Без разрешения вход закрылся бы.
func selinux(cfg *Config) error {
	on, _ := os.ReadFile("/sys/fs/selinux/enforce")
	confined := slices.ContainsFunc(cfg.Services, func(s string) bool { return s == "ssh" || s == "console" || s == "desktop" })
	if strings.TrimSpace(string(on)) != "1" || !confined {
		return nil
	}
	fmt.Println("SELinux включён. Если MFA Gate работает не на порту 443, 80 или 8443, разрешите порт: semanage port -a -t http_port_t -p tcp ПОРТ")
	state, err := run("getsebool", "authlogin_yubikey")
	if err != nil {
		fmt.Println("Внимание: проверьте, что SELinux разрешает программам входа соединяться с MFA Gate:", err)
	} else if !strings.Contains(state, "--> on") {
		return errors.New("SELinux не даёт программам входа соединиться с MFA Gate. Разрешите и повторите setup: setsebool -P authlogin_yubikey on\nВход на сервер не изменён")
	}
	return nil
}

// warn печатает предупреждения до правки файлов.
func warn(cfg *Config) {
	fmt.Println("Меняем вход:", titles(cfg)+". Держите открытым второе окно, где вы уже root (sudo -i): из него всё можно вернуть.")
	for _, g := range cfg.SkipGroups {
		if _, err := run("getent", "group", g); err != nil {
			fmt.Printf("Внимание: группы «%s» на этом сервере нет — второй фактор спросят у всех.\n", g)
		}
	}
	local := slices.ContainsFunc(cfg.Services, func(s string) bool { return s != "ssh" })
	if local && cfg.Unavailable == "deny" && len(cfg.Skip) == 0 && len(cfg.SkipGroups) == 0 {
		fmt.Println("Внимание: запасного входа нет. Если MFA Gate не ответит, не войдёт никто, включая root. Исключение: --skip-users root или --skip-groups группа.")
	}
}

// apply приводит файлы к настройкам; без cfg — к прежнему виду.
func apply(cfg *Config) error {
	files, err := plan(cfg)
	if err != nil {
		return err
	}
	var c changes
	ssh := false
	if cfg != nil && slices.Contains(cfg.Services, "ssh") {
		if _, err = c.sshd(cfg); err == nil {
			err = sshdCheck()
		}
		ssh = true
	} else {
		ssh, err = c.sshd(nil)
	}
	put := func(own bool) { // сначала свои файлы, потом те, что на них ссылаются
		for path, text := range files {
			if err == nil && strings.HasPrefix(filepath.Base(path), "mfa-gate-") == own {
				err = c.put(path, text)
			}
		}
	}
	put(true)
	put(false)
	for _, path := range gates() {
		if _, used := files[path]; !used && err == nil {
			err = c.remove(path)
		}
	}
	if err != nil {
		return c.undo(err)
	}
	if ssh {
		if err = reload(); err != nil && cfg != nil {
			return c.undo(err)
		}
	}
	return err
}

func uninstall() error { return apply(nil) }

// verify: обновление системы могло вернуть файлы PAM к исходным.
func verify(cfg *Config) error {
	files, err := plan(cfg)
	if err != nil {
		return err
	}
	if err := moduleReady(); err != nil {
		return err
	}
	for path, text := range files {
		if now, _ := os.ReadFile(path); string(now) != text {
			return fmt.Errorf("второй фактор не включён в %s — выполните mfa-gate-login setup", path)
		}
	}
	if slices.Contains(cfg.Services, "ssh") {
		if err := sshdCheck(); err != nil {
			return err
		}
	}
	fmt.Println("Второй фактор включён:", titles(cfg))
	return nil
}
