package main

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestPamFile(t *testing.T) {
	const orig = "# sshd\n@include common-auth\naccount required pam_nologin.so\n"
	with := func(text, file, password string) string {
		out, _, err := pamWith(text, file, &Config{Password: password})
		if err != nil {
			t.Fatal(file, err)
		}
		if back, err := strip(out); back != orig && back != rhel && back != include && back != alt {
			t.Fatalf("после удаления файл должен стать прежним: %q %v", back, err)
		}
		return out
	}
	local := with(orig, "sshd", "local")
	if strings.Index(local, "after_key") > strings.Index(local, "common-auth") || strings.Index(local, "auth required pam_mfa_gate.so") < strings.Index(local, "common-auth") {
		t.Fatal(local)
	}
	gate := with(local, "sshd", "mfa-gate")
	if strings.Count(gate, "after_key") != 1 || !strings.Contains(gate, "pam_mfa_gate.so password") || strings.Contains(gate, "auth required pam_mfa_gate.so") {
		t.Fatal("повторная настройка заменяет прежние строки:", gate)
	}
	if s := with(orig, "su", "mfa-gate"); !strings.Contains(s, "auth required pam_mfa_gate.so caller") || strings.Contains(s, " password") || strings.Contains(s, "after_key") {
		t.Fatal("su: пароль чужой записи проверяет сама система:", s)
	}
	if s := with(orig, "sddm", "local"); !strings.Contains(s, "pam_mfa_gate.so auto") {
		t.Fatal(s)
	}
	if s := with(rhel, "sudo", "local"); !strings.Contains(s, "\nauth substack mfa-gate-system-auth\n") || strings.Contains(s, "\nauth       include      system-auth\n") {
		t.Fatal("include кончил бы проверку на верном пароле, мимо второго фактора:", s)
	}
	if s := with(include, "sudo-i", "local"); s != include {
		t.Fatal("второй фактор спросили бы дважды:", s)
	}
	if s := with(alt, "sshd", "local"); !strings.Contains(s, "\nauth substack mfa-gate-common-login\n") || strings.Contains(s, "\nauth required pam_userpass.so") {
		t.Fatal(s)
	}
	for _, bad := range []string{"auth required pam_unix.so\n", begin + "\nauth required pam_mfa_gate.so\n@include common-auth\n"} {
		if _, _, err := pamWith(bad, "sshd", &Config{}); err == nil {
			t.Fatal("незнакомый файл трогать нельзя:", bad)
		}
	}
}

const (
	rhel    = "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n"
	include = "#%PAM-1.0\nauth       include      sudo\n"
	alt     = "auth required pam_userpass.so\nauth include common-login-use_first_pass\n"
)

func TestUndo(t *testing.T) {
	dir := t.TempDir()
	a, b := dir+"/a", dir+"/b"
	os.WriteFile(a, []byte("было"), 0o640)
	var c changes
	if err := errors.Join(c.put(a, "стало"), c.put(b, "новый")); err != nil {
		t.Fatal(err)
	}
	c.undo(nil)
	text, _ := os.ReadFile(a)
	st, _ := os.Stat(a)
	if _, err := os.Stat(b); err == nil || string(text) != "было" || st.Mode().Perm() != 0o640 {
		t.Fatal("ошибка посреди настройки должна вернуть всё:", string(text), st.Mode())
	}
}
