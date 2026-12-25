package main

import (
	"strings"
	"testing"
)

func TestPamFile(t *testing.T) {
	const orig = "# sshd\n@include common-auth\naccount required pam_nologin.so\n"
	local, err := pamWith(orig, &Config{Password: "local"})
	if err != nil || strings.Index(local, "after_key") > strings.Index(local, "common-auth") || strings.Index(local, "auth required pam_mfa_gate.so") < strings.Index(local, "common-auth") {
		t.Fatal(local, err)
	}
	gate, _ := pamWith(local, &Config{Password: "mfa-gate"})
	if strings.Count(gate, "after_key") != 1 || !strings.Contains(gate, "pam_mfa_gate.so password") || strings.Contains(gate, "auth required pam_mfa_gate.so") {
		t.Fatal("повторная настройка заменяет прежние строки:", gate)
	}
	if back, _ := pamWith(gate, nil); back != orig {
		t.Fatalf("после удаления файл должен стать прежним: %q", back)
	}
	if _, err := pamWith("auth required pam_unix.so\n", &Config{}); err == nil {
		t.Fatal("незнакомый файл трогать нельзя")
	}
}
