package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGate отвечает как REST API MFA Gate: у ivanov телефон и код, верный код 123456.
func fakeGate(t *testing.T) (*httptest.Server, *[]map[string]any) {
	var seen []map[string]any
	reply := func(w http.ResponseWriter, s string) { io.WriteString(w, s) }
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/access-requests", func(w http.ResponseWriter, r *http.Request) {
		if id, secret, _ := r.BasicAuth(); id != "tf_1" || secret != "s:x" {
			w.WriteHeader(401)
			return
		}
		m := map[string]any{}
		json.NewDecoder(r.Body).Decode(&m)
		seen = append(seen, m)
		if m["login"] == "stranger" {
			reply(w, `{"id":"1","status":"rejected","reason":"unknown_user","message":"Неверный логин или пароль"}`)
			return
		}
		if m["login"] == "petrov" && m["number"] == true {
			reply(w, `{"id":"1","status":"pending","number":47}`)
			return
		}
		reply(w, `{"id":"1","status":"choice","methods":["push","totp"]}`)
	})
	mux.HandleFunc("POST /api/v1/access-requests/1/otp", func(w http.ResponseWriter, r *http.Request) {
		m := map[string]any{}
		json.NewDecoder(r.Body).Decode(&m)
		switch m["code"] {
		case "123456":
			reply(w, `{"id":"1","status":"accepted"}`)
		case "push":
			reply(w, `{"id":"1","status":"pending"}`)
		default:
			reply(w, `{"id":"1","status":"rejected","reason":"invalid_otp","message":"Код не подошёл"}`)
		}
	})
	mux.HandleFunc("GET /api/v1/access-requests/1", func(w http.ResponseWriter, r *http.Request) { reply(w, `{"id":"1","status":"accepted"}`) })
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s, &seen
}

func try(t *testing.T, cfg *Config, user, typed string) (string, error) {
	c, err := newClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	err = login(c, &caller{bufio.NewReader(strings.NewReader(typed)), &out}, user, "198.51.100.7", "пароль")
	return out.String(), err
}

func TestLogin(t *testing.T) {
	s, seen := fakeGate(t)
	cfg := &Config{URL: s.URL, Key: "tf_1:s:x", Password: "local", Unavailable: "deny"}
	if out, err := try(t, cfg, "ivanov", "123 456\n"); err != nil || !strings.HasPrefix(out, "ASK push,totp\tПодтвердите вход: 1 — запрос на телефон") {
		t.Fatal(out, err)
	}
	if _, has := (*seen)[0]["password"]; has || (*seen)[0]["source_ip"] != "198.51.100.7" {
		t.Fatal("при проверке пароля системой он не должен уходить на сервер", (*seen)[0])
	}
	if out, err := try(t, cfg, "ivanov", "1\n"); err != nil || !strings.Contains(out, "на телефоне") {
		t.Fatal(out, err)
	}
	if out, err := try(t, cfg, "ivanov", "000000\n123456\n"); err != nil || !strings.Contains(out, "ещё раз") {
		t.Fatal("вторая попытка кода", out, err)
	}
	for name, typed := range map[string]string{"три ошибки": "000000\n000000\n000000\n123456\n", "мусор": "а\nб\nв\n123456\n", "обрыв": ""} {
		if _, err := try(t, cfg, "ivanov", typed); err == nil {
			t.Fatal(name)
		}
	}
	for linux, verb := range map[bool]string{true: "ASK \t", false: "INFO "} {
		askAfterNumber = linux
		if out, err := try(t, cfg, "petrov", "\n"); err != nil || !strings.HasPrefix(out, verb+"Введите число 47 ") {
			t.Fatal("число с экрана входа", out, err)
		}
	}
	if _, err := try(t, cfg, "stranger", ""); err == nil || err.Error() != "Неверный логин или пароль" {
		t.Fatal(err)
	}
	cfg.Password = "mfa-gate"
	if _, err := try(t, cfg, "ivanov", "123456\n"); err != nil || (*seen)[len(*seen)-1]["password"] != "пароль" {
		t.Fatal(err)
	}
}

func TestFailures(t *testing.T) {
	s, _ := fakeGate(t)
	if _, err := try(t, &Config{URL: s.URL, Key: "tf_1:wrong", Password: "local"}, "ivanov", "123456\n"); err == nil || strings.Contains(err.Error(), errUnavailable.Error()) {
		t.Fatal("чужой ключ — ошибка настройки, а не сбой сервера:", err)
	}
	s.Close()
	if _, err := try(t, &Config{URL: s.URL, Key: "tf_1:s:x", Password: "local"}, "ivanov", "123456\n"); err == nil || !strings.Contains(err.Error(), errUnavailable.Error()) {
		t.Fatal(err)
	}
}

func TestConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "login.conf")
	read := func(text string) (*Config, error) {
		os.WriteFile(path, []byte(text), 0o600)
		return loadConfig(path)
	}
	c, err := read("\ufeff# комментарий\r\nurl = https://mfa.example.org/\r\nkey = tf_1:abc=\r\nskip_users = root, backup\r\n")
	if err != nil || c.URL != "https://mfa.example.org" || c.Key != "tf_1:abc=" || !c.skipped("Root") || c.skipped("ivanov") || c.Unavailable != "deny" {
		t.Fatal(c, err)
	}
	for _, bad := range []string{"", "url = mfa.example.org\nkey = a:b", "url = https://mfa.example.org\nkey = a", "url = https://mfa.example.org\nkey = a:b\nunavailable = yes", "url = https://mfa.example.org\nkey = a:b\nlogin = x"} {
		if _, err := read(bad); err == nil {
			t.Fatal("принята неверная настройка:", bad)
		}
	}
}
