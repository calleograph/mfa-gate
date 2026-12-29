package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type answer struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"` // accepted | rejected | pending | challenge | choice
	Reason  string   `json:"reason"`
	Message string   `json:"message"`
	Methods []string `json:"methods"`
	Number  int      `json:"number"` // это число сотрудник вводит в телефоне; 0 — сверки нет
}

var errNotFound = errors.New("запрос не найден")
var errNoCode = errors.New("Здесь нельзя ввести код: подключите в личном кабинете телефон, Telegram или MAX")
var errUnavailable = errors.New("сервер MFA Gate не отвечает")

type client struct {
	cfg  *Config
	http *http.Client
	urls []string // первым — тот, который ответил
}

func newClient(cfg *Config) (*client, error) {
	pool, err := cfg.pool()
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	tr.Proxy = nil           // переменные окружения входящего пользователя не должны уводить запрос
	if len(cfg.urls()) > 1 { // иначе до запасного адреса не дойти: sshd ждёт вход две минуты
		tr.DialContext = (&net.Dialer{Timeout: 5 * time.Second}).DialContext
	}
	return &client{cfg, &http.Client{Transport: tr, Timeout: 40 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, cfg.urls()}, nil
}

func (c *client) call(method, path string, body any) (a *answer, err error) {
	for i, base := range c.urls {
		if a, err = c.callOne(base, method, path, body); !errors.Is(err, errUnavailable) {
			c.urls[0], c.urls[i] = c.urls[i], c.urls[0]
			return a, err
		}
	}
	return nil, err
}

func (c *client) callOne(base, method, path string, body any) (*answer, error) {
	var in io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		in = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, base+"/api/v1/"+path, in)
	if err != nil {
		return nil, err
	}
	id, secret, _ := strings.Cut(c.cfg.Key, ":")
	req.SetBasicAuth(id, secret)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnavailable, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case err != nil || resp.StatusCode >= 500:
		return nil, fmt.Errorf("%w: код %d", errUnavailable, resp.StatusCode)
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return nil, fmt.Errorf("MFA Gate не принял ключ API этого сервера (код %d)", resp.StatusCode)
	case resp.StatusCode == 404 && bytes.Contains(raw, []byte(`"not_found"`)):
		return nil, errNotFound
	case resp.StatusCode != 200:
		return nil, fmt.Errorf("MFA Gate ответил кодом %d", resp.StatusCode)
	}
	a := &answer{}
	if err := json.Unmarshal(raw, a); err != nil || a.Status == "" {
		return nil, errors.New("по этому адресу отвечает не MFA Gate")
	}
	return a, nil
}

// Разговор с модулем PAM или поставщиком входа Windows — строками UTF-8.
// Вход: логин, адрес, пароль (пустая строка, если не нужен). Выход: «ASK способы\tтекст» (в ответ приходит строка), «INFO текст», «OK», «DENY текст».
type caller struct {
	in   *bufio.Reader
	out  io.Writer
	auto bool // экран входа не умеет спрашивать: способ выбираем сами
}

func (t *caller) line() (string, error) {
	s, err := t.in.ReadString('\n')
	return strings.TrimRight(s, "\r\n"), err
}

func (t *caller) say(verb, text string) {
	fmt.Fprintf(t.out, "%s %s\n", verb, strings.ReplaceAll(text, "\n", " "))
}

func (t *caller) ask(methods []string, text string) (string, error) {
	if t.auto {
		for _, m := range methods {
			if m != "totp" && m != "sms" { // и код из SMS ввести негде
				return m, nil
			}
		}
		return "", errNoCode
	}
	t.say("ASK", strings.Join(methods, ",")+"\t"+text)
	s, err := t.line()
	return strings.TrimSpace(s), err
}

var labels = map[string]string{"push": "запрос на телефон", "telegram": "Telegram", "max": "MAX", "sms": "код по SMS"}
var codeRe = regexp.MustCompile(`^\d{6}$`)

// choice превращает выбранный номер, название способа или введённый код в ответ серверу.
func choice(methods []string, typed string) string {
	n := 0
	for _, m := range methods {
		if m == "totp" {
			continue
		}
		if n++; typed == fmt.Sprint(n) || strings.EqualFold(typed, m) {
			return m
		}
	}
	if typed = strings.ReplaceAll(typed, " ", ""); codeRe.MatchString(typed) {
		return typed
	}
	return ""
}

func choiceText(methods []string) string {
	var parts []string
	for _, m := range methods {
		if m != "totp" {
			parts = append(parts, fmt.Sprintf("%d — %s", len(parts)+1, labels[m]))
		}
	}
	return "Подтвердите вход: " + strings.Join(parts, ", ") + ", либо введите код из приложения: "
}

// waiting — где искать запрос; способ неизвестен, если он у сотрудника один.
func waiting(method string) string {
	where := map[string]string{"telegram": "в Telegram", "max": "в MAX"}[method]
	if where == "" {
		where = "на телефоне"
	}
	return "Запрос отправлен. Подтвердите вход " + where + "…"
}

// sshd придерживает сообщения до следующего вопроса, поэтому по SSH число видно только вместе с вопросом. Окно Windows показывает его сразу.
var askAfterNumber = runtime.GOOS == "linux"

func (t *caller) sent(a *answer, method string) error {
	if a.Number == 0 {
		t.say("INFO", waiting(method))
		return nil
	}
	text := fmt.Sprintf("Введите число %d в приложении MFA Gate и подтвердите вход.", a.Number)
	if !askAfterNumber {
		t.say("INFO", text)
		return nil
	}
	if _, err := t.ask(nil, text+" Затем нажмите Enter: "); err != nil {
		return errors.New("Вход прерван")
	}
	return nil
}

const attempts = 3 // сколько раз можно ошибиться в коде, не вводя пароль заново

func login(c *client, t *caller, user, source, password string) error {
	host, _ := os.Hostname()
	// на экранах, где вопрос задать нельзя (xrdp, sddm), число показать негде: запрос уходит без сверки
	body := map[string]any{"login": user, "client_name": host, "choose": true, "number": !t.auto}
	if a, err := netip.ParseAddr(strings.TrimPrefix(source, "?")); err == nil { // sshd с UseDNS и login называют имя узла, а не адрес
		body["source_ip"] = a.Unmap().WithZone("").String()
	}
	if c.cfg.Password == "mfa-gate" {
		if password == "" {
			return errors.New("Введите пароль")
		}
		body["password"] = password
	}
	for try := 1; ; try++ {
		a, err := c.call("POST", "access-requests", body)
		if err == nil && a.Status == "pending" {
			err = t.sent(a, "")
		}
		for err == nil && a.Status != "accepted" && a.Status != "rejected" {
			switch a.Status {
			case "choice", "challenge":
				methods, text := a.Methods, "Код из приложения: "
				if a.Status == "choice" {
					text = choiceText(methods)
				} else if a.Message != "" { // код из SMS
					text = a.Message + ": "
				}
				typed, rerr := t.ask(methods, text)
				if errors.Is(rerr, errNoCode) {
					return rerr
				}
				if rerr != nil {
					return errors.New("Вход прерван")
				}
				value := choice(methods, typed)
				if value == "" {
					t.say("INFO", "Нужен номер способа или шесть цифр кода")
					if try++; try > attempts {
						return errors.New("Вход отклонён")
					}
					continue
				}
				a, err = c.call("POST", "access-requests/"+a.ID+"/otp", map[string]any{"code": value, "number": !t.auto})
				if err == nil && a.Status == "pending" {
					err = t.sent(a, value)
				}
			case "pending":
				a, err = c.call("GET", "access-requests/"+a.ID+"?wait=25", nil)
			default:
				return errors.New("MFA Gate прислал незнакомый ответ — обновите mfa-gate-login")
			}
		}
		if err != nil {
			return err
		}
		if a.Status == "accepted" {
			return nil
		}
		if a.Reason == "no_factor" && len(c.urls) > 0 { // экран входа должен сказать, где подключить телефон
			return fmt.Errorf("%s Адрес кабинета: %s", a.Message, c.urls[0])
		}
		if a.Reason != "invalid_otp" || try >= attempts {
			return errors.New(a.Message)
		}
		t.say("INFO", "Код не подошёл, попробуйте ещё раз")
	}
}
