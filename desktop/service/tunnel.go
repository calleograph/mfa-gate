package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Состояния, которые видит окно.
const (
	Disconnected = "disconnected"
	Connecting   = "connecting"
	Challenge    = "challenge" // нужен второй фактор: Methods — что предложить
	Waiting      = "waiting"   // ждём подтверждения на телефоне
	Connected    = "connected"
)

type Status struct {
	Type    string   `json:"type"` // "status"
	State   string   `json:"state"`
	Profile string   `json:"profile,omitempty"` // id профиля в окне
	Login   string   `json:"login,omitempty"`
	Text    string   `json:"text,omitempty"`
	Error   string   `json:"error,omitempty"`
	Methods []string `json:"methods,omitempty"`
	IP      string   `json:"ip,omitempty"`
	Since   int64    `json:"since,omitempty"`
	In      int64    `json:"in,omitempty"`
	Out     int64    `json:"out,omitempty"`
}

// Tunnel — одно подключение: процесс OpenVPN и разговор с ним через management-интерфейс.
type Tunnel struct {
	mu       sync.Mutex
	status   Status
	notify   func(Status)
	cmd      *exec.Cmd
	conn     net.Conn
	login    string
	password string // нужен до первого ответа сервера, затем стирается
	reply    string // "CRV1::<состояние>::" — ждёт ответа сотрудника
	asked    bool   // OpenVPN спросил логин и пароль, а ответа ещё нет
	log      []string
	stopped  bool
	done     chan struct{}
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", "", "\r", "").Replace(s) + `"`
}

func Start(openvpn string, p *Profile, id, login, password string, extra []string, notify func(Status)) (*Tunnel, error) {
	ln, addr, err := listenManagement()
	if err != nil {
		return nil, fmt.Errorf("management: %w", err)
	}
	cmd := exec.Command(openvpn, "--config", "stdin")
	hideWindow(cmd)
	cmd.Stdin = strings.NewReader(p.Config(addr, extra...))
	out, err := cmd.StdoutPipe()
	if err != nil {
		ln.Close()
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		ln.Close()
		return nil, fmt.Errorf("не удалось запустить OpenVPN: %w", err)
	}
	t := &Tunnel{cmd: cmd, notify: notify, login: login, password: password, done: make(chan struct{}),
		status: Status{Type: "status", State: Connecting, Profile: id, Login: login, Text: "Подключаемся к серверу"}}
	t.emit()
	go t.readLog(out)
	go func() {
		conn, err := acceptFrom(ln, cmd.Process.Pid)
		ln.Close()
		if err != nil {
			t.fail("OpenVPN не ответил: " + err.Error())
			cmd.Process.Kill()
			return
		}
		t.mu.Lock()
		t.conn = conn
		t.mu.Unlock()
		t.send("state on", "bytecount 2", "hold release")
		t.read(conn)
	}()
	go func() {
		err := cmd.Wait()
		t.mu.Lock()
		if t.status.State != Disconnected {
			t.status = Status{Type: "status", State: Disconnected, Profile: id, Login: login, Error: t.status.Error}
			if !t.stopped && t.status.Error == "" {
				t.status.Error = t.lastError(err)
			}
		}
		t.password = ""
		t.mu.Unlock()
		t.emit()
		close(t.done)
	}()
	return t, nil
}

func (t *Tunnel) emit() {
	t.mu.Lock()
	s := t.status
	t.mu.Unlock()
	t.notify(s)
}

func (t *Tunnel) set(change func(*Status)) {
	t.mu.Lock()
	change(&t.status)
	t.mu.Unlock()
	t.emit()
}

func (t *Tunnel) fail(text string) { t.set(func(s *Status) { s.Error = text }) }

func (t *Tunnel) send(lines ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn != nil {
		io.WriteString(t.conn, strings.Join(lines, "\n")+"\n")
	}
}

func (t *Tunnel) readLog(r io.Reader) {
	for sc := bufio.NewScanner(r); sc.Scan(); {
		t.mu.Lock()
		t.log = append(t.log, sc.Text())
		if len(t.log) > 400 {
			t.log = t.log[len(t.log)-400:]
		}
		t.mu.Unlock()
	}
}

func (t *Tunnel) Log() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.log...)
}

// lastError вызывается под t.mu.
func (t *Tunnel) lastError(err error) string {
	for i := len(t.log) - 1; i >= 0; i-- {
		switch l := t.log[i]; {
		case strings.Contains(l, "Cannot resolve host"), strings.Contains(l, "RESOLVE"):
			return "Адрес сервера не найден. Проверьте подключение к интернету"
		case strings.Contains(l, "All tap-windows6 adapters"), strings.Contains(l, "Cannot open TUN"), strings.Contains(l, "no TUN"):
			return "Не создаётся сетевой адаптер. Переустановите приложение"
		}
	}
	if err != nil {
		return "Подключение прервано (" + err.Error() + ")"
	}
	return "Подключение прервано"
}

func (t *Tunnel) read(conn net.Conn) {
	sc := bufio.NewScanner(conn)
	for sc.Scan() {
		line := sc.Text()
		kind, body, ok := strings.Cut(strings.TrimPrefix(line, ">"), ":")
		if !ok || !strings.HasPrefix(line, ">") {
			continue
		}
		switch kind {
		case "HOLD":
			t.send("hold release")
		case "PASSWORD":
			t.onPassword(body)
		case "STATE":
			t.onState(strings.Split(body, ","))
		case "BYTECOUNT":
			if in, out, ok := strings.Cut(body, ","); ok {
				t.set(func(s *Status) { s.In, _ = strconv.ParseInt(in, 10, 64); s.Out, _ = strconv.ParseInt(out, 10, 64) })
			}
		case "FATAL":
			t.mu.Lock()
			t.log = append(t.log, body)
			t.mu.Unlock()
		}
	}
}

func (t *Tunnel) onPassword(body string) {
	switch {
	case strings.HasPrefix(body, "Need 'Auth'"):
		t.mu.Lock()
		t.asked = true
		password, waiting := t.password, t.reply != ""
		t.password = ""
		t.mu.Unlock()
		if password != "" {
			t.credentials(password)
		} else if !waiting { // токен сеанса истёк или сервер перезапущен
			t.fail("Сеанс закончился, войдите снова")
			t.Stop()
		}
	case strings.HasPrefix(body, "Verification Failed: 'Auth'"):
		reason := ""
		if _, rest, ok := strings.Cut(body, "['"); ok {
			reason = strings.TrimSuffix(rest, "']")
		}
		if state, methods, text, ok := parseChallenge(reason); ok {
			t.mu.Lock()
			t.reply = "CRV1::" + state + "::"
			t.mu.Unlock()
			t.set(func(s *Status) {
				s.State, s.Methods, s.Text = Challenge, methods, text
			})
			return
		}
		if strings.HasPrefix(reason, "SESSION:") {
			return // сразу придёт новый запрос пароля
		}
		if reason == "" {
			reason = "Неверный логин или пароль"
		}
		t.fail(reason)
		t.Stop()
	}
}

// parseChallenge: CRV1:R,E:<транзакция>.<способы>:<логин base64>:<текст>. Сервер без списка способов ждёт код.
// sms_code — код из SMS уже в пути: показываем текст сервера, он же сообщает о неверном коде.
func parseChallenge(reason string) (state string, methods []string, text string, ok bool) {
	parts := strings.SplitN(reason, ":", 5)
	if len(parts) != 5 || parts[0] != "CRV1" {
		return "", nil, "", false
	}
	if _, err := base64.StdEncoding.DecodeString(parts[3]); err != nil {
		return "", nil, "", false
	}
	methods, text = []string{"totp"}, "Подтвердите, что это вы"
	if _, list, found := strings.Cut(parts[2], "."); found {
		methods = strings.Split(list, ",")
	}
	if methods[0] == "sms_code" {
		text = parts[4]
	}
	return parts[2], methods, text, true
}

func (t *Tunnel) credentials(password string) {
	t.mu.Lock()
	t.asked = false
	t.mu.Unlock()
	t.send(`username "Auth" `+quote(t.login), `password "Auth" `+quote(password))
}

// asking — что показать, пока человек подтверждает вход выбранным способом.
func asking(method string) string {
	switch method {
	case "telegram":
		return "Подтвердите вход в Telegram"
	case "max":
		return "Подтвердите вход в MAX"
	case "sms":
		return "Отправляем код по SMS"
	}
	return "Подтвердите вход на телефоне"
}

// Answer — код или название способа ("push", "telegram", "max", "sms").
func (t *Tunnel) Answer(value string) {
	t.mu.Lock()
	reply, asked := t.reply, t.asked
	if reply != "" && !asked { // OpenVPN ещё не переподключился — ответ уйдёт, когда он спросит
		t.password = reply + value
	}
	t.reply = ""
	t.mu.Unlock()
	if reply == "" {
		return
	}
	push := value != "" && strings.Trim(value, "0123456789 ") != ""
	t.set(func(s *Status) {
		s.Methods, s.Error = nil, ""
		if s.State, s.Text = Connecting, "Проверяем код"; push {
			s.State, s.Text = Waiting, asking(value)
		}
	})
	if asked {
		t.credentials(reply + value)
	}
}

func (t *Tunnel) onState(f []string) {
	if len(f) < 4 {
		return
	}
	switch f[1] {
	case "AUTH_PENDING":
		t.set(func(s *Status) {
			if s.State != Waiting { // способ уже выбран — текст о нём остаётся
				s.State, s.Text = Waiting, asking("")
			}
		})
	case "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES":
		t.set(func(s *Status) {
			if s.State != Waiting || f[1] != "GET_CONFIG" { // GET_CONFIG приходит и во время ожидания телефона
				s.State, s.Text = Connecting, "Настраиваем сеть"
			}
		})
	case "CONNECTED":
		t.set(func(s *Status) {
			if f[2] == "SUCCESS" {
				since := s.Since
				if since == 0 {
					since = time.Now().Unix()
				}
				s.State, s.Text, s.IP, s.Since, s.Error = Connected, "", f[3], since, ""
			} else {
				s.Error = "Подключено с ошибками: часть сетей может быть недоступна"
			}
		})
	case "RECONNECTING":
		t.mu.Lock()
		challenge := t.reply != "" || t.status.State == Waiting || t.status.State == Connecting
		t.mu.Unlock()
		if !challenge {
			t.set(func(s *Status) {
				s.State, s.Text = Connecting, "Связь прервалась, подключаемся снова"
			})
		}
	}
}

// Stop просит OpenVPN выйти: он убирает маршруты и прощается с сервером. Не ответил за 5 секунд — завершается принудительно.
func (t *Tunnel) Stop() {
	t.mu.Lock()
	already := t.stopped
	t.stopped, t.password, t.reply = true, "", ""
	t.mu.Unlock()
	if already {
		return
	}
	t.send("signal SIGTERM")
	go func() {
		select {
		case <-t.done:
		case <-time.After(5 * time.Second):
			t.cmd.Process.Kill()
		}
	}()
}
