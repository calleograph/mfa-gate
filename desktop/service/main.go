// Служба VPN клиента MFA Gate: работает с правами администратора, запускает OpenVPN и отвечает окну программы.
// Протокол — строки JSON через именованный канал (Windows) или сокет Unix. Команды: connect, answer, disconnect, log.
package main

import (
	"bufio"
	"encoding/json"
	"log"
	"net"
	"os"
	"sync"
)

var version = "dev"

type Request struct {
	Cmd      string `json:"cmd"`
	Profile  string `json:"profile"`
	Config   string `json:"config"`
	Login    string `json:"login"`
	Password string `json:"password"`
	Value    string `json:"value"`
}

type Server struct {
	mu      sync.Mutex
	windows map[chan any]struct{}
	tunnel  *Tunnel
	last    Status
}

func (s *Server) broadcast(st Status) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last = st
	for w := range s.windows {
		select {
		case w <- st:
		default: // окно зависло: следующее состояние оно всё равно получит
		}
	}
}

func (s *Server) serve(conn net.Conn) {
	defer conn.Close()
	out := make(chan any, 64)
	s.mu.Lock()
	s.windows[out] = struct{}{}
	out <- s.last
	s.mu.Unlock()
	gone := make(chan struct{})
	defer func() {
		s.mu.Lock()
		delete(s.windows, out)
		s.mu.Unlock()
		close(gone)
	}()
	go func() {
		enc := json.NewEncoder(conn)
		for {
			select {
			case m := <-out:
				if enc.Encode(m) != nil {
					conn.Close()
					return
				}
			case <-gone:
				return
			}
		}
	}()
	sc := bufio.NewScanner(conn)
	sc.Buffer(nil, 256<<10)
	for sc.Scan() {
		var r Request
		if json.Unmarshal(sc.Bytes(), &r) != nil {
			return
		}
		s.handle(r, out)
	}
}

func (s *Server) handle(r Request, out chan any) {
	s.mu.Lock()
	t := s.tunnel
	s.mu.Unlock()
	switch r.Cmd {
	case "connect":
		fail := func(text string) {
			out <- Status{Type: "status", State: Disconnected, Profile: r.Profile, Error: text}
		}
		p, err := ParseProfile(r.Config)
		if err != nil {
			fail(err.Error())
			return
		}
		if r.Login == "" || r.Password == "" {
			fail("Введите логин и пароль")
			return
		}
		if t != nil {
			t.Stop()
			<-t.done
		}
		path, err := openvpnPath()
		if err != nil {
			fail(err.Error())
			return
		}
		t, err = Start(path, p, r.Profile, r.Login, r.Password, platformOptions(), s.broadcast)
		if err != nil {
			fail(err.Error())
			return
		}
		s.mu.Lock()
		s.tunnel = t
		s.mu.Unlock()
	case "answer":
		if t != nil {
			t.Answer(r.Value)
		}
	case "disconnect":
		if t != nil {
			t.Stop()
		}
	case "log":
		lines := []string{}
		if t != nil {
			lines = t.Log()
		}
		out <- map[string]any{"type": "log", "lines": lines}
	}
}

func (s *Server) stop() {
	s.mu.Lock()
	t := s.tunnel
	s.mu.Unlock()
	if t != nil {
		t.Stop()
		<-t.done
	}
}

func newServer() *Server {
	return &Server{windows: map[chan any]struct{}{}, last: Status{Type: "status", State: Disconnected}}
}

func (s *Server) run(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.serve(conn)
	}
}

func main() {
	if len(os.Args) > 1 && platformCommand(os.Args[1]) {
		return
	}
	if err := runService(); err != nil {
		log.Fatal(err)
	}
}
