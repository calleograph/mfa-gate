//go:build !windows

package main

import (
	"errors"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func hideWindow(*exec.Cmd) {}

// Сокет management лежит в каталоге, куда попадает только root.
func listenManagement() (net.Listener, string, error) {
	dir := filepath.Join(runDir, "private")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	path := filepath.Join(dir, "management")
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	return ln, path + " unix", err
}

func acceptFrom(ln net.Listener, _ int) (net.Conn, error) {
	ln.(*net.UnixListener).SetDeadline(time.Now().Add(15 * time.Second))
	return ln.Accept()
}

func runService() error {
	if os.Geteuid() != 0 {
		return errors.New("служба запускается от root")
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(runDir, "service")
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o666); err != nil { // подключаться может любой пользователь компьютера
		return err
	}
	s := newServer()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() { log.Print(s.run(ln)) }()
	log.Printf("MFA Gate VPN %s: %s", version, path)
	<-stop
	s.stop()
	return nil
}

func dnsScript() []string {
	self, err := os.Executable()
	if err != nil {
		return nil
	}
	// двойные кавычки: OpenVPN разбирает строку дважды, а в пути установки есть пробелы
	return []string{"script-security 2", "up " + quote(quote(self)+" dns-up"), "down " + quote(quote(self)+" dns-down")}
}
