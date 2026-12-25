package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName = "MfaGateVpn"
	pipeName    = `\\.\pipe\mfa-gate-vpn`
	// система и администраторы — полный доступ, вошедшие за компьютером пользователи — чтение и запись
	pipeACL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"
)

func hideWindow(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true} }

func openvpnPath() (string, error) {
	p := filepath.Join(os.Getenv("ProgramFiles"), "OpenVPN", "bin", "openvpn.exe")
	if _, err := os.Stat(p); err != nil {
		return "", errors.New("не установлен OpenVPN — переустановите приложение")
	}
	return p, nil
}

func platformOptions() []string { return []string{"block-outside-dns"} }

func listenManagement() (net.Listener, string, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, "", err
	}
	return ln, fmt.Sprintf("127.0.0.1 %d", ln.Addr().(*net.TCPAddr).Port), nil
}

var getTCPTable = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetExtendedTcpTable")

type tcpRow struct{ state, localAddr, localPort, remoteAddr, remotePort, pid uint32 }

// ownerOf — процесс, которому принадлежит локальный порт. Через это соединение пойдёт пароль, поэтому на другом конце должен быть именно
// запущенный службой OpenVPN, а не программа, успевшая подключиться раньше.
func ownerOf(port int) int {
	var size uint32
	for range 5 {
		buf := make([]byte, size+4)
		r, _, _ := getTCPTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, 4 /* OWNER_PID_CONNECTIONS */, 0)
		if r == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			size += 1024
			continue
		}
		if r != 0 || len(buf) < 4 {
			return 0
		}
		n := *(*uint32)(unsafe.Pointer(&buf[0]))
		for _, row := range unsafe.Slice((*tcpRow)(unsafe.Pointer(&buf[4])), n) {
			if int(row.localPort>>8&0xff|row.localPort<<8&0xff00) == port {
				return int(row.pid)
			}
		}
		return 0
	}
	return 0
}

func acceptFrom(ln net.Listener, pid int) (net.Conn, error) {
	ln.(*net.TCPListener).SetDeadline(time.Now().Add(15 * time.Second))
	for {
		conn, err := ln.Accept()
		if err != nil {
			return nil, err
		}
		if ownerOf(conn.RemoteAddr().(*net.TCPAddr).Port) == pid {
			return conn, nil
		}
		conn.Close()
	}
}

type handler struct{ s *Server }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ln, err := winio.ListenPipe(pipeName, &winio.PipeConfig{SecurityDescriptor: pipeACL})
	if err != nil {
		return false, 1
	}
	go h.s.run(ln)
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for r := range req {
		switch r.Cmd {
		case svc.Interrogate:
			st <- r.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			ln.Close()
			h.s.stop()
			return false, 0
		}
	}
	return false, 0
}

func runService() error { return svc.Run(serviceName, handler{newServer()}) }

// install и uninstall вызывает установщик.
func platformCommand(cmd string) bool {
	var err error
	switch cmd {
	case "install":
		err = install()
	case "uninstall":
		err = uninstall()
	default:
		return false
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return true
}

func install() error {
	uninstall()
	self, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.CreateService(serviceName, self, mgr.Config{DisplayName: "MFA Gate VPN", Description: "Подключение к VPN компании через MFA Gate", StartType: mgr.StartAutomatic})
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 3 * time.Second}}, 86400)
	return s.Start()
}

func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil // не установлена
	}
	s.Control(svc.Stop)
	for range 40 {
		if q, err := s.Query(); err != nil || q.State == svc.Stopped {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	err = s.Delete()
	s.Close()
	for range 40 { // удаление завершается, когда закрыты все ссылки на службу
		if s, e := m.OpenService(serviceName); e != nil {
			break
		} else {
			s.Close()
		}
		time.Sleep(250 * time.Millisecond)
	}
	return err
}
