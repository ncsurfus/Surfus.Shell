package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"crypto/x509"

	"golang.org/x/crypto/ssh"
)

func main() {
	port := flag.String("port", "0", "listen port (0 = random)")
	user := flag.String("user", "testuser", "accepted username")
	pass := flag.String("pass", "testpass", "accepted password")
	hostKeyType := flag.String("hostkey", "ed25519", "host key type: ed25519, rsa, ecdsa256, ecdsa384, ecdsa521")
	shellMode := flag.String("shell", "echo", "shell mode: echo, cisco")
	timeoutSec := flag.Int("timeout", 0, "auto-shutdown after N seconds (0 = no timeout)")
	kexAlgos := flag.String("kex", "", "comma-separated kex algorithms (empty = all supported)")
	ciphers := flag.String("ciphers", "", "comma-separated ciphers (empty = all supported)")
	macs := flag.String("macs", "", "comma-separated MACs (empty = all supported)")
	authorizedKey := flag.String("authorized-key", "", "path to authorized public key file for publickey auth")
	requireCode := flag.Bool("require-code", false, "require a keyboard-interactive code after public key authentication")
	originatorLog := flag.String("originator-log", "", "path to append direct-tcpip originator address and port")
	keepAliveMode := flag.String("keepalive-mode", "reply", "global keepalive handling: reply or ignore")
	directTcpIpGateDir := flag.String("direct-tcpip-gate-dir", "", "directory used to gate direct-tcpip channel acceptance")
	tcpipForwardMode := flag.String("tcpip-forward-mode", "reply", "tcpip-forward handling: reply, reject, malformed, ignore, or reject-cancel")
	tcpipForwardLog := flag.String("tcpip-forward-log", "", "path to append tcpip-forward request and forwarded channel events")
	flag.Parse()

	signer := generateHostKey(*hostKeyType)

	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if c.User() == *user && string(p) == *pass {
				return nil, nil
			}
			return nil, fmt.Errorf("invalid credentials")
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			if c.User() != *user {
				return nil, fmt.Errorf("invalid user")
			}
			prompt := "Password: "
			if *requireCode {
				prompt = "Code: "
			}
			answers, err := client("", "", []string{prompt}, []bool{false})
			if err != nil {
				return nil, err
			}
			if len(answers) == 1 && answers[0] == *pass {
				return nil, nil
			}
			return nil, fmt.Errorf("invalid credentials")
		},
	}

	if *authorizedKey != "" {
		authorizedKeyData, err := os.ReadFile(*authorizedKey)
		if err != nil {
			log.Fatalf("failed to read authorized key: %v", err)
		}
		pubKey, _, _, _, err := ssh.ParseAuthorizedKey(authorizedKeyData)
		if err != nil {
			log.Fatalf("failed to parse authorized key: %v", err)
		}
		interactive := config.KeyboardInteractiveCallback
		if *requireCode {
			config.PasswordCallback = nil
			config.KeyboardInteractiveCallback = nil
		}
		config.PublicKeyCallback = func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == *user && bytes.Equal(key.Marshal(), pubKey.Marshal()) {
				if *requireCode {
					return nil, &ssh.PartialSuccessError{
						Next: ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: interactive},
					}
				}
				return nil, nil
			}
			return nil, fmt.Errorf("unknown public key for %s", c.User())
		}
	}

	config.AddHostKey(signer)

	// Configure algorithms
	if *kexAlgos != "" {
		config.KeyExchanges = splitCSV(*kexAlgos)
	}
	if *ciphers != "" {
		config.Ciphers = splitCSV(*ciphers)
	}
	if *macs != "" {
		config.MACs = splitCSV(*macs)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:"+*port)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()

	fmt.Printf("LISTENING:%d\n", listener.Addr().(*net.TCPAddr).Port)
	fmt.Printf("HOSTKEY:%s\n", ssh.FingerprintSHA256(signer.PublicKey()))
	fmt.Printf("HOSTKEY_PUB:%s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))))
	os.Stdout.Sync()

	// Shutdown on signal or timeout
	done := make(chan struct{})
	closeOnce := sync.Once{}
	shutdown := func() { closeOnce.Do(func() { close(done) }) }
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		shutdown()
	}()
	if *timeoutSec > 0 {
		go func() {
			time.Sleep(time.Duration(*timeoutSec) * time.Second)
			shutdown()
		}()
	}

	// Accept loop with shutdown
	go func() {
		<-done
		listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-done:
				return
			default:
				log.Printf("accept error: %v", err)
				continue
			}
		}
		go handleConn(conn, config, *shellMode, *originatorLog, *keepAliveMode, *directTcpIpGateDir, *tcpipForwardMode, *tcpipForwardLog)
	}
}

func handleConn(conn net.Conn, config *ssh.ServerConfig, shellMode string, originatorLog string, keepAliveMode string, directTcpIpGateDir string, tcpipForwardMode string, tcpipForwardLog string) {
	defer conn.Close()

	sshConn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		log.Printf("handshake error: %v", err)
		return
	}
	defer sshConn.Close()

	forwards := newTcpIpForwardManager(sshConn, keepAliveMode, tcpipForwardMode, tcpipForwardLog)
	defer forwards.closeAll()
	go forwards.handleGlobalRequests(reqs)

	for newChannel := range chans {
		switch newChannel.ChannelType() {
		case "session":
			channel, requests, err := newChannel.Accept()
			if err != nil {
				return
			}
			go handleSession(channel, requests, shellMode)
		case "direct-tcpip":
			go handleDirectTcpIp(newChannel, originatorLog, directTcpIpGateDir)
		default:
			newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
		}
	}
}

type tcpipForwardListener struct {
	listener net.Listener
	address  string
	port     uint32
}

type tcpipForwardManager struct {
	sshConn          *ssh.ServerConn
	keepAliveMode    string
	tcpipForwardMode string
	logPath          string
	mu               sync.Mutex
	logMu            sync.Mutex
	listeners        map[string]*tcpipForwardListener
	closed           bool
}

func newTcpIpForwardManager(sshConn *ssh.ServerConn, keepAliveMode string, tcpipForwardMode string, logPath string) *tcpipForwardManager {
	return &tcpipForwardManager{
		sshConn:          sshConn,
		keepAliveMode:    keepAliveMode,
		tcpipForwardMode: tcpipForwardMode,
		logPath:          logPath,
		listeners:        make(map[string]*tcpipForwardListener),
	}
}

func (m *tcpipForwardManager) logf(format string, args ...any) {
	if m.logPath == "" {
		return
	}
	m.logMu.Lock()
	defer m.logMu.Unlock()
	if f, err := os.OpenFile(m.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		fmt.Fprintf(f, format, args...)
		f.Close()
	}
}

func tcpipListenerKey(address string, port uint32) string {
	return net.JoinHostPort(address, strconv.FormatUint(uint64(port), 10))
}

func (m *tcpipForwardManager) handleGlobalRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "keepalive@openssh.com":
			if m.keepAliveMode == "ignore" {
				log.Printf("KEEPALIVE:ignored wantReply=%v", req.WantReply)
				continue
			}
			log.Printf("KEEPALIVE:replied wantReply=%v", req.WantReply)
			if req.WantReply {
				req.Reply(false, nil)
			}
		case "tcpip-forward":
			m.handleTcpIpForward(req)
		case "cancel-tcpip-forward":
			m.handleCancelTcpIpForward(req)
		default:
			if req.WantReply {
				req.Reply(false, nil)
			}
		}
	}
}

func (m *tcpipForwardManager) handleTcpIpForward(req *ssh.Request) {
	type tcpipForwardMsg struct {
		BindAddress string
		BindPort    uint32
	}
	var msg tcpipForwardMsg
	if err := ssh.Unmarshal(req.Payload, &msg); err != nil {
		m.logf("TCPIP_FORWARD_MALFORMED\n")
		if req.WantReply {
			req.Reply(false, nil)
		}
		return
	}
	m.logf("TCPIP_FORWARD:%s:%d\n", msg.BindAddress, msg.BindPort)
	switch m.tcpipForwardMode {
	case "reject":
		if req.WantReply {
			req.Reply(false, nil)
		}
		return
	case "ignore":
		return
	case "malformed":
		if req.WantReply {
			req.Reply(true, []byte{0, 0})
		}
		return
	}

	address := msg.BindAddress
	if address == "" {
		address = "0.0.0.0"
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(address, strconv.FormatUint(uint64(msg.BindPort), 10)))
	if err != nil {
		m.logf("TCPIP_FORWARD_REJECT:%s:%d\n", msg.BindAddress, msg.BindPort)
		if req.WantReply {
			req.Reply(false, nil)
		}
		return
	}
	port := uint32(listener.Addr().(*net.TCPAddr).Port)
	entry := &tcpipForwardListener{listener: listener, address: msg.BindAddress, port: port}
	key := tcpipListenerKey(msg.BindAddress, port)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		listener.Close()
		if req.WantReply {
			req.Reply(false, nil)
		}
		return
	}
	m.listeners[key] = entry
	if msg.BindPort != 0 && msg.BindPort != port {
		m.listeners[tcpipListenerKey(msg.BindAddress, msg.BindPort)] = entry
	}
	m.mu.Unlock()

	if m.tcpipForwardMode == "delayed-reply" {
		time.Sleep(300 * time.Millisecond)
	}
	m.logf("TCPIP_FORWARD_OK:%s:%d\n", msg.BindAddress, port)
	if req.WantReply {
		if msg.BindPort == 0 {
			req.Reply(true, ssh.Marshal(struct{ Port uint32 }{port}))
		} else {
			req.Reply(true, nil)
		}
	}
	go m.acceptForwardedConnections(entry)
}

func (m *tcpipForwardManager) handleCancelTcpIpForward(req *ssh.Request) {
	type tcpipForwardMsg struct {
		BindAddress string
		BindPort    uint32
	}
	var msg tcpipForwardMsg
	if err := ssh.Unmarshal(req.Payload, &msg); err != nil {
		m.logf("CANCEL_TCPIP_FORWARD_MALFORMED\n")
		if req.WantReply {
			req.Reply(false, nil)
		}
		return
	}
	m.logf("CANCEL_TCPIP_FORWARD:%s:%d\n", msg.BindAddress, msg.BindPort)
	if m.tcpipForwardMode == "reject-cancel" {
		if req.WantReply {
			req.Reply(false, nil)
		}
		return
	}
	key := tcpipListenerKey(msg.BindAddress, msg.BindPort)
	m.mu.Lock()
	entry, ok := m.listeners[key]
	if ok {
		delete(m.listeners, key)
		if entry.port != msg.BindPort {
			delete(m.listeners, tcpipListenerKey(msg.BindAddress, entry.port))
		}
	}
	m.mu.Unlock()
	if !ok {
		if req.WantReply {
			req.Reply(false, nil)
		}
		return
	}
	entry.listener.Close()
	m.logf("CANCEL_TCPIP_FORWARD_OK:%s:%d\n", msg.BindAddress, entry.port)
	if req.WantReply {
		req.Reply(true, nil)
	}
}

func (m *tcpipForwardManager) closeAll() {
	m.mu.Lock()
	m.closed = true
	listeners := make([]*tcpipForwardListener, 0, len(m.listeners))
	seen := make(map[*tcpipForwardListener]bool)
	for key, entry := range m.listeners {
		delete(m.listeners, key)
		if !seen[entry] {
			seen[entry] = true
			listeners = append(listeners, entry)
		}
	}
	m.mu.Unlock()
	for _, entry := range listeners {
		entry.listener.Close()
	}
}

func (m *tcpipForwardManager) acceptForwardedConnections(entry *tcpipForwardListener) {
	for {
		conn, err := entry.listener.Accept()
		if err != nil {
			return
		}
		go m.handleForwardedConnection(conn, entry)
	}
}

func (m *tcpipForwardManager) handleForwardedConnection(conn net.Conn, entry *tcpipForwardListener) {
	defer conn.Close()
	tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr)
	originatorAddress := "127.0.0.1"
	originatorPort := uint32(0)
	if ok {
		originatorAddress = tcpAddr.IP.String()
		originatorPort = uint32(tcpAddr.Port)
	}
	type forwardedTcpIpMsg struct {
		AddressConnected  string
		PortConnected     uint32
		OriginatorAddress string
		OriginatorPort    uint32
	}
	portConnected := entry.port
	if m.tcpipForwardMode == "wrong-port" {
		portConnected++
	}
	payload := ssh.Marshal(forwardedTcpIpMsg{
		AddressConnected:  entry.address,
		PortConnected:     portConnected,
		OriginatorAddress: originatorAddress,
		OriginatorPort:    originatorPort,
	})
	channel, requests, err := m.sshConn.OpenChannel("forwarded-tcpip", payload)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	m.logf("FORWARDED_CHANNEL:%s:%d:%s:%d\n", entry.address, entry.port, originatorAddress, originatorPort)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(conn, channel)
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		io.Copy(channel, conn)
		channel.CloseWrite()
	}()
	wg.Wait()
	channel.Close()
}

// serializedChannel serializes writes because x/crypto/ssh's WriteExtended
// reuses a per-stream packet buffer that is not safe for concurrent writers.
type serializedChannel struct {
	ssh.Channel
	mu       sync.Mutex
	stderrMu sync.Mutex
}

func (c *serializedChannel) Write(data []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Channel.Write(data)
}

func (c *serializedChannel) Stderr() io.ReadWriter {
	return &serializedWriter{ReadWriter: c.Channel.Stderr(), mu: &c.stderrMu}
}

type serializedWriter struct {
	io.ReadWriter
	mu *sync.Mutex
}

func (w *serializedWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.ReadWriter.Write(data)
}

func handleSession(channel ssh.Channel, requests <-chan *ssh.Request, shellMode string) {
	ch := &serializedChannel{Channel: channel}
	var termModes []byte
	started := false
	done := make(chan struct{})
	var once sync.Once
	finish := func() { once.Do(func() { close(done) }) }

	// Keep reading requests while the shell or command runs so later
	// window-change and env requests are still handled.
	go func() {
		for req := range requests {
			switch req.Type {
			case "pty-req":
				termModes = parsePtyModes(req.Payload)
				req.Reply(true, nil)
			case "env":
				if req.WantReply {
					req.Reply(true, nil)
				}
			case "window-change":
				cols, rows := parseWindowChange(req.Payload)
				ch.Write([]byte(fmt.Sprintf("RESIZE:%dx%d\r\n", cols, rows)))
				if req.WantReply {
					req.Reply(true, nil)
				}
			case "shell":
				if started {
					req.Reply(false, nil)
					continue
				}
				started = true
				req.Reply(true, nil)
				modes := termModes
				go func() {
					defer finish()
					switch shellMode {
					case "cisco":
						runCiscoShell(ch)
					default:
						runEchoShell(ch, modes)
					}
				}()
			case "exec":
				if started {
					req.Reply(false, nil)
					continue
				}
				started = true
				req.Reply(true, nil)
				payload := req.Payload
				go func() {
					defer finish()
					handleExec(ch, payload)
				}()
			case "subsystem":
				req.Reply(false, nil)
			default:
				if req.WantReply {
					req.Reply(false, nil)
				}
			}
		}
		finish()
	}()

	<-done
	ch.Close()
}

// RFC 4254 encodes window width before height.
func parseWindowChange(payload []byte) (uint32, uint32) {
	if len(payload) < 8 {
		return 0, 0
	}
	return binary.BigEndian.Uint32(payload[0:4]), binary.BigEndian.Uint32(payload[4:8])
}

// parsePtyModes extracts the encoded terminal modes bytes from a pty-req payload.
// Layout: term(string) + width_chars(u32) + height_rows(u32) + width_px(u32) + height_px(u32) + modes(string)
func parsePtyModes(payload []byte) []byte {
	if len(payload) < 4 {
		return nil
	}
	// Skip TERM string
	termLen := int(payload[0])<<24 | int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	off := 4 + termLen
	// Skip 4 uint32 fields (16 bytes)
	off += 16
	if off+4 > len(payload) {
		return nil
	}
	modesLen := int(payload[off])<<24 | int(payload[off+1])<<16 | int(payload[off+2])<<8 | int(payload[off+3])
	off += 4
	if off+modesLen > len(payload) {
		return nil
	}
	return payload[off : off+modesLen]
}

// --- Direct TCP/IP forwarding: connects to the requested host:port ---

func handleDirectTcpIp(newChannel ssh.NewChannel, originatorLog string, gateDir string) {
	// Parse the direct-tcpip payload: host(string), port(uint32), originator(string), originatorPort(uint32)
	type directTcpIpMsg struct {
		Host           string
		Port           uint32
		OriginatorIP   string
		OriginatorPort uint32
	}
	var msg directTcpIpMsg
	if err := ssh.Unmarshal(newChannel.ExtraData(), &msg); err != nil {
		newChannel.Reject(ssh.ConnectionFailed, "failed to parse direct-tcpip request")
		return
	}
	if originatorLog != "" {
		if f, err := os.OpenFile(originatorLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
			fmt.Fprintf(f, "ORIGINATOR:%s:%d\n", msg.OriginatorIP, msg.OriginatorPort)
			f.Close()
		}
	}

	if gateDir != "" {
		_ = os.MkdirAll(gateDir, 0755)
		_ = os.WriteFile(filepath.Join(gateDir, "open-requested"), []byte("requested\n"), 0644)
		release := filepath.Join(gateDir, "release")
		for {
			if _, err := os.Stat(release); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	dest := net.JoinHostPort(msg.Host, fmt.Sprintf("%d", msg.Port))
	conn, err := net.DialTimeout("tcp", dest, 5*time.Second)
	if err != nil {
		newChannel.Reject(ssh.ConnectionFailed, err.Error())
		return
	}

	channel, requests, err := newChannel.Accept()
	if err != nil {
		conn.Close()
		return
	}
	go ssh.DiscardRequests(requests)

	// Bidirectional copy
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(conn, channel)
		if tc, ok := conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		io.Copy(channel, conn)
		channel.CloseWrite()
	}()
	wg.Wait()
	channel.Close()
	conn.Close()
}

// --- Echo shell: echoes input, responds to "exit" ---

func runEchoShell(ch ssh.Channel, termModes []byte) {
	defer ch.Close()
	if len(termModes) > 0 {
		ch.Write([]byte("TERMMODES:" + fmt.Sprintf("%x", termModes) + "\r\n"))
	}
	ch.Write([]byte("$ "))

	buf := make([]byte, 4096)
	var line strings.Builder
	pendingCR := false
	handleLine := func() bool {
		cmd := strings.TrimSpace(line.String())
		line.Reset()
		if cmd == "exit" {
			ch.Write([]byte("\r\nbye\r\n"))
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{0}))
			return false
		}
		ch.Write([]byte("\r\n$ "))
		return true
	}

	for {
		n, err := ch.Read(buf)
		if n > 0 {
			ch.Write(buf[:n])
			for _, b := range buf[:n] {
				if pendingCR {
					pendingCR = false
					if b == '\n' {
						if !handleLine() {
							return
						}
						continue
					}
					if !handleLine() {
						return
					}
				}
				switch b {
				case '\r':
					pendingCR = true
				case '\n':
					if !handleLine() {
						return
					}
				default:
					line.WriteByte(b)
				}
			}
		}
		if err != nil {
			if pendingCR {
				handleLine()
			}
			return
		}
	}
}

// --- Cisco IOS shell simulator ---

type ciscoState int

const (
	ciscoUser ciscoState = iota
	ciscoPrivileged
	ciscoConfig
)

func runCiscoShell(ch ssh.Channel) {
	defer ch.Close()

	hostname := "Router"
	state := ciscoUser
	enablePass := "enable"

	writePrompt := func() {
		switch state {
		case ciscoUser:
			ch.Write([]byte(hostname + ">"))
		case ciscoPrivileged:
			ch.Write([]byte(hostname + "#"))
		case ciscoConfig:
			ch.Write([]byte(hostname + "(config)#"))
		}
	}

	ch.Write([]byte("\r\n" + hostname + ">"))

	buf := make([]byte, 4096)
	var line strings.Builder
	waitingForPassword := false

	for {
		n, err := ch.Read(buf)
		if err != nil {
			return
		}
		data := string(buf[:n])
		ch.Write(buf[:n]) // echo

		line.WriteString(data)
		if !strings.Contains(data, "\n") && !strings.Contains(data, "\r") {
			continue
		}

		cmd := strings.TrimSpace(line.String())
		line.Reset()

		if waitingForPassword {
			waitingForPassword = false
			if cmd == enablePass {
				state = ciscoPrivileged
				ch.Write([]byte("\r\n"))
				writePrompt()
			} else {
				ch.Write([]byte("\r\n% Bad secrets\r\n\r\n"))
				writePrompt()
			}
			continue
		}

		switch {
		case cmd == "enable" && state == ciscoUser:
			ch.Write([]byte("\r\nPassword: "))
			waitingForPassword = true
		case cmd == "disable" && state == ciscoPrivileged:
			state = ciscoUser
			ch.Write([]byte("\r\n"))
			writePrompt()
		case cmd == "configure terminal" && state == ciscoPrivileged:
			state = ciscoConfig
			ch.Write([]byte("\r\nEnter configuration commands, one per line.  End with CNTL/Z.\r\n"))
			writePrompt()
		case cmd == "end" && state == ciscoConfig:
			state = ciscoPrivileged
			ch.Write([]byte("\r\n"))
			writePrompt()
		case cmd == "exit":
			switch state {
			case ciscoConfig:
				state = ciscoPrivileged
				ch.Write([]byte("\r\n"))
				writePrompt()
			case ciscoPrivileged:
				state = ciscoUser
				ch.Write([]byte("\r\n"))
				writePrompt()
			case ciscoUser:
				ch.Write([]byte("\r\n"))
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{0}))
				return
			}
		case strings.HasPrefix(cmd, "show version"):
			ch.Write([]byte("\r\nCisco IOS Software, Test Version 15.1(4)M\r\nRouter uptime is 0 minutes\r\n"))
			writePrompt()
		case strings.HasPrefix(cmd, "show running-config"):
			ch.Write([]byte("\r\nBuilding configuration...\r\n\r\nCurrent configuration : 0 bytes\r\nhostname " + hostname + "\r\nend\r\n"))
			writePrompt()
		case cmd == "terminal length 0" || cmd == "terminal pager 0":
			ch.Write([]byte("\r\n"))
			writePrompt()
		case cmd == "":
			ch.Write([]byte("\r\n"))
			writePrompt()
		default:
			ch.Write([]byte("\r\n% Unknown command: " + cmd + "\r\n"))
			writePrompt()
		}
	}
}

// --- Exec handler ---

func handleExec(ch ssh.Channel, payload []byte) {
	defer ch.Close()

	if len(payload) < 4 {
		return
	}
	cmdLen := int(payload[0])<<24 | int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if len(payload) < 4+cmdLen {
		return
	}
	command := string(payload[4 : 4+cmdLen])

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", command)
	} else {
		cmd = exec.Command("sh", "-c", command)
	}

	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	stdin, _ := cmd.StdinPipe()
	if err := cmd.Start(); err != nil {
		ch.Write([]byte(err.Error() + "\n"))
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{1}))
		return
	}

	// Copy stdin from channel in background; it will terminate when the channel
	// sends EOF or when we close stdin after the command exits.
	go func() { io.Copy(stdin, ch); stdin.Close() }()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(ch, stdout) }()
	go func() { defer wg.Done(); io.Copy(ch.Stderr(), stderr) }()
	wg.Wait()
	waitErr := cmd.Wait()
	// Keep stdin open until the output pipes finish so uploads such as
	// `cat > /dev/null` can stream until the client sends EOF.
	stdin.Close()

	exitCode := uint32(255)
	signalName := ""
	if cmd.ProcessState != nil {
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			exitCode = uint32(128 + int(ws.Signal()))
			signalName = posixSignalName(ws.Signal())
		} else if code := cmd.ProcessState.ExitCode(); code >= 0 {
			exitCode = uint32(code)
		}
	}
	if waitErr != nil {
		if _, ok := waitErr.(*exec.ExitError); !ok {
			log.Printf("command wait error: %v", waitErr)
		}
	}
	if signalName != "" {
		ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
			Signal     string
			CoreDumped bool
			Error      string
			Lang       string
		}{signalName, false, "", ""}))
	} else {
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{exitCode}))
	}
}

// --- Key generation ---

func generateHostKey(keyType string) ssh.Signer {
	var privKey interface{}
	var err error

	switch keyType {
	case "rsa":
		privKey, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ecdsa256":
		privKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa384":
		privKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ecdsa521":
		privKey, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default: // ed25519
		_, privKey, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		log.Fatalf("failed to generate %s key: %v", keyType, err)
	}

	privBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		log.Fatal(err)
	}

	pemBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privBytes})
	signer, err := ssh.ParsePrivateKey(pemBlock)
	if err != nil {
		log.Fatal(err)
	}
	return signer
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	var result []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}
