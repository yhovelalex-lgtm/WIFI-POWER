package router

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

// FindChromeExecutable locates Google Chrome on Windows/Linux/macOS.
func FindChromeExecutable() string {
	if runtime.GOOS == "windows" {
		candidates := []string{
			filepath.Join(os.Getenv("ProgramFiles"), "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(os.Getenv("ProgramFiles(x86)"), "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(os.Getenv("LocalAppData"), "Google", "Chrome", "Application", "chrome.exe"),
		}
		for _, p := range candidates {
			if p != "" {
				if _, err := os.Stat(p); err == nil {
					return p
				}
			}
		}
		if p, err := exec.LookPath("chrome.exe"); err == nil {
			return p
		}
		return ""
	}
	for _, bin := range []string{"google-chrome", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(bin); err == nil {
			return p
		}
	}
	return ""
}

// TryCDPFetchClients launches headless Google Chrome with a temporary profile,
// navigates to the Claro router admin page, fills common username/password fields,
// and extracts visible MAC/IP tuples via a minimal stdlib RFC 6455 CDP WebSocket.
func TryCDPFetchClients(ctx context.Context, profile RouterProfile, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
	chromeBin := FindChromeExecutable()
	if chromeBin == "" {
		return nil, false, "Google Chrome no encontrado para automatización CDP"
	}
	if creds.Username == "" && creds.Password == "" {
		return nil, false, "sin credenciales para automatización CDP"
	}

	cdpCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// Pick a free ephemeral loopback port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, false, err.Error()
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	tmpDir, err := os.MkdirTemp("", "wifi-power-cdp-*")
	if err != nil {
		return nil, false, err.Error()
	}
	defer os.RemoveAll(tmpDir)

	args := []string{
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--ignore-certificate-errors",
		fmt.Sprintf("--remote-debugging-port=%d", port),
		fmt.Sprintf("--user-data-dir=%s", tmpDir),
		profile.URL,
	}
	cmd := exec.CommandContext(cdpCtx, chromeBin, args...)
	if err := cmd.Start(); err != nil {
		return nil, false, fmt.Sprintf("no se pudo iniciar Chrome headless: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}()

	wsURL, err := waitForCDPTarget(cdpCtx, port)
	if err != nil {
		return nil, false, fmt.Sprintf("CDP no respondió: %v", err)
	}

	ws, err := dialWS(cdpCtx, wsURL)
	if err != nil {
		return nil, false, fmt.Sprintf("error conectando WebSocket CDP: %v", err)
	}
	defer ws.Close()

	// Wait briefly for initial DOM render.
	select {
	case <-time.After(1400 * time.Millisecond):
	case <-cdpCtx.Done():
		return nil, false, "tiempo agotado cargando panel del router"
	}

	userJSON, _ := json.Marshal(creds.Username)
	passJSON, _ := json.Marshal(creds.Password)
	loginJS := fmt.Sprintf(`(() => {
		const user = %s, pass = %s;
		const pwInput = document.querySelector('input[type="password"]');
		if (!pwInput) return "no_pw";
		const inputs = Array.from(document.querySelectorAll('input[type="text"], input[type="email"], input:not([type])'));
		const uInput = inputs.find(el => el.offsetParent !== null && !el.disabled);
		if (uInput) { uInput.value = user; uInput.dispatchEvent(new Event('input', {bubbles:true})); }
		pwInput.value = pass;
		pwInput.dispatchEvent(new Event('input', {bubbles:true}));
		const btn = document.querySelector('button[type="submit"], input[type="submit"], button[id*="login" i], input[id*="login" i], button[class*="login" i]');
		if (btn) { btn.click(); return "clicked"; }
		if (pwInput.form) { pwInput.form.submit(); return "submitted"; }
		return "filled";
	})()`, string(userJSON), string(passJSON))

	_, _ = cdpEval(ws, 1, loginJS)

	select {
	case <-time.After(2200 * time.Millisecond):
	case <-cdpCtx.Done():
		return nil, false, "tiempo agotado tras iniciar sesión en router"
	}

	scrapeJS := `(() => {
		let txt = document.body ? document.body.innerText + "\n" + document.body.innerHTML : "";
		for (const f of document.querySelectorAll('iframe, frame')) {
			try {
				if (f.contentDocument && f.contentDocument.body) {
					txt += "\n" + f.contentDocument.body.innerText + "\n" + f.contentDocument.body.innerHTML;
				}
			} catch (_) {}
		}
		return txt.slice(0, 180000);
	})()`
	rawText, err := cdpEval(ws, 2, scrapeJS)
	if err != nil {
		return nil, false, fmt.Sprintf("error leyendo DOM del router: %v", err)
	}
	hosts := extractHostsFromText(rawText)
	if len(hosts) == 0 {
		return nil, false, "Chrome CDP inició sesión pero no halló tabla de dispositivos visible"
	}
	return hosts, true, "Equipos extraídos mediante Chrome CDP"
}

type cdpTarget struct {
	Type                 string `json:"type"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

func waitForCDPTarget(ctx context.Context, port int) (string, error) {
	endpoint := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)
	client := &http.Client{Timeout: 500 * time.Millisecond}
	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		resp, err := client.Get(endpoint)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			var targets []cdpTarget
			if json.Unmarshal(body, &targets) == nil {
				for _, t := range targets {
					if t.Type == "page" && t.WebSocketDebuggerURL != "" {
						return t.WebSocketDebuggerURL, nil
					}
				}
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
}

type miniWS struct {
	conn net.Conn
	br   *bufio.Reader
}

func dialWS(ctx context.Context, rawURL string) (*miniWS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	wsKey := base64.StdEncoding.EncodeToString(keyBytes)

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, u.Host, wsKey)
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		_ = conn.Close()
		return nil, fmt.Errorf("handshake WebSocket falló: %s", strings.TrimSpace(statusLine))
	}
	sum := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])
	gotAccept := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "sec-websocket-accept:") {
			gotAccept = strings.TrimSpace(trimmed[len("sec-websocket-accept:"):])
		}
	}
	if gotAccept != wantAccept {
		_ = conn.Close()
		return nil, fmt.Errorf("Sec-WebSocket-Accept inválido")
	}
	return &miniWS{conn: conn, br: br}, nil
}

func (w *miniWS) Close() error {
	return w.conn.Close()
}

func (w *miniWS) writeText(payload []byte) error {
	var hdr []byte
	hdr = append(hdr, 0x81) // FIN + text frame
	n := len(payload)
	switch {
	case n <= 125:
		hdr = append(hdr, 0x80|byte(n))
	case n <= 65535:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 0x80|127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, ext[:]...)
	}
	mask := make([]byte, 4)
	_, _ = rand.Read(mask)
	hdr = append(hdr, mask...)
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := w.conn.Write(hdr); err != nil {
		return err
	}
	_, err := w.conn.Write(masked)
	return err
}

func (w *miniWS) readText() ([]byte, error) {
	for {
		b0, err := w.br.ReadByte()
		if err != nil {
			return nil, err
		}
		b1, err := w.br.ReadByte()
		if err != nil {
			return nil, err
		}
		opcode := b0 & 0x0f
		isMasked := (b1 & 0x80) != 0
		length := uint64(b1 & 0x7f)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		if length > 4*1024*1024 {
			return nil, fmt.Errorf("frame WebSocket demasiado grande: %d", length)
		}
		var mask [4]byte
		if isMasked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return nil, err
			}
		}
		data := make([]byte, length)
		if _, err := io.ReadFull(w.br, data); err != nil {
			return nil, err
		}
		if isMasked {
			for i := range data {
				data[i] ^= mask[i%4]
			}
		}
		if opcode == 0x8 {
			return nil, io.EOF
		}
		if opcode == 0x9 { // ping -> ignore / best effort
			continue
		}
		if opcode == 0x1 {
			return data, nil
		}
	}
}

func cdpEval(ws *miniWS, id int, expr string) (string, error) {
	cmd, _ := json.Marshal(map[string]any{
		"id":     id,
		"method": "Runtime.evaluate",
		"params": map[string]any{
			"expression":    expr,
			"returnByValue": true,
		},
	})
	if err := ws.writeText(cmd); err != nil {
		return "", err
	}
	for {
		raw, err := ws.readText()
		if err != nil {
			return "", err
		}
		var msg struct {
			ID     int `json:"id"`
			Result struct {
				Result struct {
					Value any `json:"value"`
				} `json:"result"`
			} `json:"result"`
		}
		if json.Unmarshal(raw, &msg) != nil {
			continue
		}
		if msg.ID == id {
			if s, ok := msg.Result.Result.Value.(string); ok {
				return s, nil
			}
			return "", nil
		}
	}
}
