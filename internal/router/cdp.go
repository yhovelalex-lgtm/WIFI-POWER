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

func startHeadlessCDP(ctx context.Context, targetURL string) (ws *miniWS, cleanup func(), err error) {
	chromeBin := FindChromeExecutable()
	if chromeBin == "" {
		return nil, nil, fmt.Errorf("Google Chrome no encontrado para automatización CDP")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	tmpDir, err := os.MkdirTemp("", "wifi-power-cdp-*")
	if err != nil {
		return nil, nil, err
	}

	args := []string{
		"--headless=new",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--ignore-certificate-errors",
		"--disable-dev-shm-usage",
	}
	if runtime.GOOS == "linux" {
		args = append(args, "--no-sandbox")
	}
	args = append(args,
		fmt.Sprintf("--remote-debugging-port=%d", port),
		fmt.Sprintf("--user-data-dir=%s", tmpDir),
		targetURL,
	)

	cmd := exec.CommandContext(ctx, chromeBin, args...)
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, nil, fmt.Errorf("no se pudo iniciar Chrome headless: %w", err)
	}

	cleanup = func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = os.RemoveAll(tmpDir)
	}

	wsURL, err := waitForCDPTarget(ctx, port)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("CDP no respondió: %w", err)
	}
	ws, err = dialWS(ctx, wsURL)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("error conectando WebSocket CDP: %w", err)
	}
	return ws, cleanup, nil
}

func cdpLoginRouter(ctx context.Context, ws *miniWS, seq *int, creds store.RouterCredentials) (bool, string) {
	select {
	case <-time.After(1100 * time.Millisecond):
	case <-ctx.Done():
		return false, "tiempo agotado cargando panel del router"
	}

	userJSON, _ := json.Marshal(creds.Username)
	passJSON, _ := json.Marshal(creds.Password)
	loginJS := fmt.Sprintf(`(() => {
		const user = %s, pass = %s;
		function getDocs() {
			const docs = [document];
			for (const f of document.querySelectorAll('iframe, frame')) {
				try { if (f.contentDocument) docs.push(f.contentDocument); } catch (_) {}
			}
			return docs;
		}
		function fire(el) {
			el.dispatchEvent(new Event('input', {bubbles:true}));
			el.dispatchEvent(new Event('change', {bubbles:true}));
			el.dispatchEvent(new KeyboardEvent('keyup', {bubbles:true}));
		}
		for (const d of getDocs()) {
			const pwInput = d.querySelector('input[type="password"]');
			if (!pwInput) continue;
			const inputs = Array.from(d.querySelectorAll('input[type="text"], input[type="email"], input:not([type])'));
			const uInput = inputs.find(el => !el.disabled && el.offsetParent !== null) || inputs[0];
			if (uInput) { uInput.value = user; fire(uInput); }
			pwInput.value = pass;
			fire(pwInput);
			const btn = d.querySelector('button[type="submit"], input[type="submit"], button[id*="login" i], input[id*="login" i], button[class*="login" i]');
			if (btn) { btn.click(); return "clicked"; }
			if (pwInput.form) { pwInput.form.submit(); return "submitted"; }
			return "filled";
		}
		return "already_logged_or_no_pw";
	})()`, string(userJSON), string(passJSON))

	*seq++
	status, err := cdpEval(ws, *seq, loginJS)
	if err != nil {
		return false, err.Error()
	}
	if status == "clicked" || status == "submitted" || status == "filled" {
		select {
		case <-time.After(1400 * time.Millisecond):
		case <-ctx.Done():
			return false, "tiempo agotado tras iniciar sesión en router"
		}
		// Check whether login screen rejected password.
		*seq++
		checkJS := `(() => {
			const pw = document.querySelector('input[type="password"]');
			if (pw && pw.offsetParent !== null) {
				const txt = (document.body?.innerText || '').toLowerCase();
				if (txt.includes('incorrect') || txt.includes('inválid') || txt.includes('invalid') || txt.includes('error')) {
					return "failed";
				}
			}
			return "ok";
		})()`
		res, _ := cdpEval(ws, *seq, checkJS)
		if res == "failed" {
			return false, "usuario o contraseña incorrectos en el router"
		}
	}
	return true, "ok"
}

// TryCDPFetchClients launches headless Google Chrome, logs into the Claro router
// admin page (including frames), and extracts dual-band MAC/IP tuples.
func TryCDPFetchClients(ctx context.Context, profile RouterProfile, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
	if creds.Username == "" && creds.Password == "" {
		return nil, false, "sin credenciales para automatización CDP"
	}
	cdpCtx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()

	ws, cleanup, err := startHeadlessCDP(cdpCtx, profile.URL)
	if err != nil {
		return nil, false, err.Error()
	}
	defer cleanup()
	defer ws.Close()

	seq := 0
	if ok, msg := cdpLoginRouter(cdpCtx, ws, &seq, creds); !ok {
		return nil, false, msg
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
	seq++
	rawText, err := cdpEval(ws, seq, scrapeJS)
	if err != nil {
		return nil, false, fmt.Sprintf("error leyendo DOM del router: %v", err)
	}
	hosts := extractHostsFromTextWithProfile(rawText, profile)
	if len(hosts) == 0 {
		return nil, false, "Chrome CDP inició sesión pero no halló tabla de dispositivos visible"
	}
	return hosts, true, "Equipos extraídos mediante Chrome CDP"
}

// TryCDPApplyPolicy uses headless Google Chrome CDP to log into the Claro router,
// navigate to MAC Filtering / Access Control, apply rules on MERMA 1 (2.4 GHz)
// and/or MERMA AC (5 GHz AC), and verify the resulting DOM state.
func TryCDPApplyPolicy(ctx context.Context, profile RouterProfile, creds store.RouterCredentials, mode, scope string, blockedMACs, trustedMACs []string) (bool, string) {
	if creds.Username == "" && creds.Password == "" {
		return false, "sin credenciales para automatización CDP"
	}
	cdpCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()

	ws, cleanup, err := startHeadlessCDP(cdpCtx, profile.URL)
	if err != nil {
		return false, err.Error()
	}
	defer cleanup()
	defer ws.Close()

	seq := 0
	if ok, msg := cdpLoginRouter(cdpCtx, ws, &seq, creds); !ok {
		return false, msg
	}

	// Step 1: navigate to MAC filter / Access Control section if not already there.
	navJS := `(() => {
		const keywords = ['filtrado mac', 'filtro mac', 'mac filter', 'mac filtering', 'control de acceso', 'access control', 'lista negra'];
		function getDocs() {
			const docs = [document];
			for (const f of document.querySelectorAll('iframe, frame')) {
				try { if (f.contentDocument) docs.push(f.contentDocument); } catch (_) {}
			}
			return docs;
		}
		for (const d of getDocs()) {
			const els = Array.from(d.querySelectorAll('a, button, li, [role="tab"]'));
			const match = els.find(el => {
				const t = (el.textContent || el.getAttribute('aria-label') || '').trim().toLowerCase();
				return keywords.some(k => t.includes(k));
			});
			if (match) { match.click(); return "clicked:" + (match.textContent || '').trim(); }
		}
		return "stay";
	})()`
	seq++
	navRes, _ := cdpEval(ws, seq, navJS)
	if strings.HasPrefix(navRes, "clicked:") {
		select {
		case <-time.After(900 * time.Millisecond):
		case <-cdpCtx.Done():
			return false, "tiempo agotado abriendo sección de filtrado MAC"
		}
	}

	bands := targetBandsList(scope)
	ssid24 := profile.SSID24
	if ssid24 == "" {
		ssid24 = "MERMA 1"
	}
	ssid5 := profile.SSID5
	if ssid5 == "" {
		ssid5 = "MERMA AC"
	}

	desired := blockedMACs
	removeList := trustedMACs
	if mode == store.FilterModeWhitelist {
		desired = trustedMACs
		removeList = blockedMACs
	}
	if desired == nil {
		desired = []string{}
	}
	if removeList == nil {
		removeList = []string{}
	}

	// Step 2: apply MAC filter across every target band/SSID.
	var verifiedBands []string
	for _, band := range bands {
		desiredJSON, _ := json.Marshal(desired)
		removeJSON, _ := json.Marshal(removeList)
		bandJSON, _ := json.Marshal(band)
		modeJSON, _ := json.Marshal(mode)
		s24JSON, _ := json.Marshal(ssid24)
		s5JSON, _ := json.Marshal(ssid5)

		applyJS := fmt.Sprintf(`(() => {
			const band = %s, mode = %s, s24 = %s, s5 = %s;
			const desired = (%s || []).map(m => m.toUpperCase());
			const removeList = (%s || []).map(m => m.toUpperCase());

			function getTargetDoc() {
				const docs = [document];
				for (const f of document.querySelectorAll('iframe, frame')) {
					try { if (f.contentDocument) docs.push(f.contentDocument); } catch (_) {}
				}
				for (const d of docs) {
					if (d.querySelector('input[name*="mac" i], input[id*="mac" i], input[placeholder*="AA:" i], input[placeholder*="MAC" i], select[id*="band" i], select[id*="ssid" i], select[name*="band" i], select[name*="ssid" i]')) {
						return d;
					}
				}
				return document;
			}
			const doc = getTargetDoc();
			const matchBandTokens = band === '5GHz'
				? [s5.toLowerCase(), '5g', '5 ghz', 'ac', 'ssid-5', 'ssid5', 'ssid2']
				: [s24.toLowerCase(), '2.4', 'ssid-1', 'ssid1'];

			// 1. Select Wi-Fi band/SSID dropdown or tab
			const bandSel = doc.querySelector('select[id*="band" i], select[name*="band" i], select[id*="ssid" i], select[name*="ssid" i]');
			if (bandSel) {
				const opt = Array.from(bandSel.options).find(o => {
					const hay = (o.value + ' ' + o.text).toLowerCase();
					return matchBandTokens.some(tok => tok && hay.includes(tok));
				});
				if (opt) {
					bandSel.value = opt.value;
					bandSel.dispatchEvent(new Event('change', {bubbles:true}));
				}
			}

			// 2. Enable MAC filter checkbox if present
			const enableCb = doc.querySelector('input[type="checkbox"][id*="enable" i], input[type="checkbox"][name*="enable" i], input[type="checkbox"][id*="filter" i]');
			if (enableCb && !enableCb.checked) {
				enableCb.checked = true;
				enableCb.dispatchEvent(new Event('change', {bubbles:true}));
			}

			// 3. Select policy mode (blacklist / whitelist)
			const modeSel = doc.querySelector('select[id*="mode" i], select[name*="mode" i], select[id*="policy" i], select[name*="policy" i]');
			if (modeSel) {
				const tokens = mode === 'whitelist'
					? ['allow', 'permit', 'whitelist', 'lista blanca', 'permitir']
					: ['deny', 'block', 'blacklist', 'lista negra', 'prohibir'];
				const opt = Array.from(modeSel.options).find(o => {
					const hay = (o.value + ' ' + o.text).toLowerCase();
					return tokens.some(tok => hay.includes(tok));
				});
				if (opt) {
					modeSel.value = opt.value;
					modeSel.dispatchEvent(new Event('change', {bubbles:true}));
				}
			}

			// Locate MAC filter table specifically (fallback to doc.body ONLY if no <table> exists at all).
			const filterTable = doc.querySelector('table[id*="mac" i], table[id*="filter" i], table[class*="mac" i], table');
			const readFilterText = () => ((filterTable ? filterTable.innerText : (doc.body ? doc.body.innerText : '')) || '').toUpperCase().replace(/-/g, ':');

			// 4. Delete rows matching removeList (e.g. "Dar permiso" unblocking)
			const rows = Array.from((filterTable || doc).querySelectorAll('tr'));
			for (const mac of removeList) {
				for (const tr of rows) {
					const rowTxt = (tr.innerText || '').toUpperCase().replace(/-/g, ':');
					if (!rowTxt.includes(mac)) continue;
					const delBtn = tr.querySelector('button[data-action="delete" i], button[class*="del" i], a[class*="del" i], button, input[type="button"]');
					if (delBtn) {
						const lbl = ((delBtn.textContent || delBtn.value || '') + '').toLowerCase();
						if (lbl.includes('elim') || lbl.includes('quit') || lbl.includes('del') || lbl.includes('remov') || lbl.includes('borr') || delBtn.getAttribute('data-action') === 'delete') {
							delBtn.click();
						}
					}
				}
			}

			// 5. Add missing desired MACs via single text input
			const macInput = Array.from(doc.querySelectorAll('input[name*="mac" i], input[id*="mac" i], input[placeholder*="MAC" i], input[placeholder*="AA:" i]')).find(el => el.offsetParent !== null) || null;
			if (!macInput) return "NO_MAC_INPUT";

			const isVis = (el) => el && el.offsetParent !== null && !el.disabled;
			const allBtns = Array.from(doc.querySelectorAll('button, input[type="button"], input[type="submit"]')).filter(isVis);
			const btnLabel = (el) => ((el.textContent || el.value || '') + ' ' + (el.id || '') + ' ' + (el.name || '')).toLowerCase();
			const addBtn = allBtns.find(b => /add|agregar|añadir/.test(btnLabel(b)))
				|| (macInput.form && Array.from(macInput.form.querySelectorAll('button, input[type="submit"]')).find(isVis))
				|| allBtns.find(b => b.type === 'submit')
				|| null;

			let tableNow = readFilterText();
			let actions = 0;
			for (const mac of desired) {
				if (tableNow.includes(mac)) continue;
				macInput.value = mac;
				macInput.dispatchEvent(new Event('input', {bubbles:true}));
				macInput.dispatchEvent(new Event('change', {bubbles:true}));
				if (addBtn) {
					addBtn.click();
					actions++;
					tableNow = readFilterText();
				}
			}

			// 6. Optional Save / Apply button if present separately
			const saveBtn = Array.from(doc.querySelectorAll('button, input[type="button"], input[type="submit"]')).find(b => {
				const t = (b.textContent || b.value || '').trim().toLowerCase();
				return t === 'guardar' || t === 'aplicar' || t === 'save' || t === 'apply';
			});
			if (saveBtn && saveBtn !== addBtn) {
				saveBtn.click();
			}

			// Verify all desired MACs present and no removed MACs remain in the selected band table
			const finalTxt = readFilterText();
			const missing = desired.filter(m => !finalTxt.includes(m));
			const leftover = removeList.filter(m => finalTxt.includes(m));
			return JSON.stringify({ok: missing.length === 0 && leftover.length === 0, actions, missing, leftover});
		})()`, string(bandJSON), string(modeJSON), string(s24JSON), string(s5JSON), string(desiredJSON), string(removeJSON))

		seq++
		resStr, err := cdpEval(ws, seq, applyJS)
		if err != nil {
			return false, fmt.Sprintf("error aplicando regla CDP en %s: %v", band, err)
		}
		if resStr == "NO_MAC_INPUT" {
			return false, "no se encontró campo de filtrado MAC en el router"
		}
		var parsed struct {
			OK      bool     `json:"ok"`
			Missing []string `json:"missing"`
		}
		if json.Unmarshal([]byte(resStr), &parsed) != nil || !parsed.OK {
			return false, fmt.Sprintf("Chrome CDP no pudo confirmar el cambio en %s (%s)", band, resStr)
		}
		verifiedBands = append(verifiedBands, band)
	}

	if len(verifiedBands) == 0 {
		return false, "no se aplicó ninguna banda mediante Chrome CDP"
	}
	label := formatTargetSignals(scope, ssid24, ssid5)
	return true, fmt.Sprintf("Regla aplicada y verificada vía Chrome CDP (%s).", label)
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
		if opcode == 0x9 {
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
