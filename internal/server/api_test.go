package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/netscan"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/router"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

func TestFullServerLifecycle(t *testing.T) {
	dir := t.TempDir()
	vaultPath := filepath.Join(dir, "vault.json")
	statePath := filepath.Join(dir, "data.json")

	vault, err := store.OpenVault(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.OpenState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	mgr := router.NewManager(true)
	srv := NewServer(Config{
		Vault:     vault,
		State:     state,
		RouterMgr: mgr,
		Port:      8787,
		NetInfo: netscan.NetworkInfo{
			InterfaceName: "Wi-Fi",
			HostIP:        "192.168.100.10",
			HostMAC:       "F4:8C:50:22:18:9A",
			SubnetCIDR:    "192.168.100.0/24",
			GatewayIP:     "192.168.100.1",
		},
	})
	handler := srv.Handler()

	doReq := func(method, path, remoteAddr, token string, body any) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.RemoteAddr = remoteAddr
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. CORS & Private Network Access preflight from GitHub Pages.
	preReq := httptest.NewRequest(http.MethodOptions, "/api/health", nil)
	preReq.Header.Set("Origin", "https://yhovelalex-lgtm.github.io")
	preReq.Header.Set("Access-Control-Request-Private-Network", "true")
	preRec := httptest.NewRecorder()
	handler.ServeHTTP(preRec, preReq)
	if preRec.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatalf("missing PNA header on preflight")
	}

	// 2. Non-loopback intruder CANNOT perform initial PIN setup.
	lanSetup := doReq(http.MethodPost, "/api/auth/setup", "192.168.100.37:5555", "", map[string]string{"pin": "1234"})
	if lanSetup.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for LAN setup hijack, got %d", lanSetup.Code)
	}

	// 3. Loopback setup succeeds and performs initial simulator scan.
	setupRec := doReq(http.MethodPost, "/api/auth/setup", "127.0.0.1:5000", "", map[string]string{"pin": "5588"})
	if setupRec.Code != http.StatusOK {
		t.Fatalf("loopback setup failed: %d %s", setupRec.Code, setupRec.Body.String())
	}
	var setupResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(setupRec.Body.Bytes(), &setupResp)
	tok := setupResp.Token
	if tok == "" {
		t.Fatalf("expected session token")
	}

	// 4. Unauthorized LAN access to dashboard is rejected.
	if rec := doReq(http.MethodGet, "/api/dashboard", "192.168.100.37:1234", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rec.Code)
	}

	// 5. Rate limiting on failed logins (5 failures -> 429).
	for i := 0; i < 5; i++ {
		r := doReq(http.MethodPost, "/api/auth/login", "192.168.100.99:4000", "", map[string]string{"pin": "0000"})
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("fail #%d got %d, want 401", i+1, r.Code)
		}
	}
	if r := doReq(http.MethodPost, "/api/auth/login", "192.168.100.99:4000", "", map[string]string{"pin": "5588"}); r.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 5 failed attempts, got %d", r.Code)
	}

	// 6. Generate QR and exchange single-use pair code from phone IP.
	qrRec := doReq(http.MethodPost, "/api/auth/qr", "127.0.0.1:5000", tok, nil)
	if qrRec.Code != http.StatusOK {
		t.Fatalf("QR generation failed: %d %s", qrRec.Code, qrRec.Body.String())
	}
	var qrResp struct {
		PairURL string `json:"pairUrl"`
		QRSVG   string `json:"qrSvg"`
	}
	_ = json.Unmarshal(qrRec.Body.Bytes(), &qrResp)
	if !strings.HasPrefix(qrResp.QRSVG, "<svg ") {
		t.Fatalf("expected SVG QR code")
	}
	u, _ := url.Parse(qrResp.PairURL)
	pairCode := u.Query().Get("pair")
	pairRec := doReq(http.MethodPost, "/api/auth/pair", "192.168.100.21:4444", "", map[string]string{"code": pairCode})
	if pairRec.Code != http.StatusOK {
		t.Fatalf("QR pair exchange failed: %d %s", pairRec.Code, pairRec.Body.String())
	}
	// Replay of same QR code must fail!
	if replay := doReq(http.MethodPost, "/api/auth/pair", "192.168.100.37:4444", "", map[string]string{"code": pairCode}); replay.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on QR replay, got %d", replay.Code)
	}

	// 7. Dashboard shows 2 simulated unknown intruders across MERMA 1 and MERMA AC.
	dashRec := doReq(http.MethodGet, "/api/dashboard", "127.0.0.1:5000", tok, nil)
	var dash struct {
		Counts  store.Counts        `json:"counts"`
		Signals []netscan.WifiSignal `json:"signals"`
	}
	_ = json.Unmarshal(dashRec.Body.Bytes(), &dash)
	if dash.Counts.UnknownOnline != 2 || dash.Counts.Band24Unknown != 1 || dash.Counts.Band5Unknown != 1 {
		t.Fatalf("expected 2 unknown intruders (1 on MERMA 1, 1 on MERMA AC), got %+v", dash.Counts)
	}
	if len(dash.Signals) != 2 || dash.Signals[0].SSID != "MERMA 1" || dash.Signals[1].SSID != "MERMA AC" {
		t.Fatalf("expected MERMA 1 and MERMA AC signals, got %+v", dash.Signals)
	}

	// 8. Anti-lockout prevents blocking host PC or paired admin phone.
	if r := doReq(http.MethodPost, "/api/devices/block", "127.0.0.1:5000", tok, map[string]string{"mac": "F4:8C:50:22:18:9A", "scope": "both"}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 anti-lockout blocking host PC, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/devices/block", "127.0.0.1:5000", tok, map[string]string{"mac": "A4:83:E7:33:C0:44", "scope": "both"}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 anti-lockout blocking paired phone, got %d", r.Code)
	}

	// 9. 1-click "Dar permiso" without customName works, block remaining unknown on both signals, toggle Fortress mode.
	if r := doReq(http.MethodPost, "/api/devices/trust", "127.0.0.1:5000", tok, map[string]string{
		"mac": "14:F6:5A:99:4E:72", "scope": "both",
	}); r.Code != http.StatusOK {
		t.Fatalf("1-click trust failed: %d", r.Code)
	}
	blkAll := doReq(http.MethodPost, "/api/devices/block-unknowns", "127.0.0.1:5000", tok, map[string]string{"scope": "both"})
	if blkAll.Code != http.StatusOK {
		t.Fatalf("block-unknowns failed: %d", blkAll.Code)
	}
	var afterBlk struct {
		Counts store.Counts `json:"counts"`
	}
	_ = json.Unmarshal(blkAll.Body.Bytes(), &afterBlk)
	if afterBlk.Counts.UnknownOnline != 0 || afterBlk.Counts.BlockedCount != 1 {
		t.Fatalf("expected 0 unknowns and 1 blocked after removal, got %+v", afterBlk.Counts)
	}
	modeRec := doReq(http.MethodPost, "/api/policy/mode", "127.0.0.1:5000", tok, map[string]string{"mode": "whitelist", "scope": "both"})
	if modeRec.Code != http.StatusOK {
		t.Fatalf("mode toggle failed: %d", modeRec.Code)
	}

	// 10. Save encrypted router config with custom dual SSIDs and verify password is never leaked.
	cfgRec := doReq(http.MethodPost, "/api/router/config", "127.0.0.1:5000", tok, map[string]any{
		"gatewayIp": "192.168.100.1", "brand": "Huawei", "model": "HG8245Q2",
		"username": "root", "password": "MySecretClaroPassword!",
		"ssid24": "MERMA 1", "ssid5": "MERMA AC", "useSimulator": true,
	})
	if cfgRec.Code != http.StatusOK || strings.Contains(cfgRec.Body.String(), "MySecretClaroPassword!") {
		t.Fatalf("router config failed or leaked password: %d", cfgRec.Code)
	}
	rawVault, _ := os.ReadFile(vaultPath)
	if strings.Contains(string(rawVault), "MySecretClaroPassword!") {
		t.Fatalf("vault file contains plaintext router password!")
	}
}
