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

	// 7. Dashboard shows 2 simulated unknown intruders.
	dashRec := doReq(http.MethodGet, "/api/dashboard", "127.0.0.1:5000", tok, nil)
	var dash struct {
		Counts store.Counts `json:"counts"`
	}
	_ = json.Unmarshal(dashRec.Body.Bytes(), &dash)
	if dash.Counts.UnknownOnline != 2 {
		t.Fatalf("expected 2 unknown intruders initially, got %+v", dash.Counts)
	}

	// 8. Anti-lockout prevents blocking host PC or paired admin phone.
	if r := doReq(http.MethodPost, "/api/devices/block", "127.0.0.1:5000", tok, map[string]string{"mac": "F4:8C:50:22:18:9A"}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 anti-lockout blocking host PC, got %d", r.Code)
	}
	if r := doReq(http.MethodPost, "/api/devices/block", "127.0.0.1:5000", tok, map[string]string{"mac": "A4:83:E7:33:C0:44"}); r.Code != http.StatusConflict {
		t.Fatalf("expected 409 anti-lockout blocking paired phone, got %d", r.Code)
	}

	// 9. Trust one intruder, block remaining unknown, toggle Fortress mode.
	if r := doReq(http.MethodPost, "/api/devices/trust", "127.0.0.1:5000", tok, map[string]string{
		"mac": "14:F6:5A:99:4E:72", "customName": "Redmi Primo", "deviceType": "phone",
	}); r.Code != http.StatusOK {
		t.Fatalf("trust failed: %d", r.Code)
	}
	blkAll := doReq(http.MethodPost, "/api/devices/block-unknowns", "127.0.0.1:5000", tok, nil)
	if blkAll.Code != http.StatusOK {
		t.Fatalf("block-unknowns failed: %d", blkAll.Code)
	}
	modeRec := doReq(http.MethodPost, "/api/policy/mode", "127.0.0.1:5000", tok, map[string]string{"mode": "whitelist"})
	if modeRec.Code != http.StatusOK {
		t.Fatalf("mode toggle failed: %d", modeRec.Code)
	}

	// 10. Save encrypted router config and verify password is never leaked in vault or API response.
	cfgRec := doReq(http.MethodPost, "/api/router/config", "127.0.0.1:5000", tok, map[string]any{
		"gatewayIp": "192.168.100.1", "brand": "Huawei", "model": "HG8245Q2",
		"username": "root", "password": "MySecretClaroPassword!", "useSimulator": true,
	})
	if cfgRec.Code != http.StatusOK || strings.Contains(cfgRec.Body.String(), "MySecretClaroPassword!") {
		t.Fatalf("router config failed or leaked password: %d", cfgRec.Code)
	}
	rawVault, _ := os.ReadFile(vaultPath)
	if strings.Contains(string(rawVault), "MySecretClaroPassword!") {
		t.Fatalf("vault file contains plaintext router password!")
	}
}
