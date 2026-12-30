package router

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

func TestFingerprintRouterHTML(t *testing.T) {
	cases := []struct {
		name    string
		headers string
		body    string
		want    string
	}{
		{name: "Huawei Claro Fiber", body: `<title>HG8245Q2</title><script src="/asp/GetRandCount.asp"></script>`, want: "Huawei"},
		{name: "Arris Claro HFC", body: `<html><head><title>ARRIS TG2482</title></head><body>Touchstone login_cgi</body></html>`, want: "Arris"},
		{name: "Technicolor", body: `<title>Technicolor CGA2121</title><form action="/goform/login"></form>`, want: "Technicolor"},
		{name: "ZTE ZXHN", body: `<title>ZXHN F670L</title><div>ZTE Corporation</div>`, want: "ZTE"},
		{name: "Sagemcom", body: `<title>Sagemcom F@st 5655</title><script>fetch('/rest/v1/info')</script>`, want: "Sagemcom"},
		{name: "Kaon", body: `<title>Kaon CG3000</title>`, want: "Kaon"},
		{name: "Ubee", body: `<title>Ubee DVW32CB</title>`, want: "Ubee"},
		{name: "Generic Claro", body: `<title>Portal Wi-Fi</title>`, want: "Claro"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := FingerprintRouterHTML("192.168.100.1", "http://192.168.100.1/", 200, tc.headers, tc.body)
			if p.Brand != tc.want {
				t.Fatalf("got brand %q, want %q", p.Brand, tc.want)
			}
			if p.MenuSteps == "" || p.SSID24 == "" || p.SSID5 == "" {
				t.Fatalf("expected non-empty MenuSteps and dual SSIDs for %s: %+v", tc.want, p)
			}
		})
	}
}

func TestSimulatorDualBandRoundTrip(t *testing.T) {
	sim := NewSimulator()
	hosts := sim.ScanHosts()
	if len(hosts) != 8 {
		t.Fatalf("expected 8 simulated hosts (including 2 intruders across MERMA 1 & MERMA AC), got %d", len(hosts))
	}

	intruder24 := "14:F6:5A:99:4E:72" // MERMA 1
	intruder5 := "DA:4E:91:7B:23:C5"  // MERMA AC

	// Blocking intruder24 only on 5GHz leaves it online on MERMA 1.
	sim.ApplyPolicy(store.FilterModeBlacklist, store.Scope5GHz, map[string]string{intruder24: store.Scope5GHz}, nil)
	found24 := false
	for _, h := range sim.ScanHosts() {
		if h.MAC == intruder24 {
			found24 = true
		}
	}
	if !found24 {
		t.Fatalf("expected %s on MERMA 1 to stay online when blocked only on 5GHz", intruder24)
	}

	// Blocking both intruders on "both" immediately removes both from MERMA 1 and MERMA AC.
	res := sim.ApplyPolicy(store.FilterModeBlacklist, store.ScopeBoth, map[string]string{
		intruder24: store.ScopeBoth,
		intruder5:  store.ScopeBoth,
	}, nil)
	if !res.Applied || res.Driver != "simulator" {
		t.Fatalf("unexpected simulator ApplyPolicy result: %+v", res)
	}
	for _, h := range sim.ScanHosts() {
		if h.MAC == intruder24 || h.MAC == intruder5 {
			t.Fatalf("blocked intruder %s should not remain online", h.MAC)
		}
	}

	// Whitelist mode only permits trusted + protected devices.
	sim.ApplyPolicy(store.FilterModeWhitelist, store.ScopeBoth, nil, []string{"78:5D:C8:11:44:20"})
	if wl := sim.ScanHosts(); len(wl) != 4 {
		t.Fatalf("expected 4 hosts in whitelist mode, got %d", len(wl))
	}
}

func TestHuaweiHTTPDualBandApplyPolicy(t *testing.T) {
	var mu sync.Mutex
	type rule struct {
		ssid string
		mac  string
	}
	rules := map[string]rule{}
	nextID := 1
	var loggedIn bool
	var lastPolicy string
	wantB64 := base64.StdEncoding.EncodeToString([]byte("ClaroPass123"))

	mux := http.NewServeMux()
	mux.HandleFunc("/asp/GetRandCount.asp", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("tok-ont-123"))
	})
	mux.HandleFunc("/login.cgi", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("UserName") == "root" && r.FormValue("PassWord") == wantB64 && r.FormValue("x.X_HW_Token") == "tok-ont-123" {
			mu.Lock()
			loggedIn = true
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "Cookie", Value: "sid=hw-ok", Path: "/"})
			_, _ = w.Write([]byte("<html>OK</html>"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("incorrect"))
	})
	mux.HandleFunc("/html/bbsp/wlanmacfilter/wlanmacfilter.asp", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var sb strings.Builder
		sb.WriteString(`<input id="onttoken" type="hidden" value="tok-ont-123"/>`)
		sb.WriteString(`<script>`)
		for id, rl := range rules {
			fmt.Fprintf(&sb, "new stWlanMacFilter('%s','%s','%s');\n", id, rl.ssid, rl.mac)
		}
		sb.WriteString(`</script>`)
		_, _ = w.Write([]byte(sb.String()))
	})
	mux.HandleFunc("/html/bbsp/wlanmacfilter/set.cgi", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		lastPolicy = r.FormValue("x.WlanMacFilterPolicy")
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/html/bbsp/wlanmacfilter/add.cgi", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		id := fmt.Sprintf("InternetGatewayDevice.X_HW_Security.WLANMacFilter.%d", nextID)
		nextID++
		rules[id] = rule{ssid: r.FormValue("x.SSIDName"), mac: r.FormValue("x.SourceMACAddress")}
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/html/bbsp/wlanmacfilter/del.cgi", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		for k := range r.PostForm {
			delete(rules, k)
		}
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	profile := RouterProfile{
		GatewayIP: "127.0.0.1",
		URL:       ts.URL,
		Brand:     "Huawei",
		SSID24:    "MERMA 1",
		SSID5:     "MERMA AC",
	}
	creds := store.RouterCredentials{Username: "root", Password: "ClaroPass123", SSID24: "MERMA 1", SSID5: "MERMA AC"}
	intruder := "14:F6:5A:99:4E:72"

	// 1. Block intruder on BOTH MERMA 1 (SSID-1) and MERMA AC (SSID-5).
	ok, msg := TryHTTPApplyPolicy(context.Background(), profile, creds, store.FilterModeBlacklist, store.ScopeBoth, []string{intruder}, nil)
	if !ok {
		t.Fatalf("expected Huawei HTTP dual-band block to succeed, got: %s", msg)
	}
	mu.Lock()
	if !loggedIn || lastPolicy != "0" || len(rules) != 2 {
		t.Fatalf("unexpected Huawei state after block: loggedIn=%v policy=%q rules=%+v", loggedIn, lastPolicy, rules)
	}
	mu.Unlock()

	// 2. Grant permission ("Dar permiso"): intruder moves to trustedMACs and must be removed from BOTH SSIDs.
	ok, msg = TryHTTPApplyPolicy(context.Background(), profile, creds, store.FilterModeBlacklist, store.ScopeBoth, nil, []string{intruder})
	if !ok {
		t.Fatalf("expected Huawei HTTP unblock to succeed, got: %s", msg)
	}
	mu.Lock()
	if len(rules) != 0 {
		t.Fatalf("expected 0 remaining rules after Dar permiso, got %+v", rules)
	}
	mu.Unlock()
}

func TestCDPApplyDualBandPolicy(t *testing.T) {
	if FindChromeExecutable() == "" {
		t.Skip("Google Chrome not installed in this environment")
	}

	routerHTML := `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Claro Router Dual-Band</title></head>
<body>
  <div id="login-view">
    <input id="user" type="text" placeholder="Usuario">
    <input id="pass" type="password" placeholder="Contraseña">
    <button id="login-btn" type="submit">Entrar</button>
  </div>
  <div id="app-view" style="display:none">
    <a href="#" id="nav-mac">Filtrado MAC</a>
    <div id="mac-panel" style="display:none">
      <select id="band-select" name="ssid">
        <option value="2.4">MERMA 1 (2.4 GHz)</option>
        <option value="5">MERMA AC (5 GHz AC)</option>
      </select>
      <input id="enable-filter" type="checkbox">
      <select id="policy-mode" name="mode">
        <option value="deny">Lista Negra</option>
        <option value="allow">Lista Blanca</option>
      </select>
      <input id="mac-input" name="mac" placeholder="AA:BB:CC:DD:EE:FF">
      <button id="add-mac-btn" type="button">Agregar</button>
      <table id="mac-table"><tbody></tbody></table>
      <button id="save-btn" type="button">Guardar</button>
    </div>
    <div id="clients">
      192.168.100.37 14:F6:5A:99:4E:72 MERMA 1 2.4GHz
      192.168.100.43 DA:4E:91:7B:23:C5 MERMA AC 5GHz
    </div>
  </div>
  <script>
    const state = { "2.4": [], "5": [] };
    function render() {
      const band = document.getElementById('band-select').value;
      const tb = document.querySelector('#mac-table tbody');
      tb.innerHTML = '';
      for (const mac of state[band]) {
        const tr = document.createElement('tr');
        tr.innerHTML = '<td>' + mac + '</td><td><button data-action="delete" type="button">Eliminar</button></td>';
        tr.querySelector('button').onclick = () => {
          state[band] = state[band].filter(x => x !== mac);
          render();
          syncState();
        };
        tb.appendChild(tr);
      }
    }
    function syncState() {
      fetch('/__state', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(state) });
    }
    document.getElementById('login-btn').onclick = () => {
      if (document.getElementById('user').value === 'admin' && document.getElementById('pass').value === 'secret') {
        document.getElementById('login-view').style.display = 'none';
        document.getElementById('app-view').style.display = 'block';
      }
    };
    document.getElementById('nav-mac').onclick = (e) => {
      e.preventDefault();
      document.getElementById('mac-panel').style.display = 'block';
      render();
    };
    document.getElementById('band-select').onchange = render;
    document.getElementById('add-mac-btn').onclick = () => {
      const band = document.getElementById('band-select').value;
      const m = document.getElementById('mac-input').value.trim().toUpperCase();
      if (m && !state[band].includes(m)) state[band].push(m);
      document.getElementById('mac-input').value = '';
      render();
      syncState();
    };
    document.getElementById('save-btn').onclick = syncState;
  </script>
</body>
</html>`

	var mu sync.Mutex
	lastStateJSON := ""
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(routerHTML))
	})
	mux.HandleFunc("/__state", func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		mu.Lock()
		lastStateJSON = string(buf[:n])
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	profile := RouterProfile{
		GatewayIP: "127.0.0.1",
		URL:       ts.URL,
		Brand:     "Claro",
		SSID24:    "MERMA 1",
		SSID5:     "MERMA AC",
	}
	creds := store.RouterCredentials{Username: "admin", Password: "secret", SSID24: "MERMA 1", SSID5: "MERMA AC"}
	intruder := "14:F6:5A:99:4E:72"

	ok, msg := TryCDPApplyPolicy(context.Background(), profile, creds, store.FilterModeBlacklist, store.ScopeBoth, []string{intruder}, nil)
	if !ok {
		t.Fatalf("expected TryCDPApplyPolicy to succeed via headless Chrome, got: %s", msg)
	}
	mu.Lock()
	got := lastStateJSON
	mu.Unlock()
	if !strings.Contains(got, `"2.4":["14:F6:5A:99:4E:72"]`) || !strings.Contains(got, `"5":["14:F6:5A:99:4E:72"]`) {
		t.Fatalf("expected intruder MAC added to BOTH MERMA 1 (2.4) and MERMA AC (5), got server state: %s", got)
	}
}
