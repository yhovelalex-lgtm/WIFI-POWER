package router

import (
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
		{
			name: "Huawei Claro Fiber",
			body: `<title>HG8245Q2</title><script src="/asp/GetRandCount.asp"></script>`,
			want: "Huawei",
		},
		{
			name: "Arris Claro HFC",
			body: `<html><head><title>ARRIS TG2482</title></head><body>Touchstone login_cgi</body></html>`,
			want: "Arris",
		},
		{
			name: "Technicolor",
			body: `<title>Technicolor CGA2121</title><form action="/goform/login"></form>`,
			want: "Technicolor",
		},
		{
			name: "ZTE ZXHN",
			body: `<title>ZXHN F670L</title><div>ZTE Corporation</div>`,
			want: "ZTE",
		},
		{
			name: "Sagemcom",
			body: `<title>Sagemcom F@st 5655</title><script>fetch('/rest/v1/info')</script>`,
			want: "Sagemcom",
		},
		{
			name: "Kaon",
			body: `<title>Kaon CG3000</title>`,
			want: "Kaon",
		},
		{
			name: "Ubee",
			body: `<title>Ubee DVW32CB</title>`,
			want: "Ubee",
		},
		{
			name: "Generic Claro",
			body: `<title>Portal Wi-Fi</title>`,
			want: "Claro",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := FingerprintRouterHTML("192.168.100.1", "http://192.168.100.1/", 200, tc.headers, tc.body)
			if p.Brand != tc.want {
				t.Fatalf("got brand %q, want %q", p.Brand, tc.want)
			}
			if p.MenuSteps == "" {
				t.Fatalf("expected non-empty assisted MenuSteps for %s", tc.want)
			}
		})
	}
}

func TestSimulatorRoundTrip(t *testing.T) {
	sim := NewSimulator()
	hosts := sim.ScanHosts()
	if len(hosts) != 8 {
		t.Fatalf("expected 8 simulated hosts (including 2 intruders), got %d", len(hosts))
	}

	intruderMAC := "14:F6:5A:99:4E:72"
	res := sim.ApplyPolicy(store.FilterModeBlacklist, []string{intruderMAC}, nil)
	if !res.Applied || res.Driver != "simulator" {
		t.Fatalf("unexpected simulator ApplyPolicy result: %+v", res)
	}
	after := sim.ScanHosts()
	for _, h := range after {
		if h.MAC == intruderMAC {
			t.Fatalf("blocked intruder %s should not remain online in simulator", intruderMAC)
		}
	}

	// Whitelist mode only permits trusted + protected devices.
	sim.ApplyPolicy(store.FilterModeWhitelist, nil, []string{"78:5D:C8:11:44:20"})
	wl := sim.ScanHosts()
	if len(wl) != 4 { // gateway + host + admin phone + LG TV
		t.Fatalf("expected 4 hosts in whitelist mode, got %d", len(wl))
	}
}
