package router

import (
	"sync"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

// Simulator mimics a realistic Claro Perú Huawei HG8245Q2 home Wi-Fi network
// with 5 family devices and 2 unknown intruders (one using a randomized MAC).
type Simulator struct {
	mu          sync.RWMutex
	filterMode  string
	blockedMACs map[string]bool
	trustedMACs map[string]bool
}

// NewSimulator constructs a fresh simulator pre-seeded with realistic Claro home devices.
func NewSimulator() *Simulator {
	return &Simulator{
		filterMode:  store.FilterModeBlacklist,
		blockedMACs: make(map[string]bool),
		trustedMACs: map[string]bool{},
	}
}

// Profile returns the simulated Claro Huawei router profile.
func (s *Simulator) Profile() RouterProfile {
	return RouterProfile{
		GatewayIP:   "192.168.100.1",
		URL:         "http://192.168.100.1",
		Brand:       "Huawei",
		Model:       "HG8245Q2 (Simulador Claro Fibra)",
		Reachable:   true,
		Title:       "Claro Perú — Simulador Huawei ONT",
		MenuSteps:   "Avanzado → Seguridad → Filtro MAC Wi-Fi → Lista Negra / Lista Blanca (Modo Fortaleza).",
		DefaultUser: "root",
		Notes:       "Modo Simulador activo: las acciones de bloqueo y autorización funcionan en tiempo real sin afectar tu red.",
	}
}

// ScanHosts returns the simulated connected LAN + router devices, respecting
// simulated blacklist/whitelist blocks.
func (s *Simulator) ScanHosts() []store.ObservedHost {
	s.mu.RLock()
	defer s.mu.RUnlock()

	all := []store.ObservedHost{
		{
			MAC:        "00:18:82:4A:91:01",
			IP:         "192.168.100.1",
			Hostname:   "claro-hg8245q2",
			LatencyMs:  1,
			SignalInfo: "Fibra Óptica ONT",
			Source:     "router",
			IsGateway:  true,
		},
		{
			MAC:        "F4:8C:50:22:18:9A",
			IP:         "192.168.100.10",
			Hostname:   "DESKTOP-CASA-WIN11",
			LatencyMs:  0,
			SignalInfo: "Wi-Fi 5 GHz (-42 dBm)",
			Source:     "lan",
			IsHost:     true,
		},
		{
			MAC:        "78:5D:C8:11:44:20",
			IP:         "192.168.100.14",
			Hostname:   "LGwebOSTV-Sala",
			LatencyMs:  6,
			SignalInfo: "Wi-Fi 5 GHz (-51 dBm)",
			Source:     "router",
		},
		{
			MAC:        "90:18:7C:65:B2:11",
			IP:         "192.168.100.18",
			Hostname:   "Galaxy-A54-Mama",
			LatencyMs:  12,
			SignalInfo: "Wi-Fi 2.4 GHz (-58 dBm)",
			Source:     "router",
		},
		{
			MAC:        "A4:83:E7:33:C0:44",
			IP:         "192.168.100.21",
			Hostname:   "iPhone-Admin",
			LatencyMs:  9,
			SignalInfo: "Wi-Fi 5 GHz (-48 dBm)",
			Source:     "router",
			IsAdmin:    true,
		},
		{
			MAC:        "F8:46:1C:77:09:3E",
			IP:         "192.168.100.24",
			Hostname:   "PS5-Sala",
			LatencyMs:  4,
			SignalInfo: "Wi-Fi 5 GHz (-46 dBm)",
			Source:     "router",
		},
		// Intruders!
		{
			MAC:        "14:F6:5A:99:4E:72",
			IP:         "192.168.100.37",
			Hostname:   "Redmi-Note-12",
			LatencyMs:  28,
			SignalInfo: "Wi-Fi 2.4 GHz (-71 dBm)",
			Source:     "router",
		},
		{
			MAC:        "DA:4E:91:7B:23:C5", // Locally-administered randomized MAC
			IP:         "192.168.100.43",
			Hostname:   "",
			LatencyMs:  39,
			SignalInfo: "Wi-Fi 2.4 GHz (-76 dBm)",
			Source:     "lan",
		},
	}

	out := make([]store.ObservedHost, 0, len(all))
	for _, h := range all {
		if h.IsGateway || h.IsHost || h.IsAdmin {
			out = append(out, h)
			continue
		}
		if s.blockedMACs[h.MAC] {
			continue
		}
		if s.filterMode == store.FilterModeWhitelist && len(s.trustedMACs) > 0 && !s.trustedMACs[h.MAC] {
			continue
		}
		out = append(out, h)
	}
	return out
}

// PreSeedDefaultTrust registers the typical family devices on first demo boot
// while intentionally leaving the 2 intruders as "unknown" so the user sees the
// "¡INTRUSO DETECTADO!" banner immediately.
func PreSeedDefaultTrust(st *store.State) error {
	_, devices, _, _, _ := st.Snapshot()
	if len(devices) > 0 {
		return nil
	}
	defaults := []struct {
		mac  string
		name string
		typ  string
		note string
	}{
		{"78:5D:C8:11:44:20", "Smart TV LG Sala", "tv", "Televisor principal"},
		{"90:18:7C:65:B2:11", "Celular Samsung de Mamá", "phone", "Familiar"},
		{"F8:46:1C:77:09:3E", "PlayStation 5", "console", "Consola sala"},
	}
	for _, d := range defaults {
		if _, err := st.SetTrusted(d.mac, d.name, d.typ, d.note); err != nil {
			return err
		}
	}
	return nil
}

// ApplyPolicy updates the simulated router MAC filter table.
func (s *Simulator) ApplyPolicy(mode string, blocked, trusted []string) SyncResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.filterMode = mode
	s.blockedMACs = make(map[string]bool, len(blocked))
	for _, m := range blocked {
		s.blockedMACs[m] = true
	}
	s.trustedMACs = make(map[string]bool, len(trusted))
	for _, m := range trusted {
		s.trustedMACs[m] = true
	}
	msg := "Política aplicada en el Simulador de Router Claro Huawei HG8245Q2."
	if mode == store.FilterModeWhitelist {
		msg = "Modo Fortaleza (Lista Blanca) activado en el Simulador Claro Huawei."
	}
	return SyncResult{
		Applied: true,
		Driver:  "simulator",
		Message: msg,
	}
}
