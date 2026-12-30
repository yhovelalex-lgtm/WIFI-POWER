package router

import (
	"fmt"
	"sync"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

// Simulator mimics a realistic Claro Perú Huawei HG8245Q2 dual-band home Wi-Fi network
// broadcasting MERMA 1 (2.4 GHz) and MERMA AC (5 GHz AC), with 5 family devices and
// 2 unknown intruders (one on each signal).
type Simulator struct {
	mu           sync.RWMutex
	filterMode   string
	ssid24       string
	ssid5        string
	blockedByMAC map[string]string // MAC -> scope ("both", "2.4GHz", "5GHz")
	trustedMACs  map[string]bool
}

// NewSimulator constructs a fresh dual-band simulator pre-seeded with MERMA 1 and MERMA AC.
func NewSimulator() *Simulator {
	return &Simulator{
		filterMode:   store.FilterModeBlacklist,
		ssid24:       "MERMA 1",
		ssid5:        "MERMA AC",
		blockedByMAC: make(map[string]string),
		trustedMACs:  make(map[string]bool),
	}
}

// SetSSIDs updates simulated broadcast names.
func (s *Simulator) SetSSIDs(ssid24, ssid5 string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ssid24 != "" {
		s.ssid24 = ssid24
	}
	if ssid5 != "" {
		s.ssid5 = ssid5
	}
}

// Profile returns the simulated Claro Huawei dual-band router profile.
func (s *Simulator) Profile() RouterProfile {
	s.mu.RLock()
	s24, s5 := s.ssid24, s.ssid5
	s.mu.RUnlock()
	return RouterProfile{
		GatewayIP:   "192.168.100.1",
		URL:         "http://192.168.100.1",
		Brand:       "Huawei",
		Model:       "HG8245Q2 (Simulador Dual-Band)",
		SSID24:      s24,
		SSID5:       s5,
		Reachable:   true,
		Title:       "Claro Perú — Simulador Huawei ONT",
		MenuSteps:   fmt.Sprintf("Avanzado → Seguridad → Filtro MAC Wi-Fi → Aplicar en %s (SSID-1) y %s (SSID-5).", s24, s5),
		DefaultUser: "root",
		Notes:       "Modo Simulador activo: quitar del Wi-Fi y dar permiso funciona en tiempo real sobre ambas señales.",
	}
}

// ScanHosts returns the simulated connected LAN + dual-band Wi-Fi devices, respecting
// per-band blacklist/whitelist rules.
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
			WifiSSID:   "Router Principal",
			WifiBand:   "LAN",
			Source:     "router",
			IsGateway:  true,
		},
		{
			MAC:        "F4:8C:50:22:18:9A",
			IP:         "192.168.100.10",
			Hostname:   "DESKTOP-CASA-WIN11",
			LatencyMs:  0,
			SignalInfo: s.ssid5 + " · Wi-Fi 5 GHz (-42 dBm)",
			WifiSSID:   s.ssid5,
			WifiBand:   store.Scope5GHz,
			Source:     "lan",
			IsHost:     true,
		},
		{
			MAC:        "78:5D:C8:11:44:20",
			IP:         "192.168.100.14",
			Hostname:   "LGwebOSTV-Sala",
			LatencyMs:  6,
			SignalInfo: s.ssid5 + " · Wi-Fi 5 GHz (-51 dBm)",
			WifiSSID:   s.ssid5,
			WifiBand:   store.Scope5GHz,
			Source:     "router",
		},
		{
			MAC:        "90:18:7C:65:B2:11",
			IP:         "192.168.100.18",
			Hostname:   "Galaxy-A54-Mama",
			LatencyMs:  12,
			SignalInfo: s.ssid24 + " · Wi-Fi 2.4 GHz (-58 dBm)",
			WifiSSID:   s.ssid24,
			WifiBand:   store.Scope24GHz,
			Source:     "router",
		},
		{
			MAC:        "A4:83:E7:33:C0:44",
			IP:         "192.168.100.21",
			Hostname:   "iPhone-Admin",
			LatencyMs:  9,
			SignalInfo: s.ssid5 + " · Wi-Fi 5 GHz (-48 dBm)",
			WifiSSID:   s.ssid5,
			WifiBand:   store.Scope5GHz,
			Source:     "router",
			IsAdmin:    true,
		},
		{
			MAC:        "F8:46:1C:77:09:3E",
			IP:         "192.168.100.24",
			Hostname:   "PS5-Sala",
			LatencyMs:  4,
			SignalInfo: s.ssid5 + " · Wi-Fi 5 GHz (-46 dBm)",
			WifiSSID:   s.ssid5,
			WifiBand:   store.Scope5GHz,
			Source:     "router",
		},
		// Intruder 1 on MERMA 1 (2.4 GHz)
		{
			MAC:        "14:F6:5A:99:4E:72",
			IP:         "192.168.100.37",
			Hostname:   "Redmi-Note-12",
			LatencyMs:  28,
			SignalInfo: s.ssid24 + " · Wi-Fi 2.4 GHz (-71 dBm)",
			WifiSSID:   s.ssid24,
			WifiBand:   store.Scope24GHz,
			Source:     "router",
		},
		// Intruder 2 on MERMA AC (5 GHz AC) with randomized MAC
		{
			MAC:        "DA:4E:91:7B:23:C5",
			IP:         "192.168.100.43",
			Hostname:   "",
			LatencyMs:  39,
			SignalInfo: s.ssid5 + " · Wi-Fi 5 GHz (-76 dBm)",
			WifiSSID:   s.ssid5,
			WifiBand:   store.Scope5GHz,
			Source:     "lan",
		},
	}

	out := make([]store.ObservedHost, 0, len(all))
	for _, h := range all {
		if h.IsGateway || h.IsHost || h.IsAdmin {
			out = append(out, h)
			continue
		}
		if scope, blocked := s.blockedByMAC[h.MAC]; blocked {
			if scope == store.ScopeBoth || scope == h.WifiBand {
				continue
			}
		}
		if s.filterMode == store.FilterModeWhitelist && len(s.trustedMACs) > 0 && !s.trustedMACs[h.MAC] {
			continue
		}
		out = append(out, h)
	}
	return out
}

// PreSeedDefaultTrust registers the typical family devices on first demo boot
// while intentionally leaving the 2 intruders (one on MERMA 1, one on MERMA AC)
// as "unknown" so the user sees the "¡INTRUSO DETECTADO!" banner immediately.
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
		if _, err := st.SetTrusted(d.mac, d.name, d.typ, d.note, store.ScopeBoth); err != nil {
			return err
		}
	}
	return nil
}

// ApplyPolicy updates the simulated router dual-band MAC filter table.
func (s *Simulator) ApplyPolicy(mode, scope string, blockedByMAC map[string]string, trusted []string) SyncResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.filterMode = mode
	s.blockedByMAC = make(map[string]string, len(blockedByMAC))
	for m, sc := range blockedByMAC {
		s.blockedByMAC[m] = store.NormalizeScope(sc)
	}
	s.trustedMACs = make(map[string]bool, len(trusted))
	for _, m := range trusted {
		s.trustedMACs[m] = true
	}

	bands := targetBandsList(scope)
	targetLabel := formatTargetSignals(scope, s.ssid24, s.ssid5)
	msg := fmt.Sprintf("Regla aplicada en Simulador Claro (%s).", targetLabel)
	if mode == store.FilterModeWhitelist {
		msg = fmt.Sprintf("Modo Fortaleza (Lista Blanca) aplicado en Simulador (%s).", targetLabel)
	}
	return SyncResult{
		Applied:       true,
		Driver:        "simulator",
		Message:       msg,
		AppliedBands:  bands,
		TargetSignals: targetLabel,
	}
}
