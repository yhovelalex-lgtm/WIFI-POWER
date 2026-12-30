package router

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/oui"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

// Manager orchestrates Claro router auto-detection, simulator mode, HTTP/CDP
// client syncing, and graceful Tier 3 assisted fallback for MAC filtering.
type Manager struct {
	mu           sync.RWMutex
	simMode      bool
	sim          *Simulator
	lastProfile  RouterProfile
	lastSyncNote string
}

// NewManager creates a router manager. When demoMode is true, it immediately
// activates the Claro Huawei HG8245Q2 simulator.
func NewManager(demoMode bool) *Manager {
	sim := NewSimulator()
	m := &Manager{
		simMode: demoMode,
		sim:     sim,
	}
	if demoMode {
		m.lastProfile = sim.Profile()
		m.lastSyncNote = "Modo Simulador Claro Huawei HG8245Q2 activo"
	}
	return m
}

// IsSimulator reports whether simulator mode is currently active.
func (m *Manager) IsSimulator() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.simMode
}

// SetSimulator toggles simulator mode cleanly.
func (m *Manager) SetSimulator(enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.simMode = enabled
	if enabled {
		m.lastProfile = m.sim.Profile()
		m.lastSyncNote = "Modo Simulador Claro Huawei HG8245Q2 activo"
	} else {
		m.lastSyncNote = "Modo red real Claro activado"
	}
}

// Profile returns the cached or freshly detected router profile.
func (m *Manager) Profile(ctx context.Context, gatewayIP string) RouterProfile {
	m.mu.RLock()
	if m.simMode {
		p := m.sim.Profile()
		m.mu.RUnlock()
		return p
	}
	cached := m.lastProfile
	m.mu.RUnlock()

	if cached.GatewayIP == gatewayIP && cached.GatewayIP != "" {
		return cached
	}
	detected := DetectClaroRouter(ctx, gatewayIP)
	m.mu.Lock()
	m.lastProfile = detected
	m.mu.Unlock()
	return detected
}

// LastSyncNote returns a short Spanish status summary of the last router attempt.
func (m *Manager) LastSyncNote() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastSyncNote
}

// SimulatorHosts returns hosts when simulator mode is active.
func (m *Manager) SimulatorHosts() []store.ObservedHost {
	return m.sim.ScanHosts()
}

// FetchRouterClients tries Simulator -> Tier 1 HTTP -> Tier 2 Chrome CDP to pull
// connected devices directly from the router admin panel.
func (m *Manager) FetchRouterClients(ctx context.Context, gatewayIP string, creds store.RouterCredentials, hasCreds bool) SyncResult {
	if m.IsSimulator() || creds.UseSimulator {
		m.SetSimulator(true)
		hosts := m.sim.ScanHosts()
		return SyncResult{
			Applied: true,
			Driver:  "simulator",
			Message: "Equipos leídos del Simulador Claro Huawei HG8245Q2.",
			Hosts:   hosts,
		}
	}

	profile := m.Profile(ctx, gatewayIP)
	if !hasCreds || (creds.Username == "" && creds.Password == "") {
		note := "Escaneo local LAN activo. Configura el usuario y clave de tu router Claro para sincronizar también su lista interna."
		m.setNote(note)
		return SyncResult{
			Applied: false,
			Driver:  "assisted",
			Message: note,
		}
	}

	// Tier 1: Lightweight HTTP drivers.
	if hosts, ok, msg := TryHTTPFetchClients(ctx, profile, creds); ok {
		m.setNote(msg)
		return SyncResult{Applied: true, Driver: "http", Message: msg, Hosts: hosts}
	}

	// Tier 2: Headless Chrome CDP fallback.
	if hosts, ok, msg := TryCDPFetchClients(ctx, profile, creds); ok {
		m.setNote(msg)
		return SyncResult{Applied: true, Driver: "cdp", Message: msg, Hosts: hosts}
	} else {
		note := fmt.Sprintf("Escaneo LAN completado. Router %s requiere acceso asistido (%s).", profile.Brand, msg)
		m.setNote(note)
		return SyncResult{Applied: false, Driver: "assisted", Message: note}
	}
}

// ApplyPolicy applies blacklist/whitelist MAC rules to the simulator or returns
// a ready-to-copy AssistedAction guide when manual firmware confirmation is needed.
func (m *Manager) ApplyPolicy(ctx context.Context, gatewayIP string, creds store.RouterCredentials, hasCreds bool, mode string, blockedMACs, trustedMACs, targetMACs []string) SyncResult {
	if m.IsSimulator() || creds.UseSimulator {
		m.SetSimulator(true)
		res := m.sim.ApplyPolicy(mode, blockedMACs, trustedMACs)
		m.setNote(res.Message)
		return res
	}

	profile := m.Profile(ctx, gatewayIP)
	if len(targetMACs) == 0 {
		if mode == store.FilterModeWhitelist {
			targetMACs = trustedMACs
		} else {
			targetMACs = blockedMACs
		}
	}

	colonList := strings.Join(targetMACs, "\n")
	dashMACs := make([]string, len(targetMACs))
	for i, mac := range targetMACs {
		dashMACs[i] = oui.FormatDash(mac)
	}
	dashList := strings.Join(dashMACs, "\n")

	reason := fmt.Sprintf("Regla guardada en WIFI-POWER. Para aplicarla en tu router Claro %s, confirma la MAC en el panel del router.", profile.Brand)
	if !hasCreds || (creds.Username == "" && creds.Password == "") {
		reason = fmt.Sprintf("Regla guardada localmente. Ingresa tus credenciales del router Claro %s o pega esta MAC directamente en su panel:", profile.Brand)
	}

	assisted := &AssistedAction{
		Required:          true,
		Reason:            reason,
		RouterURL:         profile.URL,
		Brand:             profile.Brand,
		MenuSteps:         profile.MenuSteps,
		FilterMode:        mode,
		MACs:              targetMACs,
		FormattedMACColon: colonList,
		FormattedMACDash:  dashList,
	}

	msg := fmt.Sprintf("Regla guardada localmente. Asistente rápido listo para %s (%s).", profile.Brand, profile.GatewayIP)
	m.setNote(msg)
	return SyncResult{
		Applied:        false,
		Driver:         "assisted",
		Message:        msg,
		AssistedAction: assisted,
	}
}

func (m *Manager) setNote(note string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSyncNote = note
}
