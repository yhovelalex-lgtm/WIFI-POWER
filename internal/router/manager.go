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
// client syncing, real dual-band MAC filter enforcement, and Tier 3 assisted fallback.
type Manager struct {
	mu           sync.RWMutex
	simMode      bool
	sim          *Simulator
	lastProfile  RouterProfile
	lastSyncNote string
}

// NewManager creates a router manager. When demoMode is true, it immediately
// activates the Claro Huawei HG8245Q2 dual-band simulator (MERMA 1 + MERMA AC).
func NewManager(demoMode bool) *Manager {
	sim := NewSimulator()
	m := &Manager{
		simMode: demoMode,
		sim:     sim,
	}
	if demoMode {
		m.lastProfile = sim.Profile()
		m.lastSyncNote = "Modo Simulador Claro Huawei (MERMA 1 + MERMA AC) activo"
	}
	return m
}

// SetSSIDs updates cached/simulated signal names.
func (m *Manager) SetSSIDs(ssid24, ssid5 string) {
	m.sim.SetSSIDs(ssid24, ssid5)
	m.mu.Lock()
	if ssid24 != "" {
		m.lastProfile.SSID24 = ssid24
	}
	if ssid5 != "" {
		m.lastProfile.SSID5 = ssid5
	}
	m.mu.Unlock()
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
		m.lastSyncNote = "Modo Simulador Claro Huawei (MERMA 1 + MERMA AC) activo"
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
	if m.lastProfile.SSID24 != "" {
		detected.SSID24 = m.lastProfile.SSID24
	}
	if m.lastProfile.SSID5 != "" {
		detected.SSID5 = m.lastProfile.SSID5
	}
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
			Message: "Equipos leídos del Simulador Claro Dual-Band (MERMA 1 + MERMA AC).",
			Hosts:   hosts,
		}
	}

	profile := m.Profile(ctx, gatewayIP)
	if creds.SSID24 != "" {
		profile.SSID24 = creds.SSID24
	}
	if creds.SSID5 != "" {
		profile.SSID5 = creds.SSID5
	}
	if !hasCreds || (creds.Username == "" && creds.Password == "") {
		note := fmt.Sprintf("Escaneo LAN activo. Conecta tu router Claro para quitar o dar permiso directo en %s y %s.", profile.SSID24, profile.SSID5)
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

// ApplyPolicy enforces dual-band blacklist/whitelist rules in order:
// Simulator -> Tier 1 HTTP write -> Tier 2 Headless Chrome CDP write -> Tier 3 Assisted fallback.
func (m *Manager) ApplyPolicy(ctx context.Context, gatewayIP string, creds store.RouterCredentials, hasCreds bool, mode, scope string, blockedByMAC map[string]string, blockedMACs, trustedMACs, targetMACs []string) SyncResult {
	normScope := store.NormalizeScope(scope)
	if m.IsSimulator() || creds.UseSimulator {
		m.SetSimulator(true)
		if creds.SSID24 != "" || creds.SSID5 != "" {
			m.sim.SetSSIDs(creds.SSID24, creds.SSID5)
		}
		res := m.sim.ApplyPolicy(mode, normScope, blockedByMAC, trustedMACs)
		m.setNote(res.Message)
		return res
	}

	profile := m.Profile(ctx, gatewayIP)
	if creds.SSID24 != "" {
		profile.SSID24 = creds.SSID24
	}
	if creds.SSID5 != "" {
		profile.SSID5 = creds.SSID5
	}
	if profile.SSID24 == "" {
		profile.SSID24 = "MERMA 1"
	}
	if profile.SSID5 == "" {
		profile.SSID5 = "MERMA AC"
	}
	targetSignals := formatTargetSignals(normScope, profile.SSID24, profile.SSID5)
	appliedBands := targetBandsList(normScope)

	// Filter blockedMACs applicable to this scope so per-band rules stay accurate.
	scopedBlocked := blockedMACs
	if normScope != store.ScopeBoth && len(blockedByMAC) > 0 {
		scopedBlocked = nil
		for _, mac := range blockedMACs {
			sc := blockedByMAC[mac]
			if sc == "" || sc == store.ScopeBoth || sc == normScope {
				scopedBlocked = append(scopedBlocked, mac)
			}
		}
	}

	// Attempt real router enforcement whenever credentials exist.
	var lastFailure string
	if hasCreds && (creds.Username != "" || creds.Password != "") {
		if ok, msg := TryHTTPApplyPolicy(ctx, profile, creds, mode, normScope, scopedBlocked, trustedMACs); ok {
			m.setNote(msg)
			return SyncResult{
				Applied:       true,
				Driver:        "http",
				Message:       msg,
				AppliedBands:  appliedBands,
				TargetSignals: targetSignals,
			}
		} else {
			lastFailure = msg
		}

		if ok, msg := TryCDPApplyPolicy(ctx, profile, creds, mode, normScope, scopedBlocked, trustedMACs); ok {
			m.setNote(msg)
			return SyncResult{
				Applied:       true,
				Driver:        "cdp",
				Message:       msg,
				AppliedBands:  appliedBands,
				TargetSignals: targetSignals,
			}
		} else {
			lastFailure = msg
		}
	}

	// Tier 3: Graceful assisted fallback explicitly naming MERMA 1 / MERMA AC.
	if len(targetMACs) == 0 {
		if mode == store.FilterModeWhitelist {
			targetMACs = trustedMACs
		} else {
			targetMACs = scopedBlocked
		}
	}

	colonList := strings.Join(targetMACs, "\n")
	dashMACs := make([]string, len(targetMACs))
	for i, mac := range targetMACs {
		dashMACs[i] = oui.FormatDash(mac)
	}
	dashList := strings.Join(dashMACs, "\n")

	reason := fmt.Sprintf("Regla guardada en WIFI-POWER para %s. Para aplicarla automáticamente en tu router Claro %s, conecta tu usuario y contraseña o pega la MAC en el panel:", targetSignals, profile.Brand)
	if lastFailure != "" {
		reason = fmt.Sprintf("Regla guardada para %s. No se pudo automatizar este firmware %s (%s). Pega la MAC directamente en el panel del router:", targetSignals, profile.Brand, lastFailure)
	}

	assisted := &AssistedAction{
		Required:          true,
		Reason:            reason,
		RouterURL:         profile.URL,
		Brand:             profile.Brand,
		MenuSteps:         profile.MenuSteps,
		FilterMode:        mode,
		TargetSignals:     targetSignals,
		MACs:              targetMACs,
		FormattedMACColon: colonList,
		FormattedMACDash:  dashList,
	}

	msg := fmt.Sprintf("Regla guardada localmente para %s. Asistente rápido listo (%s).", targetSignals, profile.Brand)
	m.setNote(msg)
	return SyncResult{
		Applied:        false,
		Driver:         "assisted",
		Message:        msg,
		TargetSignals:  targetSignals,
		AssistedAction: assisted,
	}
}

func (m *Manager) setNote(note string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastSyncNote = note
}
