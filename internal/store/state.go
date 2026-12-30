package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/oui"
)

const (
	FilterModeBlacklist = "blacklist"
	FilterModeWhitelist = "whitelist"

	StatusUnknown = "unknown"
	StatusTrusted = "trusted"
	StatusBlocked = "blocked"

	ScopeBoth  = "both"
	Scope24GHz = "2.4GHz"
	Scope5GHz  = "5GHz"

	maxEvents = 250
)

// NormalizeScope maps empty/invalid scope inputs safely to ScopeBoth.
func NormalizeScope(scope string) string {
	switch strings.TrimSpace(scope) {
	case Scope24GHz, "2.4", "24", "ssid1":
		return Scope24GHz
	case Scope5GHz, "5", "5g", "ac", "ssid5":
		return Scope5GHz
	default:
		return ScopeBoth
	}
}

// DeviceRecord represents a discovered or previously seen network device.
type DeviceRecord struct {
	MAC             string `json:"mac"`
	IP              string `json:"ip"`
	Hostname        string `json:"hostname"`
	CustomName      string `json:"customName"`
	DeviceType      string `json:"deviceType"`
	Vendor          string `json:"vendor"`
	IsRandomized    bool   `json:"isRandomized"`
	Status          string `json:"status"` // "unknown", "trusted", "blocked"
	ProtectedReason string `json:"protectedReason,omitempty"`
	Online          bool   `json:"online"`
	LatencyMs       int    `json:"latencyMs"`
	SignalInfo      string `json:"signalInfo,omitempty"`
	WifiSSID        string `json:"wifiSsid,omitempty"`
	WifiBand        string `json:"wifiBand,omitempty"`    // "2.4GHz", "5GHz", "LAN"
	PolicyScope     string `json:"policyScope,omitempty"` // "both", "2.4GHz", "5GHz"
	Source          string `json:"source"`                // "lan", "router", "lan+router"
	RouterSyncState string `json:"routerSyncState"`       // "synced", "pending_manual", "local_only"
	FirstSeen       string `json:"firstSeen"`
	LastSeen        string `json:"lastSeen"`
	Notes           string `json:"notes,omitempty"`
}

// ConnectionEvent stores historical audit entries for connections and policy actions.
type ConnectionEvent struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Type      string `json:"type"` // "new_unknown", "reconnected", "trusted", "blocked", "unblocked", "mode_changed", "router_synced"
	MAC       string `json:"mac,omitempty"`
	Name      string `json:"name,omitempty"`
	IP        string `json:"ip,omitempty"`
	Message   string `json:"message"`
}

// ObservedHost is fed into State.MergeObservations from the LAN scanner or router.
type ObservedHost struct {
	MAC        string
	IP         string
	Hostname   string
	LatencyMs  int
	SignalInfo string
	WifiSSID   string
	WifiBand   string
	Source     string // "lan" or "router"
	IsGateway  bool
	IsHost     bool
	IsAdmin    bool
}

// Counts holds live summary counts for the dashboard.
type Counts struct {
	TotalOnline   int `json:"totalOnline"`
	TotalKnown    int `json:"totalKnown"`
	UnknownOnline int `json:"unknownOnline"`
	UnknownTotal  int `json:"unknownTotal"`
	TrustedCount  int `json:"trustedCount"`
	BlockedCount  int `json:"blockedCount"`
	Randomized    int `json:"randomizedCount"`
	Band24Online  int `json:"band24Online"`
	Band24Unknown int `json:"band24Unknown"`
	Band5Online   int `json:"band5Online"`
	Band5Unknown  int `json:"band5Unknown"`
}

type stateFile struct {
	FilterMode string                   `json:"filterMode"`
	Devices    map[string]*DeviceRecord `json:"devices"`
	Events     []ConnectionEvent        `json:"events"`
	UpdatedAt  string                   `json:"updatedAt"`
}

// State manages persisted device inventory, trust/block policies, and history.
type State struct {
	mu   sync.RWMutex
	path string
	data stateFile
}

// OpenState loads wifi-power-data.json or initializes an empty blacklist state.
func OpenState(path string) (*State, error) {
	s := &State{
		path: path,
		data: stateFile{
			FilterMode: FilterModeBlacklist,
			Devices:    make(map[string]*DeviceRecord),
			Events:     make([]ConnectionEvent, 0),
		},
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("no se pudo leer el estado: %w", err)
	}
	var sf stateFile
	if err := json.Unmarshal(raw, &sf); err != nil {
		return nil, fmt.Errorf("archivo de datos corrupto: %w", err)
	}
	if sf.FilterMode != FilterModeWhitelist {
		sf.FilterMode = FilterModeBlacklist
	}
	if sf.Devices == nil {
		sf.Devices = make(map[string]*DeviceRecord)
	}
	if sf.Events == nil {
		sf.Events = make([]ConnectionEvent, 0)
	}
	s.data = sf
	return s, nil
}

// ResetForMode switches cleanly when toggling between live LAN and simulator snapshots
// without deleting historical logs if desired. Here we allow replacing online devices
// in simulator demo loads cleanly while keeping real state isolated via separate files.
func (s *State) MergeObservations(obs []ObservedHost, protectedMACs map[string]string, now time.Time) (newlyUnknown []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := now.UTC().Format(time.RFC3339)

	// Mark everyone offline before applying current snapshot.
	for _, dev := range s.data.Devices {
		dev.Online = false
		if reason, ok := protectedMACs[dev.MAC]; ok {
			dev.ProtectedReason = reason
		} else if dev.ProtectedReason == "admin_device" {
			// Preserve paired admin phone protection.
		} else {
			dev.ProtectedReason = ""
		}
	}

	seenSources := make(map[string]map[string]bool)
	for _, h := range obs {
		mac, normErr := oui.NormalizeMAC(h.MAC)
		if normErr != nil {
			continue
		}
		src := h.Source
		if src == "" {
			src = "lan"
		}
		if seenSources[mac] == nil {
			seenSources[mac] = make(map[string]bool)
		}
		seenSources[mac][src] = true

		isRand := oui.IsRandomizedMAC(mac)
		vendor := oui.LookupVendor(mac)
		isGateway := h.IsGateway || protectedMACs[mac] == "gateway_router"
		isHost := h.IsHost || protectedMACs[mac] == "host_pc"

		dev, exists := s.data.Devices[mac]
		if !exists {
			status := StatusUnknown
			customName := ""
			protectedReason := protectedMACs[mac]
			if h.IsGateway {
				status = StatusTrusted
				customName = "Router Claro Principal"
				protectedReason = "gateway_router"
			} else if h.IsHost {
				status = StatusTrusted
				customName = "Esta PC (Administrador)"
				protectedReason = "host_pc"
			} else if h.IsAdmin {
				status = StatusTrusted
				customName = "Celular Vinculado (Admin)"
				protectedReason = "admin_device"
			} else if protectedReason != "" {
				status = StatusTrusted
			}

			wifiBand := strings.TrimSpace(h.WifiBand)
			wifiSSID := strings.TrimSpace(h.WifiSSID)
			if wifiBand == "" {
				wifiBand = inferBandFromSignal(h.SignalInfo, wifiSSID)
			}

			dev = &DeviceRecord{
				MAC:             mac,
				IP:              strings.TrimSpace(h.IP),
				Hostname:        strings.TrimSpace(h.Hostname),
				CustomName:      customName,
				DeviceType:      oui.SuggestDeviceType(vendor, h.Hostname, isRand, isGateway, isHost),
				Vendor:          vendor,
				IsRandomized:    isRand,
				Status:          status,
				ProtectedReason: protectedReason,
				Online:          true,
				LatencyMs:       h.LatencyMs,
				SignalInfo:      h.SignalInfo,
				WifiSSID:        wifiSSID,
				WifiBand:        wifiBand,
				PolicyScope:     ScopeBoth,
				Source:          src,
				RouterSyncState: "local_only",
				FirstSeen:       ts,
				LastSeen:        ts,
			}
			s.data.Devices[mac] = dev

			if status == StatusUnknown {
				newlyUnknown = append(newlyUnknown, mac)
				s.appendEventLocked(ConnectionEvent{
					Timestamp: ts,
					Type:      "new_unknown",
					MAC:       mac,
					Name:      displayName(dev),
					IP:        dev.IP,
					Message:   fmt.Sprintf("¡Nuevo dispositivo desconocido conectado! (%s — %s)", displayName(dev), mac),
				})
			} else {
				s.appendEventLocked(ConnectionEvent{
					Timestamp: ts,
					Type:      "reconnected",
					MAC:       mac,
					Name:      displayName(dev),
					IP:        dev.IP,
					Message:   fmt.Sprintf("Equipo protegido detectado: %s (%s)", displayName(dev), dev.IP),
				})
			}
		} else {
			wasOffline := !dev.Online
			if h.IP != "" {
				dev.IP = strings.TrimSpace(h.IP)
			}
			if h.Hostname != "" {
				dev.Hostname = strings.TrimSpace(h.Hostname)
			}
			if dev.Vendor == "" || dev.Vendor == "Fabricante desconocido" {
				dev.Vendor = vendor
			}
			dev.IsRandomized = isRand
			if dev.DeviceType == "" || dev.DeviceType == "unknown" {
				dev.DeviceType = oui.SuggestDeviceType(dev.Vendor, dev.Hostname, isRand, isGateway, isHost)
			}
			if reason, ok := protectedMACs[mac]; ok {
				dev.ProtectedReason = reason
				if dev.Status == StatusBlocked {
					dev.Status = StatusTrusted
				}
			} else if h.IsAdmin {
				dev.ProtectedReason = "admin_device"
				dev.Status = StatusTrusted
			}
			dev.Online = true
			if h.LatencyMs >= 0 {
				dev.LatencyMs = h.LatencyMs
			}
			if h.SignalInfo != "" {
				dev.SignalInfo = h.SignalInfo
			}
			if strings.TrimSpace(h.WifiSSID) != "" {
				dev.WifiSSID = strings.TrimSpace(h.WifiSSID)
			}
			if strings.TrimSpace(h.WifiBand) != "" {
				dev.WifiBand = strings.TrimSpace(h.WifiBand)
			} else if dev.WifiBand == "" {
				dev.WifiBand = inferBandFromSignal(dev.SignalInfo, dev.WifiSSID)
			}
			dev.LastSeen = ts

			if wasOffline && dev.Status == StatusBlocked {
				s.appendEventLocked(ConnectionEvent{
					Timestamp: ts,
					Type:      "new_unknown",
					MAC:       mac,
					Name:      displayName(dev),
					IP:        dev.IP,
					Message:   fmt.Sprintf("Atención: dispositivo bloqueado intentó reaparecer (%s — %s)", displayName(dev), mac),
				})
			}
		}
	}

	for mac, srcs := range seenSources {
		dev := s.data.Devices[mac]
		if dev == nil {
			continue
		}
		if srcs["lan"] && srcs["router"] {
			dev.Source = "lan+router"
		} else if srcs["router"] {
			dev.Source = "router"
		} else {
			dev.Source = "lan"
		}
	}

	s.data.UpdatedAt = ts
	return newlyUnknown, s.saveLocked()
}

// SetTrusted marks a device as trusted with optional name, category, notes, and policy scope.
// Passing an empty customName enables instant 1-click "Dar permiso" without erasing prior labels.
func (s *State) SetTrusted(mac, customName, deviceType, notes, scope string) (*DeviceRecord, error) {
	norm, err := oui.NormalizeMAC(mac)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ts := time.Now().UTC().Format(time.RFC3339)
	dev, exists := s.data.Devices[norm]
	if !exists {
		isRand := oui.IsRandomizedMAC(norm)
		vendor := oui.LookupVendor(norm)
		dev = &DeviceRecord{
			MAC:             norm,
			Vendor:          vendor,
			IsRandomized:    isRand,
			DeviceType:      oui.SuggestDeviceType(vendor, customName, isRand, false, false),
			Source:          "manual",
			RouterSyncState: "local_only",
			FirstSeen:       ts,
			LastSeen:        ts,
		}
		s.data.Devices[norm] = dev
	}

	wasBlocked := dev.Status == StatusBlocked
	dev.Status = StatusTrusted
	dev.PolicyScope = NormalizeScope(scope)
	if strings.TrimSpace(customName) != "" {
		dev.CustomName = strings.TrimSpace(customName)
	}
	if validDeviceType(deviceType) {
		dev.DeviceType = deviceType
	}
	if notes != "" {
		dev.Notes = strings.TrimSpace(notes)
	}

	evtType := "trusted"
	msg := fmt.Sprintf("Permiso concedido en %s: %s (%s)", scopeLabel(dev.PolicyScope), displayName(dev), norm)
	if wasBlocked {
		evtType = "unblocked"
		msg = fmt.Sprintf("Bloqueo retirado y permiso concedido en %s: %s (%s)", scopeLabel(dev.PolicyScope), displayName(dev), norm)
	}
	s.appendEventLocked(ConnectionEvent{
		Timestamp: ts,
		Type:      evtType,
		MAC:       norm,
		Name:      displayName(dev),
		IP:        dev.IP,
		Message:   msg,
	})

	s.data.UpdatedAt = ts
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *dev
	return &cp, nil
}

// MarkAdminProtected marks a paired phone/client MAC as trusted and protected against lockout.
func (s *State) MarkAdminProtected(mac, label string) error {
	norm, err := oui.NormalizeMAC(mac)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.data.Devices[norm]
	if !ok {
		return nil
	}
	dev.Status = StatusTrusted
	dev.ProtectedReason = "admin_device"
	if dev.CustomName == "" && label != "" {
		dev.CustomName = label
	}
	s.data.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

// SetBlocked blocks a device while refusing to block protected host/router/admin devices.
func (s *State) SetBlocked(mac, scope string, protectedMACs map[string]string) (*DeviceRecord, error) {
	norm, err := oui.NormalizeMAC(mac)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if reason, ok := protectedMACs[norm]; ok {
		return nil, fmt.Errorf("protección anti-autobloqueo: no puedes quitar %s (%s)", protectedLabel(reason), norm)
	}
	dev, exists := s.data.Devices[norm]
	if !exists {
		isRand := oui.IsRandomizedMAC(norm)
		vendor := oui.LookupVendor(norm)
		ts := time.Now().UTC().Format(time.RFC3339)
		dev = &DeviceRecord{
			MAC:             norm,
			Vendor:          vendor,
			IsRandomized:    isRand,
			DeviceType:      oui.SuggestDeviceType(vendor, "", isRand, false, false),
			Source:          "manual",
			RouterSyncState: "local_only",
			FirstSeen:       ts,
			LastSeen:        ts,
		}
		s.data.Devices[norm] = dev
	}
	if dev.ProtectedReason != "" {
		return nil, fmt.Errorf("protección anti-autobloqueo: no puedes quitar %s (%s)", protectedLabel(dev.ProtectedReason), norm)
	}

	normScope := NormalizeScope(scope)
	ts := time.Now().UTC().Format(time.RFC3339)
	dev.Status = StatusBlocked
	dev.PolicyScope = normScope
	dev.RouterSyncState = "pending_manual"
	s.appendEventLocked(ConnectionEvent{
		Timestamp: ts,
		Type:      "blocked",
		MAC:       norm,
		Name:      displayName(dev),
		IP:        dev.IP,
		Message:   fmt.Sprintf("Quitado del Wi-Fi (%s): %s (%s)", scopeLabel(normScope), displayName(dev), norm),
	})
	s.data.UpdatedAt = ts
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *dev
	return &cp, nil
}

// SetUnblocked moves a blocked device back to trusted (or unknown if trust is false).
func (s *State) SetUnblocked(mac string, trust bool) (*DeviceRecord, error) {
	norm, err := oui.NormalizeMAC(mac)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	dev, exists := s.data.Devices[norm]
	if !exists {
		return nil, fmt.Errorf("dispositivo no encontrado: %s", norm)
	}
	if trust {
		dev.Status = StatusTrusted
	} else {
		dev.Status = StatusUnknown
	}
	dev.PolicyScope = ScopeBoth
	dev.RouterSyncState = "pending_manual"
	ts := time.Now().UTC().Format(time.RFC3339)
	s.appendEventLocked(ConnectionEvent{
		Timestamp: ts,
		Type:      "unblocked",
		MAC:       norm,
		Name:      displayName(dev),
		IP:        dev.IP,
		Message:   fmt.Sprintf("Bloqueo retirado para: %s (%s)", displayName(dev), norm),
	})
	s.data.UpdatedAt = ts
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	cp := *dev
	return &cp, nil
}

// BlockAllUnknowns blocks every currently unknown non-protected device in one shot.
func (s *State) BlockAllUnknowns(scope string, protectedMACs map[string]string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	normScope := NormalizeScope(scope)
	ts := time.Now().UTC().Format(time.RFC3339)
	var blocked []string
	for mac, dev := range s.data.Devices {
		if dev.Status != StatusUnknown {
			continue
		}
		if _, isProt := protectedMACs[mac]; isProt || dev.ProtectedReason != "" {
			continue
		}
		dev.Status = StatusBlocked
		dev.PolicyScope = normScope
		dev.RouterSyncState = "pending_manual"
		blocked = append(blocked, mac)
		s.appendEventLocked(ConnectionEvent{
			Timestamp: ts,
			Type:      "blocked",
			MAC:       mac,
			Name:      displayName(dev),
			IP:        dev.IP,
			Message:   fmt.Sprintf("Quitado masivamente (%s): %s (%s)", scopeLabel(normScope), displayName(dev), mac),
		})
	}
	sort.Strings(blocked)
	if len(blocked) > 0 {
		s.data.UpdatedAt = ts
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return blocked, nil
}

// SetFilterMode switches between Blacklist ("blacklist") and Fortress Whitelist ("whitelist").
// When enabling whitelist mode, all protected devices are forced to StatusTrusted so the
// user cannot lock themselves out.
func (s *State) SetFilterMode(mode string, protectedMACs map[string]string) error {
	if mode != FilterModeBlacklist && mode != FilterModeWhitelist {
		return fmt.Errorf("modo de filtrado inválido: %q", mode)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.data.FilterMode = mode
	ts := time.Now().UTC().Format(time.RFC3339)

	if mode == FilterModeWhitelist {
		for mac, reason := range protectedMACs {
			norm, err := oui.NormalizeMAC(mac)
			if err != nil {
				continue
			}
			if dev, ok := s.data.Devices[norm]; ok {
				dev.Status = StatusTrusted
				dev.ProtectedReason = reason
			}
		}
		for _, dev := range s.data.Devices {
			if dev.ProtectedReason != "" {
				dev.Status = StatusTrusted
			}
		}
	}

	label := "Lista Negra (bloquear intrusos)"
	if mode == FilterModeWhitelist {
		label = "Modo Fortaleza (Lista Blanca — solo equipos de confianza)"
	}
	s.appendEventLocked(ConnectionEvent{
		Timestamp: ts,
		Type:      "mode_changed",
		Message:   fmt.Sprintf("Política de seguridad cambiada a: %s", label),
	})
	s.data.UpdatedAt = ts
	return s.saveLocked()
}

// UpdateRouterSyncState records whether the router confirmed a MAC rule update.
func (s *State) UpdateRouterSyncState(macs []string, syncState string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	updated := false
	for _, m := range macs {
		norm, err := oui.NormalizeMAC(m)
		if err != nil {
			continue
		}
		if dev, ok := s.data.Devices[norm]; ok {
			dev.RouterSyncState = syncState
			updated = true
		}
	}
	if !updated {
		return nil
	}
	if syncState == "synced" {
		s.appendEventLocked(ConnectionEvent{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Type:      "router_synced",
			Message:   fmt.Sprintf("Política sincronizada correctamente con el router (%d equipo(s)).", len(macs)),
		})
	}
	s.data.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return s.saveLocked()
}

// PolicySnapshot returns current filterMode, blocked MACs, and trusted MACs for router sync.
func (s *State) PolicySnapshot() (mode string, blockedMACs, trustedMACs []string) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	mode = s.data.FilterMode
	for mac, dev := range s.data.Devices {
		switch dev.Status {
		case StatusBlocked:
			blockedMACs = append(blockedMACs, mac)
		case StatusTrusted:
			trustedMACs = append(trustedMACs, mac)
		}
	}
	sort.Strings(blockedMACs)
	sort.Strings(trustedMACs)
	return mode, blockedMACs, trustedMACs
}

// BlockedByMAC returns a map of blocked MAC addresses to their PolicyScope ("both", "2.4GHz", "5GHz").
func (s *State) BlockedByMAC() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string)
	for mac, dev := range s.data.Devices {
		if dev.Status == StatusBlocked {
			out[mac] = NormalizeScope(dev.PolicyScope)
		}
	}
	return out
}

// SetOnline updates the online status of a specific MAC (used after confirmed router removal/restore).
func (s *State) SetOnline(mac string, online bool) {
	norm, err := oui.NormalizeMAC(mac)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if dev, ok := s.data.Devices[norm]; ok {
		dev.Online = online
		_ = s.saveLocked()
	}
}

// Snapshot returns sorted devices, counts, recent events, and policy metadata.
func (s *State) Snapshot() (filterMode string, devices []DeviceRecord, counts Counts, events []ConnectionEvent, updatedAt string) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	filterMode = s.data.FilterMode
	updatedAt = s.data.UpdatedAt
	devices = make([]DeviceRecord, 0, len(s.data.Devices))

	for _, dev := range s.data.Devices {
		cp := *dev
		devices = append(devices, cp)
		if cp.Online {
			counts.TotalOnline++
			if cp.Status == StatusUnknown {
				counts.UnknownOnline++
			}
			switch cp.WifiBand {
			case Scope24GHz:
				counts.Band24Online++
				if cp.Status == StatusUnknown {
					counts.Band24Unknown++
				}
			case Scope5GHz:
				counts.Band5Online++
				if cp.Status == StatusUnknown {
					counts.Band5Unknown++
				}
			}
		}
		counts.TotalKnown++
		switch cp.Status {
		case StatusUnknown:
			counts.UnknownTotal++
		case StatusTrusted:
			counts.TrustedCount++
		case StatusBlocked:
			counts.BlockedCount++
		}
		if cp.IsRandomized && cp.Online {
			counts.Randomized++
		}
	}

	// Sort: online unknowns first (intruders immediately visible), then online trusted, then blocked, then offline.
	sort.Slice(devices, func(i, j int) bool {
		pi := deviceSortPriority(devices[i])
		pj := deviceSortPriority(devices[j])
		if pi != pj {
			return pi < pj
		}
		if devices[i].LastSeen != devices[j].LastSeen {
			return devices[i].LastSeen > devices[j].LastSeen
		}
		return devices[i].MAC < devices[j].MAC
	})

	events = make([]ConnectionEvent, len(s.data.Events))
	copy(events, s.data.Events)
	return filterMode, devices, counts, events, updatedAt
}

// ProtectedMACs returns all MACs currently marked protected inside State.
func (s *State) ProtectedMACs() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string)
	for mac, dev := range s.data.Devices {
		if dev.ProtectedReason != "" {
			out[mac] = dev.ProtectedReason
		}
	}
	return out
}

func deviceSortPriority(d DeviceRecord) int {
	if d.Online && d.Status == StatusUnknown {
		return 0
	}
	if d.Online && d.Status == StatusBlocked {
		return 1
	}
	if d.Online && d.Status == StatusTrusted {
		return 2
	}
	if d.Status == StatusBlocked {
		return 3
	}
	if d.Status == StatusUnknown {
		return 4
	}
	return 5
}

func (s *State) appendEventLocked(evt ConnectionEvent) {
	if evt.ID == "" {
		b := make([]byte, 6)
		_, _ = rand.Read(b)
		evt.ID = hex.EncodeToString(b)
	}
	// Prepend newest first so UI displays latest events at top.
	s.data.Events = append([]ConnectionEvent{evt}, s.data.Events...)
	if len(s.data.Events) > maxEvents {
		s.data.Events = s.data.Events[:maxEvents]
	}
}

func (s *State) saveLocked() error {
	return writeJSONAtomic(s.path, &s.data, 0o600)
}

func validDeviceType(t string) bool {
	switch t {
	case "router", "pc", "phone", "tv", "console", "iot", "unknown":
		return true
	}
	return false
}

func protectedLabel(reason string) string {
	switch reason {
	case "host_pc":
		return "esta PC administradora"
	case "gateway_router":
		return "el router principal Claro"
	case "admin_device":
		return "tu celular vinculado"
	default:
		return "un dispositivo protegido"
	}
}

func displayName(d *DeviceRecord) string {
	if d.CustomName != "" {
		return d.CustomName
	}
	if d.Hostname != "" {
		return d.Hostname
	}
	if d.Vendor != "" && d.Vendor != "Fabricante desconocido" {
		return d.Vendor
	}
	return "Equipo " + d.IP
}

func scopeLabel(scope string) string {
	switch NormalizeScope(scope) {
	case Scope24GHz:
		return "2.4 GHz"
	case Scope5GHz:
		return "5 GHz AC"
	default:
		return "ambas señales"
	}
}

func inferBandFromSignal(signalInfo, wifiSSID string) string {
	corpus := strings.ToLower(signalInfo + " " + wifiSSID)
	switch {
	case strings.Contains(corpus, "5 ghz") || strings.Contains(corpus, "5ghz") || strings.Contains(corpus, "802.11ac") || strings.Contains(corpus, " ac") || strings.Contains(corpus, "ssid-5") || strings.Contains(corpus, "ssid5"):
		return Scope5GHz
	case strings.Contains(corpus, "2.4") || strings.Contains(corpus, "ssid-1") || strings.Contains(corpus, "ssid1"):
		return Scope24GHz
	case strings.Contains(corpus, "cable") || strings.Contains(corpus, "ethernet") || strings.Contains(corpus, "lan"):
		return "LAN"
	default:
		return ""
	}
}

