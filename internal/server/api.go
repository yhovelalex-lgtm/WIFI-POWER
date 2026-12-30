package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/netscan"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/oui"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/router"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

const AppVersion = "1.1.0"

// Server exposes the embedded frontend and local Wi-Fi/Router REST API.
type Server struct {
	vault      *store.Vault
	state      *store.State
	routerMgr  *router.Manager
	staticFS   fs.FS
	port       int
	lanIP      string
	gatewayIP  string
	hostMAC    string
	netInfo    netscan.NetworkInfo
	mu         sync.RWMutex
	sessions   map[string]sessionEntry
	pairTokens map[string]pairEntry
	loginFails map[string][]time.Time
	adminMACs  map[string]string
	lastScanAt string
}

type sessionEntry struct {
	CreatedAt time.Time
	ExpiresAt time.Time
	ClientIP  string
	IsMobile  bool
}

type pairEntry struct {
	ExpiresAt time.Time
	Used      bool
}

// Config configures a new API Server.
type Config struct {
	Vault     *store.Vault
	State     *store.State
	RouterMgr *router.Manager
	StaticFS  fs.FS
	Port      int
	NetInfo   netscan.NetworkInfo
}

// NewServer constructs an initialized WIFI-POWER HTTP server.
func NewServer(cfg Config) *Server {
	s := &Server{
		vault:      cfg.Vault,
		state:      cfg.State,
		routerMgr:  cfg.RouterMgr,
		staticFS:   cfg.StaticFS,
		port:       cfg.Port,
		netInfo:    cfg.NetInfo,
		lanIP:      cfg.NetInfo.HostIP,
		gatewayIP:  cfg.NetInfo.GatewayIP,
		hostMAC:    cfg.NetInfo.HostMAC,
		sessions:   make(map[string]sessionEntry),
		pairTokens: make(map[string]pairEntry),
		loginFails: make(map[string][]time.Time),
		adminMACs:  make(map[string]string),
	}
	if s.lanIP == "" {
		s.lanIP = "127.0.0.1"
	}
	if s.gatewayIP == "" {
		s.gatewayIP = "192.168.100.1"
	}
	return s
}

// Handler returns the root http.Handler with CORS/PNA middleware and embedded static assets.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public endpoints
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("POST /api/auth/setup", s.handleAuthSetup)
	mux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	mux.HandleFunc("POST /api/auth/pair", s.handleAuthPair)
	mux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)

	// Protected endpoints
	mux.HandleFunc("POST /api/auth/qr", s.requireAuth(s.handleCreateQR))
	mux.HandleFunc("GET /api/dashboard", s.requireAuth(s.handleDashboard))
	mux.HandleFunc("POST /api/scan", s.requireAuth(s.handleScan))
	mux.HandleFunc("POST /api/devices/trust", s.requireAuth(s.handleTrustDevice))
	mux.HandleFunc("POST /api/devices/block", s.requireAuth(s.handleBlockDevice))
	mux.HandleFunc("POST /api/devices/unblock", s.requireAuth(s.handleUnblockDevice))
	mux.HandleFunc("POST /api/devices/block-unknowns", s.requireAuth(s.handleBlockUnknowns))
	mux.HandleFunc("POST /api/policy/mode", s.requireAuth(s.handleSetPolicyMode))
	mux.HandleFunc("GET /api/router/info", s.requireAuth(s.handleRouterInfo))
	mux.HandleFunc("POST /api/router/config", s.requireAuth(s.handleRouterConfig))
	mux.HandleFunc("POST /api/router/test", s.requireAuth(s.handleRouterTest))

	if s.staticFS != nil {
		fileServer := http.FileServer(http.FS(s.staticFS))
		mux.Handle("/", fileServer)
	}

	return s.withCORSAndHeaders(mux)
}

func (s *Server) withCORSAndHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if isAllowedOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			// Support Chrome Private Network Access when GitHub Pages probes 127.0.0.1:8787
			if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
				w.Header().Set("Access-Control-Allow-Private-Network", "true")
			}
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	return origin == "https://yhovelalex-lgtm.github.io" ||
		strings.HasPrefix(origin, "http://127.0.0.1:") ||
		strings.HasPrefix(origin, "http://localhost:") ||
		origin == "http://127.0.0.1" ||
		origin == "http://localhost"
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	mode := "live"
	if s.routerMgr.IsSimulator() {
		mode = "simulator"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"app":        "wifi-power",
		"version":    AppVersion,
		"configured": s.vault.IsConfigured(),
		"mode":       mode,
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"configured":    s.vault.IsConfigured(),
		"authenticated": s.isAuthenticated(r),
		"isLoopback":    isLoopbackRequest(r),
		"lanUrl":        s.lanBaseURL(),
		"simulator":     s.routerMgr.IsSimulator(),
	})
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRequest(r) {
		writeError(w, http.StatusForbidden, "Por seguridad, la configuración inicial del PIN maestro solo puede realizarse desde la misma PC (127.0.0.1).")
		return
	}
	var req struct {
		PIN string `json:"pin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Solicitud inválida.")
		return
	}
	if err := s.vault.SetupPIN(req.PIN); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tok := s.issueSession(clientIP(r), false)
	s.setSessionCookie(w, tok)

	// Run an initial scan right after PIN setup so dashboard loads immediately with devices.
	_, _ = s.performScan(r.Context())

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"token": tok,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.isRateLimited(ip) {
		writeError(w, http.StatusTooManyRequests, "Demasiados intentos fallidos. Espera 1 minuto antes de volver a intentar.")
		return
	}

	var req struct {
		PIN string `json:"pin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Solicitud inválida.")
		return
	}
	if !s.vault.IsConfigured() {
		writeError(w, http.StatusBadRequest, "Primero crea tu PIN maestro desde la PC principal.")
		return
	}
	if err := s.vault.VerifyPIN(req.PIN); err != nil {
		s.recordLoginFail(ip)
		writeError(w, http.StatusUnauthorized, "PIN o contraseña maestra incorrecta.")
		return
	}
	s.clearLoginFails(ip)
	tok := s.issueSession(ip, !isLoopbackRequest(r))
	s.setSessionCookie(w, tok)

	// Ensure simulator flag from encrypted vault is applied on unlock.
	if creds, ok, err := s.vault.LoadRouterCredentials(); err == nil && ok {
		s.routerMgr.SetSimulator(creds.UseSimulator)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"token": tok,
	})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	tok := extractToken(r)
	if tok != "" {
		s.mu.Lock()
		delete(s.sessions, tok)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "wifi_power_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleCreateQR(w http.ResponseWriter, _ *http.Request) {
	buf := make([]byte, 12) // 24 hex chars -> keeps URL compact for QR V4-M
	_, _ = rand.Read(buf)
	pairCode := hex.EncodeToString(buf)
	exp := time.Now().Add(5 * time.Minute)

	s.mu.Lock()
	// Prune expired tokens
	for k, v := range s.pairTokens {
		if time.Now().After(v.ExpiresAt) || v.Used {
			delete(s.pairTokens, k)
		}
	}
	s.pairTokens[pairCode] = pairEntry{ExpiresAt: exp}
	s.mu.Unlock()

	pairURL := fmt.Sprintf("%s/?pair=%s", s.lanBaseURL(), pairCode)
	svg, err := GenerateQRSVG(pairURL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "No se pudo generar el código QR: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"pairUrl":   pairURL,
		"qrSvg":     svg,
		"lanIp":     s.lanIP,
		"expiresAt": exp.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleAuthPair(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Código de vinculación inválido.")
		return
	}
	code := strings.TrimSpace(req.Code)
	if code == "" {
		writeError(w, http.StatusBadRequest, "Código de vinculación vacío.")
		return
	}

	s.mu.Lock()
	matchedKey := ""
	var entry pairEntry
	for k, v := range s.pairTokens {
		if subtle.ConstantTimeCompare([]byte(k), []byte(code)) == 1 {
			matchedKey = k
			entry = v
			break
		}
	}
	if matchedKey == "" || entry.Used || time.Now().After(entry.ExpiresAt) {
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "El código QR ya fue usado o expiró. Genera uno nuevo en tu PC.")
		return
	}
	entry.Used = true
	s.pairTokens[matchedKey] = entry
	s.mu.Unlock()

	ip := clientIP(r)
	tok := s.issueSession(ip, true)
	s.setSessionCookie(w, tok)

	// Protect the paired phone's MAC address if present in inventory.
	s.protectDeviceByIP(ip, "Celular Vinculado (Admin)")

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"token": tok,
	})
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), nil, ""))
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	syncRes, err := s.performScan(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Error escaneando la red: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), &syncRes, syncRes.Message))
}

func (s *Server) handleTrustDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MAC        string `json:"mac"`
		CustomName string `json:"customName"`
		DeviceType string `json:"deviceType"`
		Notes      string `json:"notes"`
		Scope      string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Datos inválidos.")
		return
	}
	scope := store.NormalizeScope(req.Scope)
	dev, err := s.state.SetTrusted(req.MAC, req.CustomName, req.DeviceType, req.Notes, scope)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	syncRes := s.syncPolicyWithRouter(r.Context(), scope, []string{dev.MAC})
	if syncRes.Applied {
		_ = s.state.UpdateRouterSyncState([]string{dev.MAC}, "synced")
		s.state.SetOnline(dev.MAC, true)
	}
	msg := syncRes.Message
	if msg == "" {
		msg = "Permiso concedido y guardado en tu lista de confianza."
	}
	writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), &syncRes, msg))
}

func (s *Server) handleBlockDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MAC   string `json:"mac"`
		Scope string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Datos inválidos.")
		return
	}
	scope := store.NormalizeScope(req.Scope)
	prot := s.protectedMACs()
	dev, err := s.state.SetBlocked(req.MAC, scope, prot)
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	syncRes := s.syncPolicyWithRouter(r.Context(), scope, []string{dev.MAC})
	if syncRes.Applied {
		_ = s.state.UpdateRouterSyncState([]string{dev.MAC}, "synced")
		// Only mark offline immediately if blocked on both signals or its active band.
		if scope == store.ScopeBoth || dev.WifiBand == "" || dev.WifiBand == scope {
			s.state.SetOnline(dev.MAC, false)
		}
	}
	writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), &syncRes, syncRes.Message))
}

func (s *Server) handleUnblockDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		MAC   string `json:"mac"`
		Trust bool   `json:"trust"`
		Scope string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Datos inválidos.")
		return
	}
	scope := store.NormalizeScope(req.Scope)
	dev, err := s.state.SetUnblocked(req.MAC, req.Trust)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	syncRes := s.syncPolicyWithRouter(r.Context(), scope, []string{dev.MAC})
	if syncRes.Applied {
		_ = s.state.UpdateRouterSyncState([]string{dev.MAC}, "synced")
		s.state.SetOnline(dev.MAC, true)
	}
	writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), &syncRes, "Permiso restaurado en tu Wi-Fi."))
}

func (s *Server) handleBlockUnknowns(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope string `json:"scope"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	scope := store.NormalizeScope(req.Scope)

	prot := s.protectedMACs()
	blocked, err := s.state.BlockAllUnknowns(scope, prot)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(blocked) == 0 {
		writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), nil, "No hay dispositivos desconocidos pendientes por quitar."))
		return
	}
	syncRes := s.syncPolicyWithRouter(r.Context(), scope, blocked)
	if syncRes.Applied {
		_ = s.state.UpdateRouterSyncState(blocked, "synced")
		if scope == store.ScopeBoth {
			for _, mac := range blocked {
				s.state.SetOnline(mac, false)
			}
		}
	}
	msg := fmt.Sprintf("Se quitaron %d dispositivo(s) desconocido(s). %s", len(blocked), syncRes.Message)
	writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), &syncRes, msg))
}

func (s *Server) handleSetPolicyMode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode  string `json:"mode"`
		Scope string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Modo inválido.")
		return
	}
	scope := store.NormalizeScope(req.Scope)
	prot := s.protectedMACs()
	if err := s.state.SetFilterMode(req.Mode, prot); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	syncRes := s.syncPolicyWithRouter(r.Context(), scope, nil)
	writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), &syncRes, syncRes.Message))
}

func (s *Server) handleRouterInfo(w http.ResponseWriter, r *http.Request) {
	profile := s.routerMgr.Profile(r.Context(), s.gatewayIP)
	writeJSON(w, http.StatusOK, map[string]any{
		"detected": profile,
		"saved":    s.vault.PublicRouterInfo(),
		"syncNote": s.routerMgr.LastSyncNote(),
	})
}

func (s *Server) handleRouterConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GatewayIP    string `json:"gatewayIp"`
		Brand        string `json:"brand"`
		Model        string `json:"model"`
		Username     string `json:"username"`
		Password     string `json:"password"`
		SSID24       string `json:"ssid24"`
		SSID5        string `json:"ssid5"`
		UseSimulator bool   `json:"useSimulator"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Configuración de router inválida.")
		return
	}
	existing, hasExisting, _ := s.vault.LoadRouterCredentials()
	gw := strings.TrimSpace(req.GatewayIP)
	if gw == "" {
		gw = s.gatewayIP
	}
	pw := req.Password
	if pw == "" && hasExisting {
		pw = existing.Password
	}
	ssid24 := strings.TrimSpace(req.SSID24)
	if ssid24 == "" {
		if hasExisting && existing.SSID24 != "" {
			ssid24 = existing.SSID24
		} else {
			ssid24 = "MERMA 1"
		}
	}
	ssid5 := strings.TrimSpace(req.SSID5)
	if ssid5 == "" {
		if hasExisting && existing.SSID5 != "" {
			ssid5 = existing.SSID5
		} else {
			ssid5 = "MERMA AC"
		}
	}
	creds := store.RouterCredentials{
		GatewayIP:    gw,
		Brand:        strings.TrimSpace(req.Brand),
		Model:        strings.TrimSpace(req.Model),
		Username:     strings.TrimSpace(req.Username),
		Password:     pw,
		SSID24:       ssid24,
		SSID5:        ssid5,
		UseSimulator: req.UseSimulator,
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.vault.SaveRouterCredentials(creds); err != nil {
		writeError(w, http.StatusInternalServerError, "No se pudo guardar cifrado: "+err.Error())
		return
	}
	s.gatewayIP = gw
	s.routerMgr.SetSSIDs(ssid24, ssid5)
	s.routerMgr.SetSimulator(req.UseSimulator)

	msg := fmt.Sprintf("Credenciales guardadas cifradas para %s y %s.", ssid24, ssid5)
	if req.UseSimulator {
		msg = fmt.Sprintf("Modo Simulador Claro Dual-Band activado (%s + %s).", ssid24, ssid5)
		_ = router.PreSeedDefaultTrust(s.state)
	}
	syncRes, _ := s.performScan(r.Context())
	writeJSON(w, http.StatusOK, s.buildDashboard(r.Context(), &syncRes, msg))
}

func (s *Server) handleRouterTest(w http.ResponseWriter, r *http.Request) {
	creds, hasCreds, _ := s.vault.LoadRouterCredentials()
	profile := s.routerMgr.Profile(r.Context(), s.gatewayIP)
	if s.routerMgr.IsSimulator() || creds.UseSimulator {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"driver":  "simulator",
			"profile": profile,
			"message": fmt.Sprintf("Conexión verificada en Simulador Claro (%s + %s).", profile.SSID24, profile.SSID5),
		})
		return
	}
	res := s.routerMgr.FetchRouterClients(r.Context(), s.gatewayIP, creds, hasCreds)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      res.Applied,
		"driver":  res.Driver,
		"profile": profile,
		"count":   len(res.Hosts),
		"message": res.Message,
	})
}

func (s *Server) performScan(ctx context.Context) (router.SyncResult, error) {
	now := time.Now()
	creds, hasCreds, _ := s.vault.LoadRouterCredentials()
	if hasCreds && (creds.SSID24 != "" || creds.SSID5 != "") {
		s.routerMgr.SetSSIDs(creds.SSID24, creds.SSID5)
	}

	var obs []store.ObservedHost
	var syncRes router.SyncResult

	if s.routerMgr.IsSimulator() || creds.UseSimulator {
		s.routerMgr.SetSimulator(true)
		_ = router.PreSeedDefaultTrust(s.state)
		obs = s.routerMgr.SimulatorHosts()
		syncRes = router.SyncResult{
			Applied: true,
			Driver:  "simulator",
			Message: "Escaneo completado en Simulador Claro Dual-Band (MERMA 1 + MERMA AC).",
		}
		for _, h := range obs {
			if h.IsHost {
				s.hostMAC = h.MAC
			}
			if h.IsGateway {
				s.gatewayIP = h.IP
			}
		}
	} else {
		// Real LAN scan (zero admin required)
		lanHosts, err := netscan.ScanLAN(ctx, s.netInfo)
		if err == nil {
			for _, h := range lanHosts {
				if h.IsHost && h.MAC != "" {
					s.hostMAC = h.MAC
				}
				obs = append(obs, store.ObservedHost{
					MAC:       h.MAC,
					IP:        h.IP,
					Hostname:  h.Hostname,
					LatencyMs: h.LatencyMs,
					Source:    "lan",
					IsGateway: h.IsGateway,
					IsHost:    h.IsHost,
				})
			}
		}
		// Opportunistic router sync
		syncRes = s.routerMgr.FetchRouterClients(ctx, s.gatewayIP, creds, hasCreds)
		obs = append(obs, syncRes.Hosts...)
	}

	prot := s.protectedMACs()
	// Also mark gateway MAC discovered in obs as protected
	for _, h := range obs {
		if h.IsGateway {
			if norm, err := oui.NormalizeMAC(h.MAC); err == nil {
				prot[norm] = "gateway_router"
			}
		}
		if h.IsHost {
			if norm, err := oui.NormalizeMAC(h.MAC); err == nil {
				prot[norm] = "host_pc"
			}
		}
		if h.IsAdmin {
			if norm, err := oui.NormalizeMAC(h.MAC); err == nil {
				prot[norm] = "admin_device"
			}
		}
	}

	if _, err := s.state.MergeObservations(obs, prot, now); err != nil {
		return syncRes, err
	}
	s.mu.Lock()
	s.lastScanAt = now.UTC().Format(time.RFC3339)
	s.mu.Unlock()
	return syncRes, nil
}

func (s *Server) syncPolicyWithRouter(ctx context.Context, scope string, targetMACs []string) router.SyncResult {
	creds, hasCreds, _ := s.vault.LoadRouterCredentials()
	mode, blocked, trusted := s.state.PolicySnapshot()
	blockedByMAC := s.state.BlockedByMAC()
	return s.routerMgr.ApplyPolicy(ctx, s.gatewayIP, creds, hasCreds, mode, scope, blockedByMAC, blocked, trusted, targetMACs)
}

func (s *Server) resolveSignals(ctx context.Context, profile router.RouterProfile) []netscan.WifiSignal {
	s24 := profile.SSID24
	if s24 == "" {
		s24 = "MERMA 1"
	}
	s5 := profile.SSID5
	if s5 == "" {
		s5 = "MERMA AC"
	}
	saved := s.vault.PublicRouterInfo()
	if saved.SSID24 != "" {
		s24 = saved.SSID24
	}
	if saved.SSID5 != "" {
		s5 = saved.SSID5
	}

	detected := netscan.DetectLocalWifiSignals(ctx)
	byID := map[string]netscan.WifiSignal{
		store.Scope24GHz: {ID: store.Scope24GHz, SSID: s24, Band: "2.4 GHz", Connected: s.routerMgr.IsSimulator()},
		store.Scope5GHz:  {ID: store.Scope5GHz, SSID: s5, Band: "5 GHz AC", Connected: s.routerMgr.IsSimulator()},
	}
	for _, sig := range detected {
		if sig.SSID != "" {
			byID[sig.ID] = sig
		}
	}
	return []netscan.WifiSignal{byID[store.Scope24GHz], byID[store.Scope5GHz]}
}

func (s *Server) buildDashboard(ctx context.Context, syncRes *router.SyncResult, message string) map[string]any {
	mode, devices, counts, events, updatedAt := s.state.Snapshot()
	profile := s.routerMgr.Profile(ctx, s.gatewayIP)
	saved := s.vault.PublicRouterInfo()
	if saved.SSID24 != "" {
		profile.SSID24 = saved.SSID24
	}
	if saved.SSID5 != "" {
		profile.SSID5 = saved.SSID5
	}
	signals := s.resolveSignals(ctx, profile)
	routerConnected := s.routerMgr.IsSimulator() || (saved.Configured && (saved.Username != "" || saved.HasPassword))

	s.mu.RLock()
	lastScan := s.lastScanAt
	s.mu.RUnlock()

	resp := map[string]any{
		"version":         AppVersion,
		"simulator":       s.routerMgr.IsSimulator(),
		"routerConnected": routerConnected,
		"signals":         signals,
		"filterMode":      mode,
		"counts":          counts,
		"devices":         devices,
		"events":          events,
		"updatedAt":       updatedAt,
		"lastScanAt":      lastScan,
		"network":         s.netInfo,
		"lanUrl":          s.lanBaseURL(),
		"router":          profile,
		"routerSaved":     saved,
		"syncNote":        s.routerMgr.LastSyncNote(),
	}
	if message != "" {
		resp["message"] = message
	}
	if syncRes != nil {
		resp["syncResult"] = syncRes
	}
	return resp
}

func (s *Server) protectedMACs() map[string]string {
	prot := s.state.ProtectedMACs()
	if s.hostMAC != "" {
		if norm, err := oui.NormalizeMAC(s.hostMAC); err == nil {
			prot[norm] = "host_pc"
		}
	}
	s.mu.RLock()
	for mac, reason := range s.adminMACs {
		prot[mac] = reason
	}
	s.mu.RUnlock()
	return prot
}

func (s *Server) protectDeviceByIP(ip, label string) {
	if ip == "" || ip == "127.0.0.1" || ip == "::1" {
		return
	}
	_, devices, _, _, _ := s.state.Snapshot()
	for _, d := range devices {
		if d.IP == ip {
			s.mu.Lock()
			s.adminMACs[d.MAC] = "admin_device"
			s.mu.Unlock()
			_ = s.state.MarkAdminProtected(d.MAC, label)
			return
		}
	}
}

func (s *Server) lanBaseURL() string {
	return fmt.Sprintf("http://%s:%d", s.lanIP, s.port)
}

func (s *Server) issueSession(ip string, isMobile bool) string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	s.mu.Lock()
	s.sessions[tok] = sessionEntry{
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(24 * time.Hour),
		ClientIP:  ip,
		IsMobile:  isMobile,
	}
	s.mu.Unlock()
	return tok
}

func (s *Server) setSessionCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "wifi_power_session",
		Value:    tok,
		Path:     "/",
		HttpOnly: true,
		MaxAge:   86400,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeError(w, http.StatusUnauthorized, "Sesión requerida. Ingresa tu PIN maestro.")
			return
		}
		next(w, r)
	}
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if !s.vault.IsUnlocked() {
		return false
	}
	tok := extractToken(r)
	if tok == "" {
		return false
	}
	s.mu.RLock()
	entry, ok := s.sessions[tok]
	s.mu.RUnlock()
	if !ok || time.Now().After(entry.ExpiresAt) {
		return false
	}
	return true
}

func extractToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	if c, err := r.Cookie("wifi_power_session"); err == nil && c.Value != "" {
		return strings.TrimSpace(c.Value)
	}
	return ""
}

func (s *Server) isRateLimited(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Add(-time.Minute)
	var kept []time.Time
	for _, ts := range s.loginFails[ip] {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	s.loginFails[ip] = kept
	return len(kept) >= 5
}

func (s *Server) recordLoginFail(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loginFails[ip] = append(s.loginFails[ip], time.Now())
}

func (s *Server) clearLoginFails(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.loginFails, ip)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func isLoopbackRequest(r *http.Request) bool {
	ip := net.ParseIP(clientIP(r))
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}
