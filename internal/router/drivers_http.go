package router

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/oui"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

var (
	reMACExtract     = regexp.MustCompile(`(?i)\b([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})\b`)
	reIPExtract      = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})\b`)
	reHuaweiOntToken = regexp.MustCompile(`(?is)(?:id=["']?onttoken["']?|name=["']?x\.X_HW_Token["']?)[^>]*value=["']([^"']+)["']`)
	reHuaweiFilterJS = regexp.MustCompile(`(?is)new\s+stWlanMacFilter\s*\(([^)]+)\)`)
	reQuotedStr      = regexp.MustCompile(`["']([^"']*)["']`)
)

func newRouterHTTPClient(gatewayIP string, timeout time.Duration) *http.Client {
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: isPrivateIP(gatewayIP), //nolint:gosec // local Claro router cert
		},
	}
	return &http.Client{
		Jar:       jar,
		Transport: tr,
		Timeout:   timeout,
	}
}

func targetBandsList(scope string) []string {
	switch store.NormalizeScope(scope) {
	case store.Scope24GHz:
		return []string{store.Scope24GHz}
	case store.Scope5GHz:
		return []string{store.Scope5GHz}
	default:
		return []string{store.Scope24GHz, store.Scope5GHz}
	}
}

func formatTargetSignals(scope, ssid24, ssid5 string) string {
	if ssid24 == "" {
		ssid24 = "MERMA 1"
	}
	if ssid5 == "" {
		ssid5 = "MERMA AC"
	}
	switch store.NormalizeScope(scope) {
	case store.Scope24GHz:
		return fmt.Sprintf("%s (2.4 GHz)", ssid24)
	case store.Scope5GHz:
		return fmt.Sprintf("%s (5 GHz AC)", ssid5)
	default:
		return fmt.Sprintf("%s + %s (Ambas señales)", ssid24, ssid5)
	}
}

// TryHTTPFetchClients attempts Tier 1 lightweight HTTP login and dual-band client-table
// scraping for Sagemcom REST, Arris/Technicolor forms, and Huawei token endpoints.
func TryHTTPFetchClients(ctx context.Context, profile RouterProfile, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
	if creds.Username == "" && creds.Password == "" {
		return nil, false, "sin credenciales de router"
	}
	client := newRouterHTTPClient(profile.GatewayIP, 5*time.Second)
	base := strings.TrimRight(profile.URL, "/")

	switch profile.Brand {
	case "Sagemcom":
		return trySagemcomFetch(ctx, client, base, profile, creds)
	case "Arris", "Technicolor":
		return tryFormRouterFetch(ctx, client, base, profile, creds)
	case "Huawei":
		return tryHuaweiProbe(ctx, client, base, profile, creds)
	default:
		return tryFormRouterFetch(ctx, client, base, profile, creds)
	}
}

// TryHTTPApplyPolicy attempts Tier 1 direct HTTP MAC filter enforcement on both
// Wi-Fi bands (e.g. MERMA 1 on 2.4 GHz and MERMA AC on 5 GHz AC).
func TryHTTPApplyPolicy(ctx context.Context, profile RouterProfile, creds store.RouterCredentials, mode, scope string, blockedMACs, trustedMACs []string) (bool, string) {
	if creds.Username == "" && creds.Password == "" {
		return false, "sin credenciales de router"
	}
	client := newRouterHTTPClient(profile.GatewayIP, 6*time.Second)
	base := strings.TrimRight(profile.URL, "/")

	switch profile.Brand {
	case "Huawei":
		return tryHuaweiApplyPolicy(ctx, client, base, profile, creds, mode, scope, blockedMACs, trustedMACs)
	case "Sagemcom":
		return trySagemcomApplyPolicy(ctx, client, base, profile, creds, mode, scope, blockedMACs, trustedMACs)
	case "Arris", "Technicolor":
		return tryFormApplyPolicy(ctx, client, base, profile, creds, mode, scope, blockedMACs, trustedMACs)
	default:
		return tryFormApplyPolicy(ctx, client, base, profile, creds, mode, scope, blockedMACs, trustedMACs)
	}
}

func huaweiLogin(ctx context.Context, client *http.Client, base string, creds store.RouterCredentials) bool {
	// Fetch random token from GetRandCount.asp (standard Huawei ONT mechanism).
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/asp/GetRandCount.asp", nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	tokenBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	_ = resp.Body.Close()
	token := strings.TrimSpace(strings.TrimPrefix(string(tokenBytes), "\xef\xbb\xbf"))
	if token == "" || resp.StatusCode >= 400 {
		return false
	}

	// Standard Huawei HG8245 / DG8245 / EG8145 ONTs expect Base64-encoded password;
	// fall back to plaintext if older firmware rejects base64.
	b64Pass := base64.StdEncoding.EncodeToString([]byte(creds.Password))
	for _, pwCandidate := range []string{b64Pass, creds.Password} {
		form := url.Values{
			"UserName":     {creds.Username},
			"PassWord":     {pwCandidate},
			"x.X_HW_Token": {token},
		}
		lReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/login.cgi", strings.NewReader(form.Encode()))
		if err != nil {
			continue
		}
		lReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		lResp, err := client.Do(lReq)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(lResp.Body, 16*1024))
		_ = lResp.Body.Close()
		if lResp.StatusCode < 400 && !strings.Contains(strings.ToLower(string(body)), "incorrect") {
			// Also check if a session cookie was set or body transitioned cleanly.
			if len(client.Jar.Cookies(lResp.Request.URL)) > 0 || !strings.Contains(strings.ToLower(string(body)), "type=\"password\"") {
				return true
			}
		}
	}
	return false
}

func fetchHuaweiOntToken(ctx context.Context, client *http.Client, base, pagePath string) (bodyStr, token string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+pagePath, nil)
	if err != nil {
		return "", ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", ""
	}
	bodyStr = string(data)
	if m := reHuaweiOntToken.FindStringSubmatch(bodyStr); len(m) == 2 {
		return bodyStr, strings.TrimSpace(m[1])
	}
	// Fallback token endpoint
	tReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/asp/GetRandCount.asp", nil)
	if err == nil {
		if tResp, err := client.Do(tReq); err == nil {
			tb, _ := io.ReadAll(io.LimitReader(tResp.Body, 256))
			_ = tResp.Body.Close()
			if tResp.StatusCode < 400 {
				token = strings.TrimSpace(strings.TrimPrefix(string(tb), "\xef\xbb\xbf"))
			}
		}
	}
	return bodyStr, token
}

func tryHuaweiProbe(ctx context.Context, client *http.Client, base string, profile RouterProfile, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
	if !huaweiLogin(ctx, client, base, creds) {
		return nil, false, "Huawei requiere automatización Chrome CDP (firmware protegido)"
	}

	for _, ep := range []string{"/html/bbsp/common/GetLanUserDevInfo.asp", "/html/bbsp/userdevinfo/userdevinfo.asp"} {
		dReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+ep, nil)
		if err != nil {
			continue
		}
		dResp, err := client.Do(dReq)
		if err != nil {
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(dResp.Body, 256*1024))
		_ = dResp.Body.Close()
		hosts := extractHostsFromTextWithProfile(string(data), profile)
		if len(hosts) > 0 {
			return hosts, true, "Equipos sincronizados vía Huawei HTTP"
		}
	}
	return nil, false, "Huawei requiere sesión de navegador (usando respaldo CDP/asistido)"
}

func tryHuaweiApplyPolicy(ctx context.Context, client *http.Client, base string, profile RouterProfile, creds store.RouterCredentials, mode, scope string, blockedMACs, trustedMACs []string) (bool, string) {
	if !huaweiLogin(ctx, client, base, creds) {
		return false, "Huawei rechazó el inicio de sesión HTTP"
	}

	filterPath := "/html/bbsp/wlanmacfilter/wlanmacfilter.asp"
	pageBody, token := fetchHuaweiOntToken(ctx, client, base, filterPath)
	if token == "" || pageBody == "" {
		return false, "Huawei no expuso página wlanmacfilter.asp vía HTTP"
	}

	// Determine target Huawei SSIDs: SSID-1 (2.4 GHz MERMA 1), SSID-5 (5 GHz AC MERMA AC).
	var targetSSIDs []string
	switch store.NormalizeScope(scope) {
	case store.Scope24GHz:
		targetSSIDs = []string{"SSID-1"}
	case store.Scope5GHz:
		targetSSIDs = []string{"SSID-5"}
	default:
		targetSSIDs = []string{"SSID-1", "SSID-5"}
	}

	// 1. Enable WLAN MAC filter and choose policy (0=Blacklist, 1=Whitelist).
	policyCode := "0"
	desiredList := blockedMACs
	if mode == store.FilterModeWhitelist {
		policyCode = "1"
		desiredList = trustedMACs
	}
	setForm := url.Values{
		"x.WlanMacFilterRight":  {"1"},
		"x.WlanMacFilterPolicy": {policyCode},
		"x.X_HW_Token":          {token},
	}
	setURL := base + "/html/bbsp/wlanmacfilter/set.cgi?x=InternetGatewayDevice.X_HW_Security&RequestFile=html/bbsp/wlanmacfilter/wlanmacfilter.asp"
	if ok := postHuaweiCGI(ctx, client, setURL, setForm); !ok {
		return false, "Huawei no aceptó set.cgi de filtrado MAC"
	}

	// Refresh page & parse existing MAC filter rules: new stWlanMacFilter(domain, ssidName, mac).
	pageBody, token = fetchHuaweiOntToken(ctx, client, base, filterPath)
	type existingRule struct {
		domain string
		ssid   string
		mac    string
	}
	var existing []existingRule
	for _, m := range reHuaweiFilterJS.FindAllStringSubmatch(pageBody, -1) {
		args := reQuotedStr.FindAllStringSubmatch(m[1], -1)
		if len(args) >= 3 {
			norm, err := oui.NormalizeMAC(args[2][1])
			if err != nil {
				continue
			}
			existing = append(existing, existingRule{
				domain: strings.TrimSpace(args[0][1]),
				ssid:   strings.TrimSpace(args[1][1]),
				mac:    norm,
			})
		}
	}

	desiredSet := make(map[string]bool, len(desiredList))
	for _, mac := range desiredList {
		if norm, err := oui.NormalizeMAC(mac); err == nil {
			desiredSet[norm] = true
		}
	}
	targetSet := make(map[string]bool, len(targetSSIDs))
	for _, s := range targetSSIDs {
		targetSet[strings.ToUpper(s)] = true
	}

	// 2. Delete entries in target SSIDs that are no longer desired (e.g. "Dar permiso" removes from blacklist).
	present := make(map[string]bool)
	var toDelete []string
	for _, rule := range existing {
		ruSSID := strings.ToUpper(rule.ssid)
		if !targetSet[ruSSID] {
			continue
		}
		if !desiredSet[rule.mac] {
			toDelete = append(toDelete, rule.domain)
		} else {
			present[ruSSID+"|"+rule.mac] = true
		}
	}
	if len(toDelete) > 0 {
		if token == "" {
			_, token = fetchHuaweiOntToken(ctx, client, base, filterPath)
		}
		delForm := url.Values{
			"x.X_HW_Token": {token},
		}
		for _, dom := range toDelete {
			delForm.Set(dom, "")
		}
		delURL := base + "/html/bbsp/wlanmacfilter/del.cgi?RequestFile=html/bbsp/wlanmacfilter/wlanmacfilter.asp"
		if !postHuaweiCGI(ctx, client, delURL, delForm) {
			return false, "Huawei falló al eliminar MAC en del.cgi"
		}
		_, token = fetchHuaweiOntToken(ctx, client, base, filterPath)
	}

	// 3. Add missing desired MACs on every target SSID (MERMA 1 and/or MERMA AC).
	for _, ssidName := range targetSSIDs {
		for mac := range desiredSet {
			if present[strings.ToUpper(ssidName)+"|"+mac] {
				continue
			}
			if token == "" {
				_, token = fetchHuaweiOntToken(ctx, client, base, filterPath)
			}
			addForm := url.Values{
				"x.SSIDName":         {ssidName},
				"x.SourceMACAddress": {mac},
				"x.X_HW_Token":       {token},
			}
			addURL := base + "/html/bbsp/wlanmacfilter/add.cgi?x=InternetGatewayDevice.X_HW_Security.WLANMacFilter&RequestFile=html/bbsp/wlanmacfilter/wlanmacfilter.asp"
			if !postHuaweiCGI(ctx, client, addURL, addForm) {
				return false, fmt.Sprintf("Huawei falló al agregar %s en %s", mac, ssidName)
			}
			_, token = fetchHuaweiOntToken(ctx, client, base, filterPath)
		}
	}

	label := formatTargetSignals(scope, profile.SSID24, profile.SSID5)
	return true, fmt.Sprintf("Filtro MAC aplicado en router Claro Huawei (%s).", label)
}

func postHuaweiCGI(ctx context.Context, client *http.Client, endpoint string, form url.Values) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

func trySagemcomFetch(ctx context.Context, client *http.Client, base string, profile RouterProfile, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
	payload, _ := json.Marshal(map[string]any{
		"user":     creds.Username,
		"password": creds.Password,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/rest/v1/user/login", bytes.NewReader(payload))
	if err != nil {
		return nil, false, err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err.Error()
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, false, fmt.Sprintf("Sagemcom rechazó el login HTTP (%d)", resp.StatusCode)
	}

	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/rest/v1/network/devices", nil)
	if err != nil {
		return nil, false, err.Error()
	}
	resp2, err := client.Do(req2)
	if err != nil {
		return nil, false, err.Error()
	}
	defer resp2.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp2.Body, 256*1024))
	hosts := extractHostsFromTextWithProfile(string(body), profile)
	if len(hosts) == 0 {
		return nil, false, "sin lista legible en /rest/v1/network/devices"
	}
	return hosts, true, "Equipos obtenidos vía Sagemcom REST"
}

func trySagemcomApplyPolicy(ctx context.Context, client *http.Client, base string, profile RouterProfile, creds store.RouterCredentials, mode, scope string, blockedMACs, trustedMACs []string) (bool, string) {
	payload, _ := json.Marshal(map[string]any{
		"user":     creds.Username,
		"password": creds.Password,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/rest/v1/user/login", bytes.NewReader(payload))
	if err != nil {
		return false, err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return false, fmt.Sprintf("Sagemcom rechazó login (%d)", resp.StatusCode)
	}

	apIDs := []string{"1", "2"} // 1=2.4GHz, 2=5GHz AC
	switch store.NormalizeScope(scope) {
	case store.Scope24GHz:
		apIDs = []string{"1"}
	case store.Scope5GHz:
		apIDs = []string{"2"}
	}
	policyMode := "deny"
	list := blockedMACs
	if mode == store.FilterModeWhitelist {
		policyMode = "allow"
		list = trustedMACs
	}

	appliedAny := false
	for _, ap := range apIDs {
		bodyBytes, _ := json.Marshal(map[string]any{
			"enabled": true,
			"mode":    policyMode,
			"macs":    list,
		})
		ep := fmt.Sprintf("%s/rest/v1/wifi/aps/%s/macfilter", base, ap)
		pReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ep, bytes.NewReader(bodyBytes))
		if err != nil {
			continue
		}
		pReq.Header.Set("Content-Type", "application/json")
		pResp, err := client.Do(pReq)
		if err != nil {
			continue
		}
		_ = pResp.Body.Close()
		if pResp.StatusCode >= 200 && pResp.StatusCode < 300 {
			appliedAny = true
		} else {
			return false, fmt.Sprintf("Sagemcom REST devolvió HTTP %d en AP %s", pResp.StatusCode, ap)
		}
	}
	if !appliedAny {
		return false, "Sagemcom no confirmó el filtrado MAC"
	}
	label := formatTargetSignals(scope, profile.SSID24, profile.SSID5)
	return true, fmt.Sprintf("Filtro MAC aplicado en Sagemcom (%s).", label)
}

func tryFormRouterFetch(ctx context.Context, client *http.Client, base string, profile RouterProfile, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
	loginPaths := []string{"/goform/login", "/login.cgi", "/login_cgi", "/cgi-bin/login.cgi"}
	dataPaths := []string{"/wlanClientList.asp", "/attachedDevices.asp", "/router.asp", "/cgi-bin/status.cgi", "/basic_status.asp"}

	form := url.Values{
		"username":      {creds.Username},
		"loginUsername": {creds.Username},
		"password":      {creds.Password},
		"loginPassword": {creds.Password},
	}

	for _, lp := range loginPaths {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+lp, strings.NewReader(form.Encode()))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			continue
		}
		for _, dp := range dataPaths {
			dReq, err := http.NewRequestWithContext(ctx, http.MethodGet, base+dp, nil)
			if err != nil {
				continue
			}
			dResp, err := client.Do(dReq)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(dResp.Body, 256*1024))
			_ = dResp.Body.Close()
			if hosts := extractHostsFromTextWithProfile(string(body), profile); len(hosts) > 0 {
				return hosts, true, fmt.Sprintf("Equipos obtenidos vía %s HTTP", profile.Brand)
			}
		}
	}
	return nil, false, fmt.Sprintf("firmware %s no expuso tabla HTTP estándar", profile.Brand)
}

func tryFormApplyPolicy(ctx context.Context, client *http.Client, base string, profile RouterProfile, creds store.RouterCredentials, mode, scope string, blockedMACs, trustedMACs []string) (bool, string) {
	loginPaths := []string{"/goform/login", "/login.cgi", "/login_cgi", "/cgi-bin/login.cgi"}
	loginForm := url.Values{
		"username":      {creds.Username},
		"loginUsername": {creds.Username},
		"password":      {creds.Password},
		"loginPassword": {creds.Password},
	}
	loggedIn := false
	for _, lp := range loginPaths {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+lp, strings.NewReader(loginForm.Encode()))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 400 {
			loggedIn = true
			break
		}
	}
	if !loggedIn {
		return false, fmt.Sprintf("login HTTP no disponible en %s", profile.Brand)
	}

	activeList := blockedMACs
	policyVal := "deny"
	if mode == store.FilterModeWhitelist {
		activeList = trustedMACs
		policyVal = "allow"
	}

	filterPaths := []string{"/goform/wlanAccess", "/goform/WlanMacFilter"}
	for _, fp := range filterPaths {
		f := url.Values{
			"enabled": {"1"},
			"mode":    {policyVal},
			"scope":   {store.NormalizeScope(scope)},
			"macs":    {strings.Join(activeList, ",")},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+fp, strings.NewReader(f.Encode()))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			label := formatTargetSignals(scope, profile.SSID24, profile.SSID5)
			return true, fmt.Sprintf("Filtro MAC aplicado en %s (%s).", profile.Brand, label)
		}
	}
	return false, fmt.Sprintf("endpoint HTTP MAC filter no soportado en %s (intentando Chrome CDP)", profile.Brand)
}

func extractHostsFromText(text string) []store.ObservedHost {
	return extractHostsFromTextWithProfile(text, RouterProfile{SSID24: "MERMA 1", SSID5: "MERMA AC"})
}

func extractHostsFromTextWithProfile(text string, profile RouterProfile) []store.ObservedHost {
	s24 := profile.SSID24
	if s24 == "" {
		s24 = "MERMA 1"
	}
	s5 := profile.SSID5
	if s5 == "" {
		s5 = "MERMA AC"
	}

	lines := strings.Split(strings.ReplaceAll(text, "},{", "\n"), "\n")
	seen := make(map[string]bool)
	var hosts []store.ObservedHost

	for _, line := range lines {
		macMatches := reMACExtract.FindAllString(line, -1)
		if len(macMatches) == 0 {
			continue
		}
		ipMatches := reIPExtract.FindAllString(line, -1)
		ip := ""
		for _, cand := range ipMatches {
			if strings.HasPrefix(cand, "192.168.") || strings.HasPrefix(cand, "10.") || strings.HasPrefix(cand, "172.") {
				ip = cand
				break
			}
		}
		band, ssid := detectBandFromLine(line, s24, s5)
		for _, rawMAC := range macMatches {
			norm, err := oui.NormalizeMAC(rawMAC)
			if err != nil || seen[norm] {
				continue
			}
			seen[norm] = true
			hosts = append(hosts, store.ObservedHost{
				MAC:      norm,
				IP:       ip,
				WifiBand: band,
				WifiSSID: ssid,
				Source:   "router",
			})
		}
	}
	return hosts
}

func detectBandFromLine(line, ssid24, ssid5 string) (band, ssid string) {
	low := strings.ToLower(line)
	s24Low := strings.ToLower(ssid24)
	s5Low := strings.ToLower(ssid5)
	switch {
	case (s5Low != "" && strings.Contains(low, s5Low)) ||
		strings.Contains(low, "ssid-5") || strings.Contains(low, "ssid5") || strings.Contains(low, "ssid2") ||
		strings.Contains(low, "5ghz") || strings.Contains(low, "5 ghz") || strings.Contains(low, "802.11ac") || strings.Contains(low, "wlan1"):
		return store.Scope5GHz, ssid5
	case (s24Low != "" && strings.Contains(low, s24Low)) ||
		strings.Contains(low, "ssid-1") || strings.Contains(low, "ssid1") ||
		strings.Contains(low, "2.4ghz") || strings.Contains(low, "2.4 ghz") || strings.Contains(low, "wlan0"):
		return store.Scope24GHz, ssid24
	case strings.Contains(low, "ethernet") || strings.Contains(low, "lan1") || strings.Contains(low, "lan2"):
		return "LAN", "Cable LAN"
	default:
		return "", ""
	}
}
