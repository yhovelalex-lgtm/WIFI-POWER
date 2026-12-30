package router

import (
	"bytes"
	"context"
	"crypto/tls"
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
	reMACExtract = regexp.MustCompile(`(?i)\b([0-9a-f]{2}(?:[:-][0-9a-f]{2}){5})\b`)
	reIPExtract  = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})\b`)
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

// TryHTTPFetchClients attempts Tier 1 lightweight HTTP login and client-table
// scraping for Sagemcom REST, Arris/Technicolor forms, and Huawei token endpoints.
func TryHTTPFetchClients(ctx context.Context, profile RouterProfile, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
	if creds.Username == "" && creds.Password == "" {
		return nil, false, "sin credenciales de router"
	}
	client := newRouterHTTPClient(profile.GatewayIP, 4*time.Second)
	base := strings.TrimRight(profile.URL, "/")

	switch profile.Brand {
	case "Sagemcom":
		return trySagemcomFetch(ctx, client, base, creds)
	case "Arris", "Technicolor":
		return tryFormRouterFetch(ctx, client, base, profile.Brand, creds)
	case "Huawei":
		return tryHuaweiProbe(ctx, client, base, creds)
	default:
		return tryFormRouterFetch(ctx, client, base, profile.Brand, creds)
	}
}

func trySagemcomFetch(ctx context.Context, client *http.Client, base string, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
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
	hosts := extractHostsFromText(string(body))
	if len(hosts) == 0 {
		return nil, false, "sin lista legible en /rest/v1/network/devices"
	}
	return hosts, true, "Equipos obtenidos vía Sagemcom REST"
}

func tryHuaweiProbe(ctx context.Context, client *http.Client, base string, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/asp/GetRandCount.asp", nil)
	if err != nil {
		return nil, false, err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, err.Error()
	}
	tokenBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	_ = resp.Body.Close()
	token := strings.TrimSpace(strings.TrimPrefix(string(tokenBytes), "\xef\xbb\xbf"))
	if token == "" || resp.StatusCode >= 400 {
		return nil, false, "Huawei requiere automatización Chrome CDP (firmware protegido)"
	}

	// Standard Huawei ONT POST login attempt (older firmwares accept base64 or plaintext Password + token).
	form := url.Values{
		"UserName":  {creds.Username},
		"PassWord":  {creds.Password},
		"x.X_HW_Token": {token},
	}
	lReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/login.cgi", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, false, err.Error()
	}
	lReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lResp, err := client.Do(lReq)
	if err != nil {
		return nil, false, err.Error()
	}
	_ = lResp.Body.Close()

	// Try reading known Huawei user device list endpoint.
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
		hosts := extractHostsFromText(string(data))
		if len(hosts) > 0 {
			return hosts, true, "Equipos sincronizados vía Huawei HTTP"
		}
	}
	return nil, false, "Huawei requiere sesión de navegador (usando respaldo CDP/asistido)"
}

func tryFormRouterFetch(ctx context.Context, client *http.Client, base, brand string, creds store.RouterCredentials) ([]store.ObservedHost, bool, string) {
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
			if hosts := extractHostsFromText(string(body)); len(hosts) > 0 {
				return hosts, true, fmt.Sprintf("Equipos obtenidos vía %s HTTP", brand)
			}
		}
	}
	return nil, false, fmt.Sprintf("firmware %s no expuso tabla HTTP estándar", brand)
}

func extractHostsFromText(text string) []store.ObservedHost {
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
		for _, rawMAC := range macMatches {
			norm, err := oui.NormalizeMAC(rawMAC)
			if err != nil || seen[norm] {
				continue
			}
			seen[norm] = true
			hosts = append(hosts, store.ObservedHost{
				MAC:    norm,
				IP:     ip,
				Source: "router",
			})
		}
	}
	return hosts
}
