package router

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var reHTMLTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// DetectClaroRouter probes http://<gatewayIP> and https://<gatewayIP> and
// fingerprints common Claro Perú router brands.
func DetectClaroRouter(ctx context.Context, gatewayIP string) RouterProfile {
	gw := strings.TrimSpace(gatewayIP)
	if gw == "" {
		gw = "192.168.1.1"
	}

	profile := RouterProfile{
		GatewayIP:   gw,
		URL:         "http://" + gw,
		Brand:       "Claro",
		Model:       "Router genérico Claro",
		SSID24:      "MERMA 1",
		SSID5:       "MERMA AC",
		MenuSteps:   "Inalámbrico / Wi-Fi → Seguridad o Control de Acceso → Filtrado MAC (aplicar en 2.4 GHz MERMA 1 y 5 GHz MERMA AC).",
		DefaultUser: "admin",
	}

	// Only skip TLS verification for private LAN gateway IPs.
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: isPrivateIP(gw), //nolint:gosec // local router self-signed cert
		},
		DialContext: (&net.Dialer{Timeout: 1200 * time.Millisecond}).DialContext,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   2200 * time.Millisecond,
	}

	for _, scheme := range []string{"http", "https"} {
		urlStr := fmt.Sprintf("%s://%s/", scheme, gw)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 48*1024))
		_ = resp.Body.Close()

		headers := flattenHeaders(resp.Header)
		detected := FingerprintRouterHTML(gw, urlStr, resp.StatusCode, headers, string(bodyBytes))
		detected.Reachable = true
		return detected
	}

	return profile
}

// FingerprintRouterHTML classifies a Claro router brand/model using headers, title,
// and HTML body markers. Exported for thorough unit testing.
func FingerprintRouterHTML(gatewayIP, urlStr string, _ int, headers, body string) RouterProfile {
	title := extractTitle(body)
	corpus := strings.ToLower(headers + "\n" + title + "\n" + body)

	p := RouterProfile{
		GatewayIP:   gatewayIP,
		URL:         urlStr,
		Title:       title,
		Brand:       "Claro",
		Model:       "Router Claro (" + gatewayIP + ")",
		SSID24:      "MERMA 1",
		SSID5:       "MERMA AC",
		MenuSteps:   "Wi-Fi / Inalámbrico → Seguridad → Filtrado MAC (aplicar en 2.4 GHz MERMA 1 y 5 GHz MERMA AC).",
		DefaultUser: "admin",
	}

	switch {
	case strings.Contains(corpus, "hwont") || strings.Contains(corpus, "getrandcount.asp") || strings.Contains(corpus, "huawei") || strings.Contains(corpus, "frame.asp") || strings.Contains(corpus, "hg8245") || strings.Contains(corpus, "dg8245") || strings.Contains(corpus, "eg8145"):
		p.Brand = "Huawei"
		p.Model = matchModel(corpus, []string{"hg8245q2", "hg8245w5", "dg8245w2", "eg8145v5", "hg8245h", "hg8145v5"}, "ONT Huawei (Fibra Claro)")
		p.MenuSteps = "Avanzado → Seguridad (o WLAN) → Filtro MAC Wi-Fi → Selecciona Lista Negra (bloquear) o Lista Blanca (Modo Fortaleza)."
		p.DefaultUser = "root / telecomadmin / admin"
	case strings.Contains(corpus, "arris") || strings.Contains(corpus, "touchstone") || strings.Contains(corpus, "login_cgi") || strings.Contains(corpus, "tg2482") || strings.Contains(corpus, "tg2492"):
		p.Brand = "Arris"
		p.Model = matchModel(corpus, []string{"tg2482", "tg2492", "tg862", "tg1652"}, "Arris Touchstone (Claro HFC)")
		p.MenuSteps = "Inalámbrico (Wireless) → Control de Acceso (Access Control / MAC Filtering) → Agrega las MAC."
		p.DefaultUser = "admin"
	case strings.Contains(corpus, "technicolor") || strings.Contains(corpus, "docsis-system") || strings.Contains(corpus, "goform/login") || strings.Contains(corpus, "cga2121") || strings.Contains(corpus, "tc7110"):
		p.Brand = "Technicolor"
		p.Model = matchModel(corpus, []string{"cga2121", "cga4233", "tc7110", "tc7200", "dpc3928"}, "Technicolor (Claro)")
		p.MenuSteps = "Wireless → Access Control (Control de Acceso MAC) → Selecciona Restrict/Allow y pega la MAC."
		p.DefaultUser = "admin"
	case strings.Contains(corpus, "zte") || strings.Contains(corpus, "zxhn") || strings.Contains(corpus, "login_module") || strings.Contains(corpus, "f670l") || strings.Contains(corpus, "f6600"):
		p.Brand = "ZTE"
		p.Model = matchModel(corpus, []string{"zxhn f670l", "zxhn f680", "zxhn f6600p", "f670l", "f680"}, "ZTE ZXHN (Fibra Claro)")
		p.MenuSteps = "Red Local (Local Network) → WLAN → Control de Acceso (MAC Filter) → Elige Modo Lista Negra o Lista Blanca."
		p.DefaultUser = "admin / user"
	case strings.Contains(corpus, "sagemcom") || strings.Contains(corpus, "/rest/v1/") || strings.Contains(corpus, "gui/#/login") || strings.Contains(corpus, "f@st"):
		p.Brand = "Sagemcom"
		p.Model = matchModel(corpus, []string{"f@st 5655", "f@st 5670", "fast 5655", "fast 3890"}, "Sagemcom F@st (Claro)")
		p.MenuSteps = "Wi-Fi → Filtrado de direcciones MAC → Activa filtrado y agrega las direcciones."
		p.DefaultUser = "admin"
	case strings.Contains(corpus, "kaon") || strings.Contains(corpus, "cg3000") || strings.Contains(corpus, "pg2449"):
		p.Brand = "Kaon"
		p.Model = matchModel(corpus, []string{"cg3000", "pg2449"}, "Kaon (Claro)")
		p.MenuSteps = "Wi-Fi → Seguridad / Filtrado MAC → Bloquear o permitir dispositivos."
		p.DefaultUser = "admin"
	case strings.Contains(corpus, "ubee") || strings.Contains(corpus, "dvw32cb"):
		p.Brand = "Ubee"
		p.Model = matchModel(corpus, []string{"dvw32cb", "ddw36c"}, "Ubee (Claro HFC)")
		p.MenuSteps = "Wireless → Access Control → MAC Filtering."
		p.DefaultUser = "admin"
	}

	return p
}

func matchModel(corpus string, models []string, fallback string) string {
	for _, m := range models {
		if strings.Contains(corpus, m) {
			return strings.ToUpper(m)
		}
	}
	return fallback
}

func extractTitle(html string) string {
	m := reHTMLTitle.FindStringSubmatch(html)
	if len(m) != 2 {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(m[1], "\n", " "), "\r", " "))
}

func flattenHeaders(h http.Header) string {
	var b strings.Builder
	for k, vals := range h {
		b.WriteString(k)
		b.WriteString(": ")
		b.WriteString(strings.Join(vals, " "))
		b.WriteByte('\n')
	}
	return b.String()
}

func isPrivateIP(host string) bool {
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return ip.IsLoopback()
	}
	return (ip4[0] == 192 && ip4[1] == 168) ||
		ip4[0] == 10 ||
		(ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31) ||
		ip4.IsLoopback()
}
