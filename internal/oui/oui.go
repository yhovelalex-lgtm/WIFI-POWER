package oui

import (
	"fmt"
	"strconv"
	"strings"
)

// NormalizeMAC validates and normalizes a MAC address string into uppercase
// colon-separated format (AA:BB:CC:DD:EE:FF). It rejects zero, broadcast, and
// multicast addresses.
func NormalizeMAC(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("dirección MAC vacía")
	}

	var hexOnly strings.Builder
	hexOnly.Grow(12)
	for _, r := range s {
		switch {
		case r == ':' || r == '-' || r == '.' || r == ' ':
			continue
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'):
			hexOnly.WriteRune(r)
		default:
			return "", fmt.Errorf("carácter inválido en dirección MAC: %q", raw)
		}
	}

	h := strings.ToUpper(hexOnly.String())
	if len(h) != 12 {
		return "", fmt.Errorf("longitud inválida de dirección MAC: %q", raw)
	}
	if h == "000000000000" {
		return "", fmt.Errorf("dirección MAC nula no permitida")
	}
	if h == "FFFFFFFFFFFF" {
		return "", fmt.Errorf("dirección MAC de broadcast no permitida")
	}

	firstOctet, err := strconv.ParseUint(h[:2], 16, 8)
	if err != nil {
		return "", fmt.Errorf("octeto inicial inválido en MAC: %w", err)
	}
	if (firstOctet & 0x01) != 0 {
		return "", fmt.Errorf("dirección MAC multicast no permitida: %q", raw)
	}

	return h[0:2] + ":" + h[2:4] + ":" + h[4:6] + ":" + h[6:8] + ":" + h[8:10] + ":" + h[10:12], nil
}

// FormatDash formats a normalized MAC address using dashes (AA-BB-CC-DD-EE-FF),
// which some Arris/Technicolor/Huawei forms prefer.
func FormatDash(mac string) string {
	return strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(mac)), ":", "-")
}

// IsRandomizedMAC reports whether a unicast MAC address has the IEEE 802
// locally-administered bit set (bit 1 of the first octet).
func IsRandomizedMAC(mac string) bool {
	norm, err := NormalizeMAC(mac)
	if err != nil {
		return false
	}
	firstOctet, err := strconv.ParseUint(norm[:2], 16, 8)
	if err != nil {
		return false
	}
	return (firstOctet&0x02) != 0 && (firstOctet&0x01) == 0
}

// LookupVendor returns the likely hardware vendor for a MAC address using the
// bundled offline OUI database.
func LookupVendor(mac string) string {
	norm, err := NormalizeMAC(mac)
	if err != nil {
		return "Desconocido"
	}
	prefix := norm[:8]
	if vendor, ok := ouiDB[prefix]; ok {
		return vendor
	}
	if IsRandomizedMAC(norm) {
		return "Dirección MAC Privada / Aleatoria"
	}
	return "Fabricante desconocido"
}

// SuggestDeviceType infers a friendly category key:
// "router", "pc", "phone", "tv", "console", "iot", or "unknown".
func SuggestDeviceType(vendor, hostname string, isRandomized, isGateway, isHost bool) string {
	if isGateway {
		return "router"
	}
	if isHost {
		return "pc"
	}

	h := strings.ToLower(strings.TrimSpace(hostname))
	v := strings.ToLower(strings.TrimSpace(vendor))

	// Explicit hostname checks first (most accurate for personal devices).
	switch {
	case containsAny(h, "iphone", "ipad", "android", "galaxy", "samsung-sm", "redmi", "poco", "xiaomi", "mi-", "huawei-p", "moto", "pixel", "oneplus", "realme", "oppo", "vivo", "celular", "phone", "tablet"):
		return "phone"
	case containsAny(h, "bravia", "webos", "tizen", "smart-tv", "smarttv", "samsungtv", "lgtv", "roku", "firetv", "fire-tv", "chromecast", "mibx", "mibox", "appletv", "androidtv", "hisense", "tcl-tv"):
		return "tv"
	case containsAny(h, "playstation", "ps5", "ps4", "ps3", "xbox", "nintendo", "switch"):
		return "console"
	case containsAny(h, "desktop-", "laptop-", "win-", "workstation", "macbook", "imac", "pc-", "ubuntu", "debian", "fedora", "notebook"):
		return "pc"
	case containsAny(h, "esp_", "esp-", "tuya", "smartplug", "alexa", "echo", "nest", "tapo", "yeelight", "sonoff", "camara", "cam-", "wyze", "printer", "epson", "hp-"):
		return "iot"
	case containsAny(h, "router", "gateway", "ont", "hg8245", "dg8245", "f670", "arris", "sagemcom", "repeater", "mesh", "deco"):
		return "router"
	}

	// Vendor-based inference.
	switch {
	case containsAny(v, "arris", "technicolor", "sagemcom", "kaon", "ubee", "tp-link", "mercusys", "d-link", "netgear", "mikrotik", "ubiquiti", "zte"):
		return "router"
	case containsAny(v, "nintendo", "playstation", "sony interactive"):
		return "console"
	case containsAny(v, "roku", "hisense", "tcl", "lg electronics", "sony"):
		return "tv"
	case containsAny(v, "espressif", "tuya", "amazon"):
		return "iot"
	case containsAny(v, "apple", "samsung", "xiaomi", "motorola", "huawei", "honor", "oppo", "realme", "vivo", "google", "oneplus"):
		return "phone"
	case containsAny(v, "intel", "realtek", "dell", "hewlett packard", "hp", "lenovo", "asustek", "acer", "microsoft"):
		return "pc"
	}

	if isRandomized {
		return "phone"
	}
	return "unknown"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// ouiDB holds 300+ curated IEEE OUI prefixes (AA:BB:CC) covering consumer
// electronics and Claro Perú ISP router hardware.
var ouiDB = map[string]string{
	// Claro Perú / ISP Routers & Modems (Huawei, Arris, Technicolor, Sagemcom, ZTE, Kaon, Ubee)
	"00:18:82": "Huawei",
	"00:25:9E": "Huawei",
	"00:46:4B": "Huawei",
	"00:E0:FC": "Huawei",
	"04:BD:70": "Huawei",
	"04:F9:38": "Huawei",
	"08:19:A6": "Huawei",
	"0C:96:BF": "Huawei",
	"10:1B:54": "Huawei",
	"14:B9:68": "Huawei",
	"18:CF:24": "Huawei",
	"1C:1D:67": "Huawei",
	"20:F3:A3": "Huawei",
	"24:DF:6A": "Huawei",
	"28:31:52": "Huawei",
	"2C:AB:00": "Huawei",
	"30:D1:7E": "Huawei",
	"34:6B:D3": "Huawei",
	"38:F8:89": "Huawei",
	"3C:FA:43": "Huawei",
	"40:4D:8E": "Huawei",
	"48:46:FB": "Huawei",
	"4C:1F:CC": "Huawei",
	"50:A7:2B": "Huawei",
	"54:A5:1B": "Huawei",
	"58:2A:F7": "Huawei",
	"60:DE:44": "Huawei",
	"64:3E:8C": "Huawei",
	"68:A0:F6": "Huawei",
	"70:72:3C": "Huawei",
	"74:A0:63": "Huawei",
	"78:D7:52": "Huawei",
	"80:B6:86": "Huawei",
	"84:A8:E4": "Huawei",
	"88:53:D4": "Huawei",
	"90:17:AC": "Huawei",
	"94:04:9C": "Huawei",
	"9C:28:EF": "Huawei",
	"A4:99:47": "Huawei",
	"AC:85:3D": "Huawei",
	"B0:5B:67": "Huawei",
	"C0:70:09": "Huawei",
	"CC:A2:23": "Huawei",
	"D4:6A:A8": "Huawei",
	"DC:D2:FC": "Huawei",
	"E0:19:1D": "Huawei",
	"E4:68:A3": "Huawei",
	"F4:55:9C": "Huawei",
	"F8:4A:BF": "Huawei",
	"FC:48:EF": "Huawei",
	"00:15:A2": "Arris Group",
	"00:1D:CE": "Arris Group",
	"00:1D:D1": "Arris Group",
	"00:1D:D2": "Arris Group",
	"00:1D:D3": "Arris Group",
	"00:1D:D4": "Arris Group",
	"00:1D:D5": "Arris Group",
	"10:5F:49": "Arris Group",
	"14:AB:F0": "Arris Group",
	"20:3D:66": "Arris Group",
	"30:60:23": "Arris Group",
	"34:BD:FA": "Arris Group",
	"40:70:09": "Arris Group",
	"5C:57:1A": "Arris Group",
	"68:B6:FC": "Arris Group",
	"70:58:A4": "Arris Group",
	"74:37:3B": "Arris Group",
	"84:8D:C7": "Arris Group",
	"94:3F:D2": "Arris Group",
	"9C:1E:95": "Arris Group",
	"A8:4E:3F": "Arris Group",
	"B4:2A:0E": "Arris Group",
	"C0:05:C2": "Arris Group",
	"D8:38:0D": "Arris Group",
	"E4:48:C7": "Arris Group",
	"F8:1D:0F": "Arris Group",
	"00:1F:C4": "Technicolor",
	"00:24:D1": "Technicolor",
	"10:13:31": "Technicolor",
	"14:18:C3": "Technicolor",
	"28:BE:9B": "Technicolor",
	"30:91:8F": "Technicolor",
	"3C:A7:AE": "Technicolor",
	"4C:1B:86": "Technicolor",
	"58:98:35": "Technicolor",
	"68:1A:B2": "Technicolor",
	"7C:B7:33": "Technicolor",
	"80:C6:AB": "Technicolor",
	"9C:97:26": "Technicolor",
	"A4:B1:E9": "Technicolor",
	"C4:EA:1D": "Technicolor",
	"D0:7F:A0": "Technicolor",
	"E0:B9:E5": "Technicolor",
	"F4:6B:EF": "Technicolor",
	"00:1A:2B": "Sagemcom",
	"08:9B:F1": "Sagemcom",
	"18:62:2C": "Sagemcom",
	"24:95:04": "Sagemcom",
	"34:8A:AE": "Sagemcom",
	"44:D4:37": "Sagemcom",
	"5C:DC:96": "Sagemcom",
	"68:A3:78": "Sagemcom",
	"7C:03:4C": "Sagemcom",
	"84:A1:D1": "Sagemcom",
	"94:4A:0C": "Sagemcom",
	"B8:26:6C": "Sagemcom",
	"C4:A3:66": "Sagemcom",
	"D4:61:FE": "Sagemcom",
	"E8:BE:81": "Sagemcom",
	"F8:2C:18": "Sagemcom",
	"00:15:EB": "ZTE",
	"00:1E:73": "ZTE",
	"00:22:93": "ZTE",
	"00:25:12": "ZTE",
	"00:26:ED": "ZTE",
	"14:60:80": "ZTE",
	"20:89:86": "ZTE",
	"2C:95:7F": "ZTE",
	"34:4B:50": "ZTE",
	"38:94:ED": "ZTE",
	"48:28:2F": "ZTE",
	"54:22:F8": "ZTE",
	"64:13:6C": "ZTE",
	"70:9F:2D": "ZTE",
	"74:A7:8E": "ZTE",
	"84:74:2A": "ZTE",
	"98:F5:37": "ZTE",
	"A4:7E:39": "ZTE",
	"B0:75:D5": "ZTE",
	"C8:7B:5B": "ZTE",
	"D4:37:D7": "ZTE",
	"E4:7E:66": "ZTE",
	"F4:6D:E2": "ZTE",
	"00:26:66": "Kaonmedia",
	"24:F5:AA": "Kaonmedia",
	"44:37:E6": "Kaonmedia",
	"70:66:55": "Kaonmedia",
	"98:25:4A": "Kaonmedia",
	"00:1D:20": "Ubee Interactive",
	"28:53:4E": "Ubee Interactive",
	"40:4A:03": "Ubee Interactive",
	"64:7C:34": "Ubee Interactive",
	"90:5C:44": "Ubee Interactive",
	"DC:BF:E9": "Ubee Interactive",

	// Consumer Routers / Mesh / Repeaters
	"00:27:19": "TP-Link",
	"14:CC:20": "TP-Link",
	"18:D6:C7": "TP-Link",
	"30:DE:4B": "TP-Link",
	"50:C7:BF": "TP-Link",
	"60:32:B1": "TP-Link",
	"68:FF:7B": "TP-Link",
	"74:DA:88": "TP-Link",
	"84:16:F9": "TP-Link",
	"98:DA:C4": "TP-Link",
	"B0:4E:26": "TP-Link",
	"C0:25:E9": "TP-Link",
	"D8:07:B6": "TP-Link",
	"E4:F4:C6": "TP-Link",
	"F4:F2:6D": "TP-Link",
	"00:EB:D8": "Mercusys",
	"38:6B:1C": "Mercusys",
	"9C:A2:F4": "Mercusys",
	"00:1B:11": "D-Link",
	"1C:7E:E5": "D-Link",
	"28:10:7B": "D-Link",
	"90:94:E4": "D-Link",
	"00:1F:33": "Netgear",
	"20:E5:2A": "Netgear",
	"6C:B0:CE": "Netgear",
	"A4:2B:8C": "Netgear",
	"00:0C:42": "MikroTik",
	"4C:5E:0C": "MikroTik",
	"B8:69:F4": "MikroTik",
	"04:18:D6": "Ubiquiti",
	"24:A4:3C": "Ubiquiti",
	"78:8A:20": "Ubiquiti",
	"FC:EC:DA": "Ubiquiti",

	// Apple (iPhone, iPad, Mac, Apple TV)
	"00:03:93": "Apple",
	"00:1B:63": "Apple",
	"00:25:00": "Apple",
	"04:0C:CE": "Apple",
	"0C:4D:E9": "Apple",
	"10:DD:B1": "Apple",
	"14:7D:DA": "Apple",
	"1C:36:BB": "Apple",
	"24:A0:74": "Apple",
	"28:CF:E9": "Apple",
	"34:36:3B": "Apple",
	"3C:06:30": "Apple",
	"40:B3:95": "Apple",
	"48:D7:05": "Apple",
	"54:26:96": "Apple",
	"5C:95:AE": "Apple",
	"64:76:BA": "Apple",
	"6C:40:08": "Apple",
	"70:DE:E2": "Apple",
	"78:7B:8A": "Apple",
	"80:E6:50": "Apple",
	"88:66:5A": "Apple",
	"90:72:40": "Apple",
	"9C:20:7B": "Apple",
	"A4:83:E7": "Apple",
	"AC:BC:32": "Apple",
	"B4:F0:AB": "Apple",
	"BC:52:B7": "Apple",
	"C8:2A:14": "Apple",
	"D0:03:4B": "Apple",
	"DC:A9:04": "Apple",
	"E0:AC:CB": "Apple",
	"F0:18:98": "Apple",
	"F4:5C:89": "Apple",
	"FC:25:3F": "Apple",

	// Samsung (Phones, Tablets, Smart TVs)
	"00:12:FB": "Samsung",
	"00:15:99": "Samsung",
	"00:1A:8A": "Samsung",
	"00:24:54": "Samsung",
	"08:D4:2B": "Samsung",
	"10:1D:C0": "Samsung",
	"14:49:E0": "Samsung",
	"18:3A:2D": "Samsung",
	"20:D3:90": "Samsung",
	"24:4B:03": "Samsung",
	"28:98:7B": "Samsung",
	"30:CD:A7": "Samsung",
	"38:01:95": "Samsung",
	"40:0E:85": "Samsung",
	"48:44:F7": "Samsung",
	"50:01:BB": "Samsung",
	"54:88:0E": "Samsung",
	"5C:0A:5B": "Samsung",
	"64:B8:53": "Samsung",
	"68:27:37": "Samsung",
	"70:F9:27": "Samsung",
	"78:47:1D": "Samsung",
	"80:18:A7": "Samsung",
	"88:32:9B": "Samsung",
	"90:18:7C": "Samsung",
	"98:52:B1": "Samsung",
	"A0:82:1F": "Samsung",
	"AC:5F:3E": "Samsung",
	"B4:3A:28": "Samsung",
	"BC:14:85": "Samsung",
	"C4:57:6E": "Samsung",
	"CC:07:AB": "Samsung",
	"D0:22:BE": "Samsung",
	"D8:90:E8": "Samsung",
	"E4:7C:F9": "Samsung",
	"EC:1F:72": "Samsung",
	"F4:42:8F": "Samsung",
	"FC:A1:3E": "Samsung",

	// Xiaomi / Redmi / POCO
	"00:9E:C8": "Xiaomi",
	"04:CF:8C": "Xiaomi",
	"0C:1D:AF": "Xiaomi",
	"10:2A:B3": "Xiaomi",
	"14:F6:5A": "Xiaomi",
	"18:59:36": "Xiaomi",
	"20:82:C0": "Xiaomi",
	"28:6C:07": "Xiaomi",
	"28:E3:1F": "Xiaomi",
	"34:80:B3": "Xiaomi",
	"34:CE:00": "Xiaomi",
	"38:A4:ED": "Xiaomi",
	"44:23:7C": "Xiaomi",
	"50:64:2B": "Xiaomi",
	"50:8F:4C": "Xiaomi",
	"58:44:98": "Xiaomi",
	"64:09:80": "Xiaomi",
	"64:B4:73": "Xiaomi",
	"68:DF:DD": "Xiaomi",
	"74:23:44": "Xiaomi",
	"78:02:F8": "Xiaomi",
	"7C:1D:D9": "Xiaomi",
	"80:AD:16": "Xiaomi",
	"8C:BE:BE": "Xiaomi",
	"98:FA:E3": "Xiaomi",
	"9C:99:A0": "Xiaomi",
	"A4:50:46": "Xiaomi",
	"AC:C1:EE": "Xiaomi",
	"B0:E2:35": "Xiaomi",
	"C4:0B:CB": "Xiaomi",
	"D4:97:0B": "Xiaomi",
	"DC:41:A9": "Xiaomi",
	"E4:AA:EC": "Xiaomi",
	"EC:41:18": "Xiaomi",
	"F0:B4:29": "Xiaomi",
	"F4:8B:32": "Xiaomi",
	"F8:A4:5F": "Xiaomi",
	"FC:64:BA": "Xiaomi",

	// Motorola / Lenovo / Honor / OPPO / Realme / Vivo / OnePlus / Google
	"00:08:0E": "Motorola",
	"04:1B:6D": "Motorola",
	"14:1A:A3": "Motorola",
	"20:54:76": "Motorola",
	"34:BB:26": "Motorola",
	"40:78:6A": "Motorola",
	"60:BE:B5": "Motorola",
	"84:10:0D": "Motorola",
	"98:22:EF": "Motorola",
	"B0:C4:E7": "Motorola",
	"CC:C3:EA": "Motorola",
	"E4:90:7E": "Motorola",
	"F4:F5:24": "Motorola",
	"00:21:CC": "Lenovo",
	"28:D2:44": "Lenovo",
	"50:3E:AA": "Lenovo",
	"74:E5:F9": "Lenovo",
	"C8:5B:76": "Lenovo",
	"1C:48:CE": "Honor",
	"5C:C3:07": "Honor",
	"84:9F:B5": "Honor",
	"18:01:F1": "OPPO / Realme",
	"2C:59:8A": "OPPO / Realme",
	"54:A6:5C": "OPPO / Realme",
	"70:4F:57": "OPPO / Realme",
	"94:D9:B3": "OPPO / Realme",
	"AC:88:FD": "OPPO / Realme",
	"E8:65:D4": "OPPO / Realme",
	"18:67:B0": "Vivo",
	"44:01:BB": "Vivo",
	"78:52:62": "Vivo",
	"B0:41:1D": "Vivo",
	"C8:02:8F": "Vivo",
	"64:A2:F9": "OnePlus",
	"94:65:2D": "OnePlus",
	"C0:EE:FB": "OnePlus",
	"00:1A:11": "Google",
	"3C:5A:B4": "Google",
	"54:60:09": "Google",
	"A4:77:33": "Google",
	"F4:F5:D8": "Google",
	"F8:8F:CA": "Google",

	// TVs, Consoles & Streaming
	"00:1E:75": "LG Electronics",
	"00:1F:6B": "LG Electronics",
	"10:68:3F": "LG Electronics",
	"20:3D:BD": "LG Electronics",
	"34:4D:F7": "LG Electronics",
	"58:A2:B5": "LG Electronics",
	"64:99:5D": "LG Electronics",
	"78:5D:C8": "LG Electronics",
	"A8:23:FE": "LG Electronics",
	"C4:36:6C": "LG Electronics",
	"00:13:A9": "Sony",
	"00:1D:BA": "Sony",
	"00:24:BE": "Sony",
	"18:00:2D": "Sony",
	"30:F9:ED": "Sony",
	"70:9E:29": "Sony Interactive (PlayStation)",
	"A8:E3:EE": "Sony Interactive (PlayStation)",
	"BC:60:A7": "Sony Interactive (PlayStation)",
	"F8:46:1C": "Sony Interactive (PlayStation)",
	"00:09:BF": "Nintendo",
	"00:17:AB": "Nintendo",
	"00:22:4C": "Nintendo",
	"34:AF:2C": "Nintendo",
	"58:BD:A3": "Nintendo",
	"7C:BB:8A": "Nintendo",
	"98:B6:E9": "Nintendo",
	"DC:68:EB": "Nintendo",
	"00:15:5D": "Microsoft",
	"00:50:F2": "Microsoft",
	"28:18:78": "Microsoft",
	"50:1A:C5": "Microsoft",
	"7C:1E:52": "Microsoft",
	"B8:31:B5": "Microsoft",
	"00:0D:4B": "Roku",
	"10:59:32": "Roku",
	"B0:A7:37": "Roku",
	"C8:3A:6B": "Roku",
	"D8:31:34": "Roku",
	"00:12:47": "Hisense",
	"24:E8:53": "Hisense",
	"84:7A:B6": "Hisense",
	"18:7F:88": "TCL",
	"5C:8D:4E": "TCL",
	"98:35:ED": "TCL",
	"00:FC:8B": "Amazon",
	"18:74:2E": "Amazon",
	"34:D2:70": "Amazon",
	"44:65:0D": "Amazon",
	"68:54:FD": "Amazon",
	"74:C2:46": "Amazon",
	"A0:02:DC": "Amazon",
	"FC:65:DE": "Amazon",

	// PCs, Laptops & Wi-Fi Chipsets
	"00:1B:21": "Intel",
	"00:21:6A": "Intel",
	"0C:D2:92": "Intel",
	"18:5E:0F": "Intel",
	"24:77:03": "Intel",
	"34:13:E8": "Intel",
	"40:B0:34": "Intel",
	"5C:51:4F": "Intel",
	"68:05:CA": "Intel",
	"7C:7A:91": "Intel",
	"8C:8D:28": "Intel",
	"A0:A8:CD": "Intel",
	"B4:6D:83": "Intel",
	"D4:3D:7E": "Intel",
	"E4:B3:18": "Intel",
	"F4:8C:50": "Intel",
	"00:E0:4C": "Realtek",
	"10:FE:ED": "Realtek",
	"54:E1:AD": "Realtek",
	"74:DA:38": "Realtek",
	"80:3F:5D": "Realtek",
	"98:DE:D0": "Realtek",
	"B0:6E:BF": "Realtek",
	"C8:3A:35": "Realtek",
	"E0:D5:5E": "Realtek",
	"00:0C:E7": "MediaTek",
	"18:F2:2C": "MediaTek",
	"7C:D1:C3": "MediaTek",
	"00:03:7F": "Qualcomm Atheros",
	"1C:65:9D": "Qualcomm Atheros",
	"9C:D2:1E": "Qualcomm Atheros",
	"00:14:22": "Dell",
	"14:FE:B5": "Dell",
	"24:B6:FD": "Dell",
	"54:BF:64": "Dell",
	"98:90:96": "Dell",
	"D4:BE:D9": "Dell",
	"00:1B:78": "Hewlett Packard",
	"10:60:4B": "Hewlett Packard",
	"2C:27:D7": "Hewlett Packard",
	"3C:D9:2B": "Hewlett Packard",
	"64:51:06": "Hewlett Packard",
	"98:E7:F4": "Hewlett Packard",
	"04:D4:C4": "ASUSTeK",
	"10:C3:7B": "ASUSTeK",
	"2C:FD:A1": "ASUSTeK",
	"40:B0:76": "ASUSTeK",
	"70:8B:CD": "ASUSTeK",
	"B0:6E:B9": "ASUSTeK",
	"00:1F:16": "Acer",
	"20:6A:8A": "Acer",
	"64:00:6A": "Acer",
	"98:29:A6": "Acer",

	// IoT / Smart Home
	"18:FE:34": "Espressif (IoT)",
	"24:0A:C4": "Espressif (IoT)",
	"30:AE:A4": "Espressif (IoT)",
	"3C:71:BF": "Espressif (IoT)",
	"40:F5:20": "Espressif (IoT)",
	"5C:CF:7F": "Espressif (IoT)",
	"84:CC:A8": "Espressif (IoT)",
	"A4:CF:12": "Espressif (IoT)",
	"C4:4F:33": "Espressif (IoT)",
	"DC:4F:22": "Espressif (IoT)",
	"10:D5:61": "Tuya Smart",
	"50:8A:06": "Tuya Smart",
	"68:57:2D": "Tuya Smart",
	"70:89:76": "Tuya Smart",
	"D8:1F:12": "Tuya Smart",
}
