package router

import "github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"

// RouterProfile describes a detected or configured Claro router.
type RouterProfile struct {
	GatewayIP   string `json:"gatewayIp"`
	URL         string `json:"url"`
	Brand       string `json:"brand"` // Huawei, Arris, Technicolor, ZTE, Sagemcom, Kaon, Ubee, Claro
	Model       string `json:"model"`
	SSID24      string `json:"ssid24"`
	SSID5       string `json:"ssid5"`
	Reachable   bool   `json:"reachable"`
	Title       string `json:"title,omitempty"`
	MenuSteps   string `json:"menuSteps"`
	DefaultUser string `json:"defaultUser,omitempty"`
	Notes       string `json:"notes,omitempty"`
}

// AssistedAction gives the user an immediate copy-paste fallback when a
// proprietary Claro firmware blocks automated form updates or credentials are absent.
type AssistedAction struct {
	Required          bool     `json:"required"`
	Reason            string   `json:"reason"`
	RouterURL         string   `json:"routerUrl"`
	Brand             string   `json:"brand"`
	MenuSteps         string   `json:"menuSteps"`
	FilterMode        string   `json:"filterMode"`
	TargetSignals     string   `json:"targetSignals,omitempty"`
	MACs              []string `json:"macs,omitempty"`
	FormattedMACColon string   `json:"formattedMacColon,omitempty"`
	FormattedMACDash  string   `json:"formattedMacDash,omitempty"`
}

// SyncResult describes the outcome of a router read or policy write operation.
type SyncResult struct {
	Applied        bool            `json:"applied"`
	Driver         string          `json:"driver"` // "simulator", "http", "cdp", "assisted"
	Message        string          `json:"message"`
	AppliedBands   []string        `json:"appliedBands,omitempty"`
	TargetSignals  string          `json:"targetSignals,omitempty"`
	AssistedAction *AssistedAction `json:"assistedAction,omitempty"`
	Hosts          []store.ObservedHost
}
