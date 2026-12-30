package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/netscan"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/router"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/server"
	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/store"
)

//go:embed all:docs
var embeddedDocs embed.FS

func main() {
	portFlag := flag.Int("port", 8787, "Puerto HTTP local para la ventana de Chrome")
	demoFlag := flag.Bool("demo", false, "Iniciar en Modo Simulador Claro Huawei HG8245Q2")
	noBrowser := flag.Bool("no-browser", false, "No abrir Google Chrome automáticamente")
	flag.Parse()

	preferredPort := *portFlag
	if preferredPort <= 0 || preferredPort > 65535 {
		preferredPort = 8787
	}

	// Single-instance check: if WIFI-POWER is already running on preferredPort, just reopen Chrome.
	if isExistingWifiPower(preferredPort) {
		url := fmt.Sprintf("http://127.0.0.1:%d", preferredPort)
		fmt.Printf("\n[WIFI-POWER] Ya hay una instancia activa en %s\n", url)
		if !*noBrowser {
			openInChrome(url)
		}
		return
	}

	listener, activePort, err := listenAvailablePort(preferredPort, preferredPort+8)
	if err != nil {
		log.Fatalf("No se pudo abrir ningún puerto local (%d-%d): %v", preferredPort, preferredPort+8, err)
	}
	defer listener.Close()

	dataDir := resolvePortableDataDir()
	vaultPath := filepath.Join(dataDir, "wifi-power-vault.json")
	stateName := "wifi-power-data.json"
	if *demoFlag {
		stateName = "wifi-power-demo-data.json"
	}
	statePath := filepath.Join(dataDir, stateName)

	vault, err := store.OpenVault(vaultPath)
	if err != nil {
		log.Fatalf("Error abriendo bóveda cifrada: %v", err)
	}
	state, err := store.OpenState(statePath)
	if err != nil {
		log.Fatalf("Error abriendo base local: %v", err)
	}

	netInfo, netErr := netscan.DetectNetworkInfo()
	if netErr != nil {
		fmt.Printf("[Aviso] No se detectó red LAN activa: %v\n", netErr)
		netInfo = netscan.NetworkInfo{
			InterfaceName: "Local",
			HostIP:        "127.0.0.1",
			GatewayIP:     "192.168.100.1",
			SubnetCIDR:    "192.168.100.0/24",
		}
	}

	routerMgr := router.NewManager(*demoFlag)

	webFS, err := fs.Sub(embeddedDocs, "docs")
	if err != nil {
		log.Fatalf("Error cargando interfaz embebida: %v", err)
	}

	srv := server.NewServer(server.Config{
		Vault:     vault,
		State:     state,
		RouterMgr: routerMgr,
		StaticFS:  webFS,
		Port:      activePort,
		NetInfo:   netInfo,
	})

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	localURL := fmt.Sprintf("http://127.0.0.1:%d", activePort)
	lanURL := fmt.Sprintf("http://%s:%d", netInfo.HostIP, activePort)

	fmt.Println("===============================================================")
	fmt.Println("   WIFI-POWER v" + server.AppVersion + "  —  Control Wi-Fi para Routers Claro")
	fmt.Println("===============================================================")
	if *demoFlag {
		fmt.Println("  Modo activo:    SIMULADOR (Claro Huawei HG8245Q2)")
	} else {
		fmt.Printf("  Router Claro:   http://%s\n", netInfo.GatewayIP)
	}
	fmt.Printf("  Panel en PC:    %s\n", localURL)
	fmt.Printf("  Panel Celular:  %s (usa el QR en la web)\n", lanURL)
	fmt.Printf("  Datos cifrados: %s\n", dataDir)
	fmt.Println("---------------------------------------------------------------")
	fmt.Println("  Mantén esta ventana abierta mientras uses WIFI-POWER.")
	fmt.Println("  Ciérrala (o presiona Ctrl+C) cuando termines.")
	fmt.Println("===============================================================")

	if !*noBrowser {
		go func() {
			time.Sleep(350 * time.Millisecond)
			openInChrome(localURL)
		}()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.Serve(listener); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case <-stop:
		fmt.Println("\n[WIFI-POWER] Cerrando servidor de forma segura...")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	case serveErr := <-errCh:
		log.Fatalf("Error del servidor HTTP: %v", serveErr)
	}
}

func isExistingWifiPower(port int) bool {
	client := &http.Client{Timeout: 600 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/health", port))
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var body struct {
		OK  bool   `json:"ok"`
		App string `json:"app"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return false
	}
	return body.OK && body.App == "wifi-power"
}

func listenAvailablePort(startPort, endPort int) (net.Listener, int, error) {
	var lastErr error
	for p := startPort; p <= endPort; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", p))
		if err == nil {
			return ln, p, nil
		}
		lastErr = err
	}
	return nil, 0, lastErr
}

func resolvePortableDataDir() string {
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		testFile := filepath.Join(dir, ".wifi-power-write-test")
		if err := os.WriteFile(testFile, []byte("ok"), 0o600); err == nil {
			_ = os.Remove(testFile)
			return dir
		}
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		dir := filepath.Join(cfgDir, "WIFI-POWER")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return dir
		}
	}
	return "."
}

func openInChrome(targetURL string) {
	if runtime.GOOS == "windows" {
		if chrome := router.FindChromeExecutable(); chrome != "" {
			if err := exec.Command(chrome, targetURL).Start(); err == nil {
				return
			}
		}
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
		return
	}
	if runtime.GOOS == "darwin" {
		if err := exec.Command("open", "-a", "Google Chrome", targetURL).Start(); err == nil {
			return
		}
		_ = exec.Command("open", targetURL).Start()
		return
	}
	if chrome := router.FindChromeExecutable(); chrome != "" {
		if err := exec.Command(chrome, targetURL).Start(); err == nil {
			return
		}
	}
	_ = exec.Command("xdg-open", targetURL).Start()
}
