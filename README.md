# WIFI-POWER v1.1.0

Controla y protege tus dos señales de Wi-Fi de **Claro (Perú)** — **`MERMA 1` (2.4 GHz)** y **`MERMA AC` (5 GHz AC)** — desde **Google Chrome** en Windows, sin instalar programas ni herramientas técnicas.

## Acceso rápido

- **Abrir en Google Chrome (Vista Web / Simulador interactivo):**  
  [https://yhovelalex-lgtm.github.io/WIFI-POWER/](https://yhovelalex-lgtm.github.io/WIFI-POWER/)
- **Descargar ejecutable portable para Windows (`WIFI-POWER.exe`, sin instalador):**  
  [Descargar última versión v1.1.0 (`WIFI-POWER.exe`)](https://github.com/yhovelalex-lgtm/WIFI-POWER/releases/latest/download/WIFI-POWER.exe)

> **¿Por qué existe la versión portable `.exe`?**  
> Por seguridad, Google Chrome bloquea que una página web en internet (`github.io`) escanee direcciones MAC o entre a `192.168.x.x` directamente. El archivo único **`WIFI-POWER.exe`** no instala nada: solo lo descargas, le das doble clic y abre automáticamente tu panel en Google Chrome conectado a tu red real.

---

## Cómo usarlo en Windows (en 3 pasos)

1. Descarga **`WIFI-POWER.exe`** desde la sección [Releases](https://github.com/yhovelalex-lgtm/WIFI-POWER/releases/latest).
2. Dale **doble clic** al archivo descargado.
   - Si Windows muestra SmartScreen porque el ejecutable es independiente y no tiene firma paga, haz clic en **«Más información» → «Ejecutar de todas formas»**.
3. Se abrirá automáticamente una pestaña en **Google Chrome**:
   - Crea tu **PIN / contraseña maestra** (nadie más en el Wi-Fi podrá entrar al panel).
   - Haz clic en **Conectar Router Claro** para guardar (cifrado con AES-256-GCM) el usuario y contraseña de tu router y que **Quitar del Wi-Fi** y **Dar permiso** se apliquen directamente en **`MERMA 1`** y **`MERMA AC`**.
   - Desde las tarjetas superiores puedes ver y filtrar por **Todas las señales**, **`MERMA 1` (2.4 GHz)** o **`MERMA AC` (5 GHz AC)** y elegir si cada acción se aplica en **ambas señales a la vez (recomendado)** o solo en una.

---

## Novedades de v1.1.0

- **Control dual-band real (`MERMA 1` + `MERMA AC`):** Detecta tus señales Wi-Fi en Windows (`netsh wlan`), muestra cuántos equipos conectados y sin permiso hay en cada señal, y permite quitar o dar permiso en **ambas señales simultáneamente** (evitando que un equipo bloqueado salte de `MERMA 1` a `MERMA AC`) o en una sola banda.
- **Botones directos de 1 clic (`Dar permiso` / `Quitar del Wi-Fi`):** Ya no exige abrir formularios para dar permiso a un equipo conocido o quitar a un intruso o equipo sin permiso.
- **Aplicación directa HTTP y Chrome CDP en tu router Claro:**
  - **Nivel 1 HTTP:** Soporte mejorado para **Huawei ONT** (`Base64` login, `onttoken`, `SSID-1` + `SSID-5`), **Sagemcom REST** (AP 1 + AP 2) y formularios **Arris / Technicolor**.
  - **Nivel 2 Chrome Headless CDP:** Si el router usa una interfaz web con JavaScript o frames, automatiza el inicio de sesión y el filtrado MAC directamente en ambas bandas y verifica el resultado en la tabla.
  - **Nivel 3 Asistente rápido de respaldo:** Si un firmware específico de Claro bloquea automatizaciones o aún no ingresaste credenciales, muestra la ruta exacta del menú y botones para copiar las MAC en formato `:` o `-`.
- **Nombres de señales editables:** Si en algún momento cambias `MERMA 1` o `MERMA AC`, puedes ajustarlos dentro del botón **Router Claro**.

---

## Características incluidas

- **Autodetección de routers Claro Perú:** Huawei, Arris, Technicolor, ZTE ZXHN, Sagemcom F@st, Kaon y Ubee.
- **Identificación inteligente:** Base de fabricantes MAC (OUI) offline, detector de **MAC aleatoria**, categoría sugerida, ping e historial de conexiones (hasta 250 eventos).
- **Lista Negra + Modo Fortaleza (Lista Blanca):** Con **protección anti-autobloqueo** para esta PC, tu router Claro y tu celular vinculado.
- **Bóveda cifrada local:** PIN maestro + credenciales del router protegidas con **PBKDF2-SHA256 + AES-256-GCM**.
- **Control desde tu celular con Código QR:** Código único válido por 5 minutos para usar Chrome en tu móvil conectado al mismo Wi-Fi.

---

## Desarrollo local y compilación

Requisitos: Go 1.24+ (sin dependencias externas; 100% biblioteca estándar).

```bash
# Ejecutar pruebas (incluye verificación matemática Reed-Solomon del QR,
# driver HTTP dual-band Huawei y automatización real Chrome CDP sobre MERMA 1 / MERMA AC)
go test -v -race ./...

# Ejecutar en modo Simulador Claro Dual-Band sin afectar tu red
go run . --demo

# Compilar portable para Windows 64 bits
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/WIFI-POWER.exe .
```
