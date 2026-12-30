# WIFI-POWER

Controla y protege tu red Wi-Fi de **Claro (Perú)** desde **Google Chrome** en Windows, sin instalar programas ni herramientas técnicas.

## Acceso rápido

- **Abrir en Google Chrome (Vista Web / Simulador interactivo):**  
  [https://yhovelalex-lgtm.github.io/WIFI-POWER/](https://yhovelalex-lgtm.github.io/WIFI-POWER/)
- **Descargar ejecutable portable para Windows (`WIFI-POWER.exe`, sin instalador):**  
  [Descargar última versión (WIFI-POWER.exe)](https://github.com/yhovelalex-lgtm/WIFI-POWER/releases/latest/download/WIFI-POWER.exe)

> **¿Por qué existe la versión portable `.exe`?**  
> Por seguridad, Google Chrome bloquea que una página web en internet (`github.io`) escanee direcciones MAC o entre a `192.168.x.x` directamente. El archivo único **`WIFI-POWER.exe`** no instala nada: solo lo descargas, le das doble clic y abre automáticamente tu panel en Google Chrome conectado a tu red real.

---

## Cómo usarlo en Windows (en 3 pasos)

1. Descarga **`WIFI-POWER.exe`** desde la sección [Releases](https://github.com/yhovelalex-lgtm/WIFI-POWER/releases/latest).
2. Dale **doble clic** al archivo descargado.
   - Si Windows muestra SmartScreen porque el ejecutable es independiente y no tiene firma paga, haz clic en **«Más información» → «Ejecutar de todas formas»**.
3. Se abrirá automáticamente una pestaña en **Google Chrome**:
   - Crea tu **PIN / contraseña maestra** (nadie más en el Wi-Fi podrá entrar al panel).
   - Verás inmediatamente el aviso rojo **«¡INTRUSO / DESCONOCIDO DETECTADO!»** si hay equipos fuera de tu lista de confianza.
   - Usa **Autorizar (Es mío)** para guardar los equipos de tu familia o **Bloquear acceso** / **Bloquear todos los desconocidos** para expulsarlos.

---

## Características principales

- **Autodetección de routers Claro Perú:** Huawei (Fibra ONT), Arris (HFC), Technicolor, ZTE ZXHN, Sagemcom F@st, Kaon y Ubee.
- **Identificación inteligente:** Base de fabricantes MAC (OUI) integrada sin internet, categoría sugerida (PC, Celular, Smart TV, Consola, IoT), latencia (ping) e historial de conexiones.
- **Detector de «MAC aleatoria»:** Te avisa si un celular usa dirección privada/aleatoria para ocultar su fabricante real.
- **Lista Negra + Modo Fortaleza (Lista Blanca):** Permite bloquear intrusos manualmente o restringir el Wi-Fi exclusivamente a tus equipos registrados, con **protección anti-autobloqueo** para esta PC, tu router Claro y tu celular vinculado.
- **Credenciales cifradas (AES-256-GCM):** La contraseña de tu router Claro se guarda cifrada localmente con tu PIN maestro (PBKDF2-SHA256 + AES-256-GCM).
- **Control desde tu celular con Código QR:** Abre el botón **Celular (QR)** y escanea el código de un solo uso desde Chrome en tu móvil conectado al mismo Wi-Fi.
- **Asistente rápido de respaldo:** Si el firmware específico de tu router Claro bloquea automatizaciones, el asistente te muestra la ruta exacta del menú y botones de 1 clic para copiar las MAC en formato `:` o `-`.

---

## Desarrollo local y compilación

Requisitos: Go 1.24+ (sin dependencias externas; 100% biblioteca estándar).

```bash
# Ejecutar pruebas (incluye verificación matemática Reed-Solomon del QR)
go test -v -race ./...

# Ejecutar en modo Simulador Claro Huawei sin afectar tu red
go run . --demo

# Compilar portable para Windows 64 bits
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/WIFI-POWER.exe .
```
