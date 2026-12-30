package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	vaultVersion    = 1
	pbkdf2Iter      = 210000
	masterKeyLength = 32
	saltLength      = 16
)

var (
	ErrVaultNotConfigured = errors.New("el PIN maestro aún no está configurado")
	ErrVaultLocked        = errors.New("la bóveda está bloqueada; ingresa tu PIN maestro")
	ErrInvalidPIN         = errors.New("PIN o contraseña maestra incorrecta")
)

// RouterCredentials stores Claro router connection details encrypted at rest.
type RouterCredentials struct {
	GatewayIP    string `json:"gatewayIp"`
	Brand        string `json:"brand"`
	Model        string `json:"model"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	SSID24       string `json:"ssid24,omitempty"`
	SSID5        string `json:"ssid5,omitempty"`
	UseSimulator bool   `json:"useSimulator"`
	UpdatedAt    string `json:"updatedAt,omitempty"`
}

// PublicRouterInfo is safe to return to the frontend (never exposes Password).
type PublicRouterInfo struct {
	Configured   bool   `json:"configured"`
	HasPassword  bool   `json:"hasPassword"`
	GatewayIP    string `json:"gatewayIp"`
	Brand        string `json:"brand"`
	Model        string `json:"model"`
	Username     string `json:"username"`
	SSID24       string `json:"ssid24,omitempty"`
	SSID5        string `json:"ssid5,omitempty"`
	UseSimulator bool   `json:"useSimulator"`
	UpdatedAt    string `json:"updatedAt,omitempty"`
}

type encryptedBlob struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type vaultFile struct {
	Version            int            `json:"version"`
	Salt               string         `json:"salt"`
	Iterations         int            `json:"iterations"`
	WrappedMasterKey   encryptedBlob  `json:"wrappedMasterKey"`
	EncryptedRouterCfg *encryptedBlob `json:"encryptedRouterCfg,omitempty"`
}

// Vault persists the Master PIN-wrapped AES-256-GCM key and encrypted router credentials.
type Vault struct {
	mu        sync.RWMutex
	path      string
	file      *vaultFile
	masterKey []byte
}

// OpenVault opens or prepares a vault file at path.
func OpenVault(path string) (*Vault, error) {
	v := &Vault{path: path}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return v, nil
		}
		return nil, fmt.Errorf("no se pudo leer la bóveda: %w", err)
	}
	var vf vaultFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		return nil, fmt.Errorf("formato de bóveda inválido: %w", err)
	}
	if vf.Salt == "" || vf.WrappedMasterKey.Ciphertext == "" {
		return nil, fmt.Errorf("bóveda corrupta o incompleta")
	}
	v.file = &vf
	return v, nil
}

// IsConfigured reports whether a Master PIN has been created.
func (v *Vault) IsConfigured() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.file != nil
}

// IsUnlocked reports whether the MasterKey is unlocked in memory.
func (v *Vault) IsUnlocked() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.masterKey) == masterKeyLength
}

// SetupPIN initializes the vault with a new Master PIN/password (min 4 characters).
func (v *Vault) SetupPIN(pin string) error {
	pin = strings.TrimSpace(pin)
	if len(pin) < 4 {
		return fmt.Errorf("el PIN o contraseña maestra debe tener al menos 4 caracteres")
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file != nil {
		return fmt.Errorf("el PIN maestro ya fue configurado anteriormente")
	}

	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("error generando sal criptográfica: %w", err)
	}
	masterKey := make([]byte, masterKeyLength)
	if _, err := rand.Read(masterKey); err != nil {
		return fmt.Errorf("error generando clave maestra: %w", err)
	}

	kek, err := pbkdf2.Key(sha256.New, pin, salt, pbkdf2Iter, masterKeyLength)
	if err != nil {
		return fmt.Errorf("error derivando clave PBKDF2: %w", err)
	}
	wrapped, err := encryptAESGCM(kek, masterKey)
	if err != nil {
		return err
	}

	vf := &vaultFile{
		Version:          vaultVersion,
		Salt:             base64.StdEncoding.EncodeToString(salt),
		Iterations:       pbkdf2Iter,
		WrappedMasterKey: wrapped,
	}
	if err := writeJSONAtomic(v.path, vf, 0o600); err != nil {
		return err
	}
	v.file = vf
	v.masterKey = masterKey
	return nil
}

// VerifyPIN verifies the Master PIN using AES-256-GCM authentication and unlocks
// the MasterKey in memory on success.
func (v *Vault) VerifyPIN(pin string) error {
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return ErrInvalidPIN
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return ErrVaultNotConfigured
	}

	salt, err := base64.StdEncoding.DecodeString(v.file.Salt)
	if err != nil {
		return fmt.Errorf("sal de bóveda corrupta: %w", err)
	}
	iter := v.file.Iterations
	if iter < 10000 {
		iter = pbkdf2Iter
	}
	kek, err := pbkdf2.Key(sha256.New, pin, salt, iter, masterKeyLength)
	if err != nil {
		return fmt.Errorf("error derivando clave PBKDF2: %w", err)
	}
	mk, err := decryptAESGCM(kek, v.file.WrappedMasterKey)
	if err != nil || len(mk) != masterKeyLength {
		return ErrInvalidPIN
	}
	v.masterKey = mk
	return nil
}

// SaveRouterCredentials encrypts router credentials with AES-256-GCM using the
// unlocked MasterKey and persists them to disk.
func (v *Vault) SaveRouterCredentials(creds RouterCredentials) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return ErrVaultNotConfigured
	}
	if len(v.masterKey) != masterKeyLength {
		return ErrVaultLocked
	}
	raw, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	blob, err := encryptAESGCM(v.masterKey, raw)
	if err != nil {
		return err
	}
	v.file.EncryptedRouterCfg = &blob
	return writeJSONAtomic(v.path, v.file, 0o600)
}

// LoadRouterCredentials decrypts router credentials from disk if configured and unlocked.
func (v *Vault) LoadRouterCredentials() (RouterCredentials, bool, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	var zero RouterCredentials
	if v.file == nil || v.file.EncryptedRouterCfg == nil {
		return zero, false, nil
	}
	if len(v.masterKey) != masterKeyLength {
		return zero, true, ErrVaultLocked
	}
	raw, err := decryptAESGCM(v.masterKey, *v.file.EncryptedRouterCfg)
	if err != nil {
		return zero, true, fmt.Errorf("no se pudieron descifrar las credenciales del router: %w", err)
	}
	var creds RouterCredentials
	if err := json.Unmarshal(raw, &creds); err != nil {
		return zero, true, fmt.Errorf("credenciales descifradas inválidas: %w", err)
	}
	return creds, true, nil
}

// PublicRouterInfo returns non-sensitive router metadata for the API/UI.
func (v *Vault) PublicRouterInfo() PublicRouterInfo {
	creds, exists, err := v.LoadRouterCredentials()
	if !exists || err != nil {
		return PublicRouterInfo{Configured: false}
	}
	return PublicRouterInfo{
		Configured:   true,
		HasPassword:  creds.Password != "",
		GatewayIP:    creds.GatewayIP,
		Brand:        creds.Brand,
		Model:        creds.Model,
		Username:     creds.Username,
		SSID24:       creds.SSID24,
		SSID5:        creds.SSID5,
		UseSimulator: creds.UseSimulator,
		UpdatedAt:    creds.UpdatedAt,
	}
}

func encryptAESGCM(key, plaintext []byte) (encryptedBlob, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return encryptedBlob{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return encryptedBlob{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return encryptedBlob{}, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return encryptedBlob{
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

func decryptAESGCM(key []byte, blob encryptedBlob) ([]byte, error) {
	nonce, err := base64.StdEncoding.DecodeString(blob.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(blob.Ciphertext)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("nonce inválido")
	}
	return gcm.Open(nil, nonce, ct, nil)
}

func writeJSONAtomic(path string, v any, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
