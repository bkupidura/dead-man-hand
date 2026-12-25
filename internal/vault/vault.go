package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"dmh/internal/crypt"

	"github.com/google/renameio/v2"
)

var (
	// mocks for tests
	atomicWrite = func(path string, data []byte, perm os.FileMode) error {
		return renameio.WriteFile(path, data, perm)
	}
	osChmod     = os.Chmod
	cryptNewAge = crypt.NewAge
	jsonMarshal = json.Marshal
	logFatalf   = log.Fatalf
)

// ErrSecretNotReleased is returned when a secret exists but its release time has
// not passed yet.
var ErrSecretNotReleased = errors.New("is not released yet")

// EncryptionMeta stores information about encryption.
type EncryptionMeta struct {
	Kind string `json:"kind"`
}

// Secret stores single private key and information when it can be released.
// Secret will be released after ProcessAfter * hour from LastSeen reported to Vault.
type Secret struct {
	Key            string         `json:"key"`
	ProcessAfter   int            `json:"process_after"`
	EncryptionMeta EncryptionMeta `json:"encryption"`
}

// Validate checks Secret fields.
// It is shared by all secret creation paths (currently API only) and re-checked at load time.
func (s *Secret) Validate() error {
	if s.Key == "" {
		return fmt.Errorf("key is required")
	}
	if s.ProcessAfter <= 0 {
		return fmt.Errorf("process_after should be greater than 0")
	}
	return nil
}

// VaultData stores Secrets for single clientUUID.
type VaultData struct {
	LastSeen time.Time          `json:"last_seen"` // when client was last seen
	Secrets  map[string]*Secret `json:"secrets"`   // stores secrets for client, string index is secret-uuid
}

// Vault internal data.
type Vault struct {
	mtx               sync.RWMutex
	data              map[string]*VaultData // stores vault data string index is client-uuid
	key               string                // Vault uses this key to encrypt all secrets before storing them on disk
	savePath          string                // Vault will dump and loads its state from this file
	secretProcessUnit time.Duration         // time unit used to decide when key should be released.
}

// VaultInterface describes Vault.
type VaultInterface interface {
	UpdateLastSeen(string)
	GetSecret(string, string) (*Secret, error)
	AddSecret(string, string, *Secret) error
	DeleteSecret(string, string) error
}

// New returns new instance of VaultInterface.
// It will try to load saved vault state from disk.
func New(opts *Options) (VaultInterface, error) {
	if opts.SecretProcessUnit < time.Second {
		return nil, fmt.Errorf("SecretProcessUnit must be bigger than second")
	}
	v := &Vault{
		data:              map[string]*VaultData{},
		key:               opts.Key,
		savePath:          opts.SavePath,
		secretProcessUnit: opts.SecretProcessUnit,
	}
	c, err := cryptNewAge(v.key)
	if err != nil {
		return nil, err
	}
	data, err := load(v.savePath, c)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			log.Printf("vault file %s does not exist, creating new vault", v.savePath)
			return v, nil
		}
		return nil, err
	}
	v.data = data
	return v, nil
}

// RotateKey re-encrypts all secrets stored in vault file with newKey.
// Vault using the file must be stopped, otherwise it will overwrite rotated file.
func RotateKey(savePath string, oldKey string, newKey string) error {
	oldCrypt, err := cryptNewAge(oldKey)
	if err != nil {
		return fmt.Errorf("old key is invalid: %w", err)
	}
	newCrypt, err := cryptNewAge(newKey)
	if err != nil {
		return fmt.Errorf("new key is invalid: %w", err)
	}

	data, err := load(savePath, oldCrypt)
	if err != nil {
		return err
	}

	for clientUUID, clientData := range data {
		for secretUUID, secret := range clientData.Secrets {
			key, err := oldCrypt.Decrypt(secret.Key)
			if err != nil {
				return fmt.Errorf("unable to decrypt secret %s/%s: %w", clientUUID, secretUUID, err)
			}
			encryptedKey, err := newCrypt.Encrypt(key)
			if err != nil {
				return fmt.Errorf("unable to encrypt secret %s/%s: %w", clientUUID, secretUUID, err)
			}
			secret.Key = encryptedKey
			secret.EncryptionMeta.Kind = newCrypt.Kind()
		}
	}

	return write(savePath, data)
}

// PurgeSecrets removes secretUUIDs of clientUUID from vault file, regardless of release state.
// Nothing is removed when any of the secrets is missing.
// Vault using the file must be stopped, otherwise it will overwrite modified file.
func PurgeSecrets(savePath string, clientUUID string, secretUUIDs []string) error {
	data, err := read(savePath)
	if err != nil {
		return err
	}

	clientData, ok := data[clientUUID]
	if !ok {
		return fmt.Errorf("client %s is missing", clientUUID)
	}
	for _, secretUUID := range secretUUIDs {
		if _, ok := clientData.Secrets[secretUUID]; !ok {
			return fmt.Errorf("secret %s/%s is missing", clientUUID, secretUUID)
		}
	}
	for _, secretUUID := range secretUUIDs {
		delete(clientData.Secrets, secretUUID)
	}

	return write(savePath, data)
}

// UpdateLastSeen updates when clientUUID was last seen by vault.
func (v *Vault) UpdateLastSeen(clientUUID string) {
	v.mtx.Lock()
	defer v.mtx.Unlock()

	v.ensureClientUUID(clientUUID)
	v.data[clientUUID].LastSeen = time.Now()
	v.save()
}

// GetSecret returns released secret.
// Secret is considered released when clientUUID was not seen Secret.LastSeen number of hours.
// Secret will be decrypted before returning to client.
func (v *Vault) GetSecret(clientUUID string, secretUUID string) (*Secret, error) {
	v.mtx.RLock()
	defer v.mtx.RUnlock()

	clientData, ok := v.data[clientUUID]
	if !ok {
		return nil, fmt.Errorf("secret %s/%s is missing", clientUUID, secretUUID)
	}

	lastSeen := clientData.LastSeen

	now := time.Now()
	secret, ok := clientData.Secrets[secretUUID]
	if !ok {
		return nil, fmt.Errorf("secret %s/%s is missing", clientUUID, secretUUID)
	}

	if now.Sub(lastSeen) <= time.Duration(secret.ProcessAfter)*v.secretProcessUnit {
		return nil, fmt.Errorf("secret %s/%s %w", clientUUID, secretUUID, ErrSecretNotReleased)
	}

	c, err := cryptNewAge(v.key)
	if err != nil {
		return nil, err
	}

	decryptedKey, err := c.Decrypt(secret.Key)
	if err != nil {
		return nil, err
	}

	s := &Secret{
		Key:            decryptedKey,
		ProcessAfter:   secret.ProcessAfter,
		EncryptionMeta: secret.EncryptionMeta,
	}

	return s, nil
}

// AddSecret adds secret to Vault.
// If secret for clientUUID+secretUUID already exists it will NOT be overridden.
// Secrets will be encrypted with Vault.key before storing.
func (v *Vault) AddSecret(clientUUID string, secretUUID string, secret *Secret) error {
	v.mtx.Lock()
	defer v.mtx.Unlock()

	v.ensureClientUUID(clientUUID)

	_, ok := v.data[clientUUID].Secrets[secretUUID]
	if ok {
		return fmt.Errorf("secret %s/%s already exists", clientUUID, secretUUID)
	}

	c, err := cryptNewAge(v.key)
	if err != nil {
		return err
	}

	encryptedKey, err := c.Encrypt(secret.Key)
	if err != nil {
		return err
	}

	encryptedSecret := &Secret{
		Key:            encryptedKey,
		ProcessAfter:   secret.ProcessAfter,
		EncryptionMeta: EncryptionMeta{Kind: c.Kind()},
	}

	v.data[clientUUID].Secrets[secretUUID] = encryptedSecret
	v.save()
	return nil
}

// DeleteSecret removes secret from Vault.
// Secrets are removed by DMH after processing Action, this way ensuring that data
// cant be recovered after release.
// Secret can be deleted only after releasing.
// Secret is considered released when clientUUID was not seen Secret.LastSeen number of hours.
func (v *Vault) DeleteSecret(clientUUID string, secretUUID string) error {
	v.mtx.Lock()
	defer v.mtx.Unlock()

	clientData, ok := v.data[clientUUID]
	if !ok {
		return fmt.Errorf("secret %s/%s is missing", clientUUID, secretUUID)
	}

	lastSeen := clientData.LastSeen

	now := time.Now()

	secret, ok := clientData.Secrets[secretUUID]
	if !ok {
		return fmt.Errorf("secret %s/%s is missing", clientUUID, secretUUID)
	}

	if now.Sub(lastSeen) <= time.Duration(secret.ProcessAfter)*v.secretProcessUnit {
		return fmt.Errorf("secret %s/%s %w", clientUUID, secretUUID, ErrSecretNotReleased)
	}

	delete(clientData.Secrets, secretUUID)
	v.save()
	return nil
}

// ensureClientUUID ensures proper data structs for clientUUID.
// Caller must hold Vault write lock.
func (v *Vault) ensureClientUUID(clientUUID string) {
	_, ok := v.data[clientUUID]
	if !ok {
		v.data[clientUUID] = &VaultData{
			LastSeen: time.Now(),
			Secrets:  map[string]*Secret{},
		}
	}
}

// save dumps vault to disk.
// save exits the process when this is not possible.
// Caller must hold Vault lock.
func (v *Vault) save() {
	if err := write(v.savePath, v.data); err != nil {
		logFatalf("%s", err)
	}
}

// load reads vault file and validates that every secret can be decrypted with c.
func load(savePath string, c crypt.AgeInterface) (map[string]*VaultData, error) {
	data, err := read(savePath)
	if err != nil {
		return nil, err
	}
	for clientUUID, clientData := range data {
		for secretUUID, secret := range clientData.Secrets {
			if _, err := c.Decrypt(secret.Key); err != nil {
				return nil, fmt.Errorf("secret %s/%s cannot be decrypted with the configured key: %w", clientUUID, secretUUID, err)
			}
		}
	}
	return data, nil
}

// write encodes data and atomically saves it to vault file.
func write(savePath string, data map[string]*VaultData) error {
	encoded, err := jsonMarshal(data)
	if err != nil {
		return fmt.Errorf("unable to encode vault: %w", err)
	}
	if err := atomicWrite(savePath, encoded, 0600); err != nil {
		return fmt.Errorf("unable to save vault: %w", err)
	}
	return nil
}

// read reads vault file and validates its structure, without decrypting secrets.
func read(savePath string) (map[string]*VaultData, error) {
	f, err := os.Open(savePath)
	if err != nil {
		return nil, fmt.Errorf("unable to open vault file %s: %w", savePath, err)
	}
	defer f.Close()

	// Best-effort: chmod can fail on some volumes and must not stop startup.
	if err := osChmod(savePath, 0600); err != nil {
		log.Printf("unable to change vault file permissions to 600: %s", err)
	}

	data := map[string]*VaultData{}
	if err := json.NewDecoder(f).Decode(&data); err != nil {
		return nil, err
	}

	for clientUUID, clientData := range data {
		if clientData == nil {
			return nil, fmt.Errorf("vault.json contains a nil client entry for %s", clientUUID)
		}
		if clientData.LastSeen.After(time.Now()) {
			return nil, fmt.Errorf("client %s has last_seen %s in the future", clientUUID, clientData.LastSeen)
		}
		if clientData.Secrets == nil {
			return nil, fmt.Errorf("vault.json contains a nil secrets map for client %s", clientUUID)
		}
		for secretUUID, secret := range clientData.Secrets {
			if secret == nil {
				return nil, fmt.Errorf("vault.json contains a nil secret %s/%s", clientUUID, secretUUID)
			}
			if err := secret.Validate(); err != nil {
				return nil, fmt.Errorf("secret %s/%s failed validation: %w", clientUUID, secretUUID, err)
			}
		}
	}

	return data, nil
}
