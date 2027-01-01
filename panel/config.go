package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	defaultConfigPath  = "/etc/hakhamaneh-tunnel/config.json"
	defaultProfilesDir = "/etc/hakhamaneh-tunnel/profiles"
	hashIterations     = 600000
	hashKeyLen         = 32
	// Caps for stored-hash parameters: a hand-edited config must not be able
	// to make verification burn unbounded CPU or memory.
	maxHashIterations = 2000000
	maxHashSaltLen    = 64
	maxHashKeyLen     = 64
	minPassword       = 12
	maxPasswordLength = 1024
)

var (
	usernameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,32}$`)
	hostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

// Healthcheck controls the auto-restart watchdog.
type Healthcheck struct {
	Enabled  bool `json:"enabled"`
	Interval int  `json:"interval"`
}

// Config is stored as JSON with mode 0600.
type Config struct {
	Address      string      `json:"address"`
	Port         int         `json:"port"`
	Username     string      `json:"username"`
	PasswordHash string      `json:"password_hash"`
	CertFile     string      `json:"cert_file"`
	KeyFile      string      `json:"key_file"`
	ProfilesDir  string      `json:"profiles_dir"`
	Healthcheck  Healthcheck `json:"healthcheck"`
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("config %s is invalid: %w", path, err)
	}
	if c.ProfilesDir == "" {
		c.ProfilesDir = defaultProfilesDir
	}
	if c.Healthcheck.Interval < 1 {
		c.Healthcheck.Interval = 1
	}
	return c, nil
}

// writeFileSync writes a file with owner-only permissions and flushes it to disk
// before returning, so a power loss cannot leave a truncated file behind.
func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// writeFileAtomic writes via a uniquely named temporary file in the same
// directory and renames it over the target, then flushes the directory so the
// rename itself survives a power loss.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	suffix := make([]byte, 6)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := path + ".tmp." + hex.EncodeToString(suffix)
	if err := writeFileSync(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// saveConfig writes atomically: a temporary file is renamed over the old one.
func saveConfig(path string, c *Config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(data, '\n'))
}

// validPasswordHash reports whether the stored hash has the expected format,
// so a hand-edited or truncated config is caught at startup instead of
// locking the administrator out silently.
func validPasswordHash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > maxHashIterations {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 || len(salt) > maxHashSaltLen {
		return false
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[3])
	return err == nil && len(key) >= 16 && len(key) <= maxHashKeyLen
}

// validate checks the fields the panel cannot run without.
func (c *Config) validate() error {
	if !validAddress(c.Address) {
		return fmt.Errorf("config address %q is not a domain or IPv4 address", c.Address)
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("config port %d is out of range (1-65535)", c.Port)
	}
	if c.Port == 80 {
		return fmt.Errorf("config port 80 is reserved for certificate renewal; choose another port")
	}
	if !usernameRe.MatchString(c.Username) {
		return fmt.Errorf("config username is missing or invalid")
	}
	if !validPasswordHash(c.PasswordHash) {
		return fmt.Errorf("config password hash is missing or invalid; run the installer menu and set the administrator account again")
	}
	if c.CertFile == "" || c.KeyFile == "" {
		return fmt.Errorf("TLS certificate is not configured; run the installer again")
	}
	return nil
}

// validAddress accepts an IPv4 address or a domain name.
func validAddress(s string) bool {
	if ip := net.ParseIP(s); ip != nil {
		return ip.To4() != nil
	}
	return hostnameRe.MatchString(s)
}

func validatePassword(p string) error {
	if utf8.RuneCountInString(p) < minPassword {
		return fmt.Errorf("the password must be at least %d characters", minPassword)
	}
	if len(p) > maxPasswordLength {
		return fmt.Errorf("the password is too long")
	}
	return nil
}

// pbkdf2SHA256 implements PBKDF2 (RFC 8018) with HMAC-SHA256.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	blocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, blocks*hLen)
	for block := 1; block <= blocks; block++ {
		mac := hmac.New(sha256.New, password)
		mac.Write(salt)
		mac.Write([]byte{byte(block >> 24), byte(block >> 16), byte(block >> 8), byte(block)})
		u := mac.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 2; i <= iter; i++ {
			mac = hmac.New(sha256.New, password)
			mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// hashPassword returns "pbkdf2_sha256$iterations$salt$hash".
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := pbkdf2SHA256([]byte(password), salt, hashIterations, hashKeyLen)
	return fmt.Sprintf("pbkdf2_sha256$%d$%s$%s",
		hashIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

func verifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1 || iter > maxHashIterations {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 || len(salt) > maxHashSaltLen {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) < 16 || len(want) > maxHashKeyLen {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}
