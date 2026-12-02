package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

type Config struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	Secret        string `json:"secret"`
	Cloudflare    bool   `json:"cloudflare"`
	H2Media       bool   `json:"h2_media"`
	FakeTLSDomain string `json:"fake_tls_domain"`
}

func DefaultConfig() (Config, error) {
	secret, err := GenerateSecret()
	if err != nil {
		return Config{}, err
	}
	return Config{Host: "127.0.0.1", Port: 1443, Secret: secret, Cloudflare: true, H2Media: true}, nil
}

func GenerateSecret() (string, error) {
	var secret [16]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", fmt.Errorf("generate secret: %w", err)
	}
	return hex.EncodeToString(secret[:]), nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("local address is empty")
	}
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535")
	}
	secret, err := hex.DecodeString(c.Secret)
	if err != nil || len(secret) != 16 {
		return fmt.Errorf("secret must contain exactly 32 hexadecimal characters")
	}
	if !validFakeTLSDomain(strings.TrimSpace(c.FakeTLSDomain)) {
		return fmt.Errorf("Fake TLS domain must be a hostname without scheme, port or path")
	}
	return nil
}

func validFakeTLSDomain(domain string) bool {
	if domain == "" {
		return true
	}
	if len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') &&
				(char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func (c Config) Address() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func (c Config) SecretBytes() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return hex.DecodeString(c.Secret)
}

func (c Config) ProxyLink() string {
	host := c.Host
	if host == "0.0.0.0" || host == "::" {
		host = lanAddress()
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + strings.Trim(host, "[]") + "]"
	}
	query := url.Values{}
	query.Set("server", host)
	query.Set("port", strconv.Itoa(c.Port))
	secret := "dd" + strings.ToLower(c.Secret)
	if domain := strings.TrimSpace(c.FakeTLSDomain); domain != "" {
		secret = "ee" + strings.ToLower(c.Secret) + hex.EncodeToString([]byte(domain))
	}
	query.Set("secret", secret)
	return "https://t.me/proxy?" + query.Encode()
}

func lanAddress() string {
	conn, err := net.Dial("udp4", "192.0.2.1:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	host, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		return "127.0.0.1"
	}
	return host
}

func ConfigPath() (string, error) {
	if runtime.GOOS == "windows" {
		if dir := os.Getenv("ProgramData"); dir != "" {
			return filepath.Join(dir, "TGWSProxy", "config.json"), nil
		}
	}
	return legacyConfigPath()
}

func legacyConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "TGWSProxy", "config.json"), nil
}

func LoadConfig() (Config, error) {
	cfg, err := DefaultConfig()
	if err != nil {
		return Config{}, err
	}
	path, err := ConfigPath()
	if err != nil {
		return Config{}, err
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) && runtime.GOOS == "windows" {
		legacyPath, legacyErr := legacyConfigPath()
		if legacyErr == nil {
			data, err = os.ReadFile(legacyPath)
		}
	}
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config: %w", err)
	}
	return cfg, nil
}

func SaveConfig(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	path, err := ConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), "config-*.json")
	if err != nil {
		return fmt.Errorf("create config: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("protect config: %w", err)
	}
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}
