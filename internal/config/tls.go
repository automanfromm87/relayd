// TLS configuration for the relay. TLS is terminated at the relay on
// both legs: the ingress listener decrypts to read envelope headers, and
// the egress dialer re-encrypts to the target. There is no plaintext
// fallback once TLS is enabled: missing or invalid material fails
// startup, never silently downgrades. Certificates are reloaded from
// disk when their files change, so rotation (cert-manager, SPIFFE
// helpers) needs no restart.
package config

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TLSConfig configures the ingress (server) side of TLS. Enabled=false
// is plaintext, accepted only in dev_mode.
type TLSConfig struct {
	Enabled           bool       `json:"enabled"`
	CertFile          string     `json:"cert_file"`
	KeyFile           string     `json:"key_file"`
	ClientCAFile      string     `json:"client_ca_file"`
	RequireClientCert bool       `json:"require_client_cert"`
	MinVersion        TLSVersion `json:"min_version"`
}

// TLSVersion is a minimum TLS version, "1.2" or "1.3". A number is
// accepted too, since YAML reads an unquoted 1.2 as one.
type TLSVersion string

// UnmarshalJSON accepts a string or a number.
func (v *TLSVersion) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*v = TLSVersion(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return fmt.Errorf("min_version: want \"1.2\" or \"1.3\"")
	}
	*v = TLSVersion(n.String())
	return nil
}

// EgressTLSConfig configures the egress (client) side of TLS.
type EgressTLSConfig struct {
	Enabled  bool   `json:"enabled"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	CAFile   string `json:"ca_file"`
	// ServerName overrides the verified name for a single-target
	// config. Prefer targets.<name>.server_name.
	ServerName string     `json:"server_name"`
	MinVersion TLSVersion `json:"min_version"`
}

// Validate checks the ingress TLS configuration.
func (t *TLSConfig) Validate() error {
	if t == nil || !t.Enabled {
		return nil
	}
	if strings.TrimSpace(t.CertFile) == "" || strings.TrimSpace(t.KeyFile) == "" {
		return errors.New("config: tls enabled but cert_file/key_file is missing")
	}
	if t.RequireClientCert && strings.TrimSpace(t.ClientCAFile) == "" {
		return errors.New("config: tls require_client_cert needs client_ca_file")
	}
	if _, err := parseMinVersion(t.MinVersion); err != nil {
		return err
	}
	return nil
}

// Validate checks the egress TLS configuration.
func (e *EgressTLSConfig) Validate() error {
	if e == nil || !e.Enabled {
		return nil
	}
	if strings.TrimSpace(e.CertFile) == "" || strings.TrimSpace(e.KeyFile) == "" {
		return errors.New("config: egress_tls enabled but cert_file/key_file is missing")
	}
	if strings.TrimSpace(e.CAFile) == "" {
		return errors.New("config: egress_tls enabled but ca_file is missing")
	}
	if _, err := parseMinVersion(e.MinVersion); err != nil {
		return err
	}
	return nil
}

func parseMinVersion(v TLSVersion) (uint16, error) {
	s := string(v)
	switch s {
	case "", "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("config: unsupported tls min_version %q (want \"1.2\" or \"1.3\")", s)
	}
}

func loadCertPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("config: no certificates parsed from %s", path)
	}
	return pool, nil
}

func loadKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("config: load certificate %s: %w", certFile, err)
	}
	if cert.Leaf == nil && len(cert.Certificate) > 0 {
		cert.Leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	return cert, nil
}

// ServerConfig builds a static ingress tls.Config.
func (t *TLSConfig) ServerConfig() (*tls.Config, error) {
	if t == nil || !t.Enabled {
		return nil, nil
	}
	cert, err := loadKeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		return nil, err
	}
	minVersion, _ := parseMinVersion(t.MinVersion)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: minVersion}
	switch {
	case t.RequireClientCert:
		pool, err := loadCertPool(t.ClientCAFile)
		if err != nil {
			return nil, err
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	case strings.TrimSpace(t.ClientCAFile) != "":
		pool, err := loadCertPool(t.ClientCAFile)
		if err != nil {
			return nil, err
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return cfg, nil
}

// ClientConfig builds a static egress tls.Config verifying serverName,
// unless the config pins ServerName.
func (e *EgressTLSConfig) ClientConfig(serverName string) (*tls.Config, error) {
	if e == nil || !e.Enabled {
		return nil, nil
	}
	cert, err := loadKeyPair(e.CertFile, e.KeyFile)
	if err != nil {
		return nil, err
	}
	pool, err := loadCertPool(e.CAFile)
	if err != nil {
		return nil, err
	}
	minVersion, _ := parseMinVersion(e.MinVersion)
	name := e.ServerName
	if name == "" {
		name = serverName
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: name, MinVersion: minVersion}, nil
}

// ClientTLSConfig builds a client tls.Config from individual files, for
// CLIs that take TLS material as flags. The client certificate is
// optional; caFile is always required: verification is never skipped.
func ClientTLSConfig(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	if strings.TrimSpace(caFile) == "" {
		return nil, errors.New("config: tls ca_file is required")
	}
	pool, err := loadCertPool(caFile)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(certFile) != "" || strings.TrimSpace(keyFile) != "" {
		if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
			return nil, errors.New("config: tls cert_file and key_file must be given together")
		}
		cert, err := loadKeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

// CheckTLS loads every certificate, key and CA file the configuration
// names, as startup would, so that -check-config catches unreadable or
// mismatched TLS material.
func (c *Config) CheckTLS() error {
	if c.TLS != nil && c.TLS.Enabled {
		if _, err := NewServerTLS(c.TLS); err != nil {
			return err
		}
	}
	if c.EgressTLS != nil && c.EgressTLS.Enabled {
		if _, err := NewClientTLS(c.EgressTLS); err != nil {
			return err
		}
	}
	if _, err := c.Tracing.ClientTLS(); err != nil {
		return err
	}
	return nil
}

// ClientTLS builds the TLS configuration for an https collector: nil (the
// system roots) unless ca_file is set.
func (t TracingConfig) ClientTLS() (*tls.Config, error) {
	if !t.Enabled || strings.TrimSpace(t.CAFile) == "" {
		return nil, nil
	}
	pool, err := loadCertPool(t.CAFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

// fileStamp identifies the current content of files by size and mtime.
// os.Stat follows symlinks, so Kubernetes' atomic secret updates
// (a ..data symlink swap) are seen.
func fileStamp(paths ...string) string {
	var b strings.Builder
	for _, p := range paths {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", p, fi.Size(), fi.ModTime().UnixNano())
		} else {
			fmt.Fprintf(&b, "%s:missing;", p)
		}
	}
	return b.String()
}

// Reloadable holds a TLS config that is rebuilt when its files change.
// A failed reload keeps serving the previous config.
type Reloadable struct {
	files []string
	build func() (*tls.Config, error)

	mu    sync.Mutex
	stamp string
	cur   atomic.Pointer[tls.Config]
}

func newReloadable(build func() (*tls.Config, error), files ...string) (*Reloadable, error) {
	r := &Reloadable{files: files, build: build}
	if _, err := r.Reload(true); err != nil {
		return nil, err
	}
	return r, nil
}

// NewServerTLS loads the ingress TLS config for hot reloading.
func NewServerTLS(t *TLSConfig) (*Reloadable, error) {
	return newReloadable(t.ServerConfig, t.CertFile, t.KeyFile, t.ClientCAFile)
}

// NewClientTLS loads the egress TLS config for hot reloading. The
// config carries no ServerName; dialers set it per target.
func NewClientTLS(e *EgressTLSConfig) (*Reloadable, error) {
	return newReloadable(func() (*tls.Config, error) {
		c, err := e.ClientConfig("")
		if c != nil {
			c.ServerName = ""
		}
		return c, err
	}, e.CertFile, e.KeyFile, e.CAFile)
}

// Reload rebuilds the config when its files changed, or always when
// force is set. It reports whether a new config is now in use.
func (r *Reloadable) Reload(force bool) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	stamp := fileStamp(r.files...)
	if !force && stamp == r.stamp {
		return false, nil
	}
	c, err := r.build()
	if err != nil {
		return false, err
	}
	r.cur.Store(c)
	r.stamp = stamp
	return true, nil
}

// Current returns the config in use. Callers must Clone before editing.
func (r *Reloadable) Current() *tls.Config { return r.cur.Load() }

// ServerConfig returns a listener config that resolves the current
// config for every new connection.
func (r *Reloadable) ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return r.cur.Load(), nil
		},
	}
}

// NotAfter returns the expiry of the certificate in use.
func (r *Reloadable) NotAfter() time.Time {
	c := r.cur.Load()
	if c == nil || len(c.Certificates) == 0 || c.Certificates[0].Leaf == nil {
		return time.Time{}
	}
	return c.Certificates[0].Leaf.NotAfter
}
