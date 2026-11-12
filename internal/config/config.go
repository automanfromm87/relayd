// Package config loads relayd configuration from a YAML or JSON file.
// YAML (.yaml, .yml) is converted to JSON first, so both go through the
// same strict decoder.
//
// Loading is strict and fails closed: a missing file, an unknown field,
// or an insecure setting outside dev_mode is an error, never a silent
// fallback. Numeric settings use one convention: 0 means "use the
// documented default", a negative value means "disabled/unlimited".
package config

import (
	"bytes"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"relayd/internal/auth"
	"relayd/internal/cluster"
	"relayd/internal/httpmap"
	"relayd/internal/protocol"
	"relayd/internal/yaml"
)

// Config holds every tunable of the relay.
type Config struct {
	// DevMode relaxes the production requirements (TLS on both legs,
	// client authentication). Never set it in production.
	DevMode    bool        `json:"dev_mode"`
	ListenAddr string      `json:"listen_addr"`
	Admin      AdminConfig `json:"admin"`
	Auth       AuthConfig  `json:"auth"`
	// Targets map a logical name chosen by clients to upstream
	// endpoints; clients can never reach an address not listed here.
	Targets map[string]*Target `json:"targets"`
	// Registration lets services register target names over their own
	// connection to the relay (docs/routing.md#registration). Empty, no
	// service may register.
	Registration []RegistrationRule `json:"registration"`
	// Delegation lets callers, such as a platform, act for its users.
	Delegation   []DelegationRule `json:"delegation"`
	AllowTargets []string         `json:"allow_targets"`
	AllowMethods []string         `json:"allow_methods"`
	ACL          []ACLRule        `json:"acl"`
	Limits       Limits           `json:"limits"`
	Timeouts     Timeouts         `json:"timeouts"`
	TLS          *TLSConfig       `json:"tls,omitempty"`
	EgressTLS    *EgressTLSConfig `json:"egress_tls,omitempty"`
	Log          LogConfig        `json:"log"`
	Tracing      TracingConfig    `json:"tracing"`
	// HTTP is the HTTP edge: a listener whose routes turn HTTP requests
	// into streams, for clients without the SDK (docs/edges.md). Nil
	// disables it.
	HTTP *HTTPConfig `json:"http,omitempty"`
	// Cluster lists the relays that share users' services; nil is a
	// single relay (docs/operations.md#several-relays).
	Cluster *ClusterConfig `json:"cluster,omitempty"`

	path        string
	fileTokens  []auth.TokenEntry
	fileRevoked []RevocationEntry
}

// ClusterConfig lists every relay. Each user's devices register with one
// home relay, chosen by hashing the user over the members; the others
// send clients there. Reloadable.
type ClusterConfig struct {
	// Self is this relay's member ID. Default: the host name, which is
	// the pod name in a Kubernetes StatefulSet.
	Self string `json:"self"`
	// Members are all the relays, this one included.
	Members []ClusterMember `json:"members"`
}

// ClusterMember is one relay: a stable ID and the address clients dial.
type ClusterMember struct {
	ID   string `json:"id"`
	Addr string `json:"addr"`
}

// RevocationEntry refuses credentials before they expire: every
// credential of a subject, those of one device, or those issued before a
// time (docs/ingress-and-auth.md#revocation).
type RevocationEntry struct {
	Subject string `json:"subject"`
	Device  string `json:"device"`
	// IssuedBefore is an RFC 3339 time: only signed tokens issued earlier
	// are refused, so the user can sign in again.
	IssuedBefore string `json:"issued_before"`
}

// AdminConfig configures the admin HTTP listener (metrics, health).
type AdminConfig struct {
	// Addr is the listen address; empty disables the admin listener.
	Addr string `json:"addr"`
	// Pprof exposes /debug/pprof. Only enable it on a private address.
	Pprof bool `json:"pprof"`
}

// AuthConfig lists accepted client tokens, stored as SHA-256 hashes,
// and the issuers whose signed tokens are accepted.
type AuthConfig struct {
	Tokens []auth.TokenEntry `json:"tokens"`
	// TokensFile is a JSON array of {subject, sha256}, reloaded on
	// SIGHUP. Its entries are added to Tokens.
	TokensFile string `json:"tokens_file"`
	// Issuers are platforms whose signed short-lived tokens are accepted
	// (docs/ingress-and-auth.md#signed-tokens). Reloadable.
	Issuers []IssuerConfig `json:"issuers"`
	// Revoked refuses credentials before they expire, and a reload ends
	// the sessions they authenticated. RevokedFile holds more entries, as
	// a YAML or JSON array. Both reloadable.
	Revoked     []RevocationEntry `json:"revoked"`
	RevokedFile string            `json:"revoked_file"`
}

// IssuerConfig is a platform that signs tokens for its users' devices.
type IssuerConfig struct {
	// Issuer must equal the tokens' iss claim.
	Issuer string `json:"issuer"`
	// Audience must appear in the tokens' aud claim.
	Audience string `json:"audience"`
	// KeysFile is a JWKS file with the issuer's public keys, reloaded on
	// SIGHUP.
	KeysFile string `json:"keys_file"`
	// SubjectPrefix is prepended to the token's sub to form the subject,
	// so that a token can only name identities under it.
	SubjectPrefix string `json:"subject_prefix"`
	// MaxLifetimeSeconds refuses tokens that expire later than this after
	// they are presented. Default 3600.
	MaxLifetimeSeconds int `json:"max_lifetime_seconds"`

	keys map[string]crypto.PublicKey
}

// MaxLifetime returns the longest accepted remaining token lifetime.
func (i IssuerConfig) MaxLifetime() time.Duration {
	return required(i.MaxLifetimeSeconds, time.Hour)
}

// DelegationRule lets matching subjects act for matching users: set the
// act-as field on the streams they open (docs/routing.md#delegation).
type DelegationRule struct {
	Subjects []string `json:"subjects"`
	Users    []string `json:"users"`
}

// HTTPConfig configures the HTTP edge.
type HTTPConfig struct {
	ListenAddr string `json:"listen_addr"`
	// RequireClientCert overrides tls.require_client_cert for this
	// listener; unset inherits it. HTTP clients often authenticate with
	// a token only.
	RequireClientCert *bool `json:"require_client_cert"`
	// Routes map requests to streams; the first route whose pattern
	// matches (net/http ServeMux precedence: the most specific) wins.
	Routes []HTTPRoute `json:"routes"`
}

// HTTPRoute maps requests matching Match to a stream to Target, with
// Method as the stream method.
type HTTPRoute struct {
	// Match is a net/http ServeMux pattern, "[METHOD ][HOST]/[PATH]":
	// "POST /v1/chat/completions", "/mcp", "GET /v1/models/{id}", or a
	// trailing "/" for a prefix.
	Match  string `json:"match"`
	Target string `json:"target"`
	Method string `json:"method"`
}

// Target is one logical upstream. In JSON it is either "host:port", a
// URL, or an object. A target has addrs (a native target, speaking the
// relayd protocol) or url (an HTTP target, called over its own HTTP
// API).
type Target struct {
	Addrs []string `json:"addrs"`
	// URL is an HTTP target's base URL; request paths are appended to it.
	URL string `json:"url"`
	// ServerName is verified against the target certificate; it
	// defaults to the target's logical name, or for an HTTP target to
	// the URL's host name.
	ServerName string `json:"server_name"`
	// TokenFile or TokenEnv holds the credential the relay presents to
	// this target. It is never the clients' credential.
	TokenFile string `json:"token_file"`
	TokenEnv  string `json:"token_env"`
	// MaxConns bounds connections per endpoint; streams are
	// multiplexed over them. For an HTTP target it bounds connections to
	// the URL's host, default 64.
	MaxConns int `json:"max_conns"`

	// HTTP targets only.
	//
	// Methods maps stream methods to the request line sent
	// ("POST /v1/chat/completions"). A stream from the HTTP edge whose
	// method is not listed keeps its caller's request line; a native
	// client's stream needs a listed method.
	Methods map[string]string `json:"methods"`
	// Headers lists the HTTP header fields copied between callers and
	// the target, in both directions; a trailing "*" matches a prefix.
	// Content-Type always crosses, plus Accept on requests and
	// Retry-After on responses.
	Headers []string `json:"headers"`
	// TokenHeader is the request header that carries Token: default
	// Authorization, as "Bearer <token>"; any other header gets the bare
	// token (for example X-Api-Key).
	TokenHeader string `json:"token_header"`
	// SystemRoots verifies an https target against the system roots
	// instead of egress_tls, without a client certificate: for public
	// APIs.
	SystemRoots bool `json:"system_roots"`

	// Token is resolved from TokenFile or TokenEnv by Load.
	Token string `json:"-"`
}

// IsHTTP reports an HTTP target.
func (t *Target) IsHTTP() bool { return t != nil && t.URL != "" }

// UnmarshalJSON accepts "host:port", a URL, or a strict object.
func (t *Target) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		if strings.Contains(s, "://") {
			*t = Target{URL: s}
		} else {
			*t = Target{Addrs: []string{s}}
		}
		return nil
	}
	type plain Target
	var p plain
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return err
	}
	*t = Target(p)
	return nil
}

// ACLRule allows matching subjects to reach matching targets and
// methods. Patterns support '*' as a wildcard for any run of
// characters. Empty Targets, Methods or AgentIDs match anything.
type ACLRule struct {
	Subjects []string `json:"subjects"`
	Targets  []string `json:"targets"`
	Methods  []string `json:"methods"`
	AgentIDs []string `json:"agent_ids"`
}

// RegistrationRule allows matching subjects to register matching target
// names, and serve the streams opened to them. Both lists are required
// and may use '*' patterns.
type RegistrationRule struct {
	Subjects []string `json:"subjects"`
	Targets  []string `json:"targets"`
}

// Registrable reports whether some registration rule allows anyone to
// register name.
func (c *Config) Registrable(name string) bool {
	for _, r := range c.Registration {
		if MatchAny(r.Targets, name) {
			return true
		}
	}
	return false
}

// known reports whether clients can address name: a configured target,
// or a name a service may register.
func (c *Config) known(name string) bool { return c.Targets[name] != nil || c.Registrable(name) }

// MatchAny reports whether s matches one of patterns (see Match).
func MatchAny(patterns []string, s string) bool {
	for _, p := range patterns {
		if Match(p, s) {
			return true
		}
	}
	return false
}

// MayMatchUnder reports whether pattern (see Match) matches some name
// that starts with prefix.
func MayMatchUnder(pattern, prefix string) bool {
	lit, _, wild := strings.Cut(pattern, "*")
	if !wild {
		return strings.HasPrefix(pattern, prefix)
	}
	// The '*' after lit absorbs the rest of prefix, or lit already
	// starts with it.
	return strings.HasPrefix(prefix, lit) || strings.HasPrefix(lit, prefix)
}

// Match reports whether s matches pattern, where '*' matches any run of
// characters (including '/') and every other character is literal.
func Match(pattern, s string) bool {
	for {
		star := strings.IndexByte(pattern, '*')
		if star < 0 {
			return pattern == s
		}
		if !strings.HasPrefix(s, pattern[:star]) {
			return false
		}
		s = s[star:]
		pattern = pattern[star+1:]
		if pattern == "" {
			return true
		}
		next := strings.IndexByte(pattern, '*')
		lit := pattern
		if next >= 0 {
			lit = pattern[:next]
		}
		if next < 0 {
			return strings.HasSuffix(s, lit)
		}
		i := strings.Index(s, lit)
		if i < 0 {
			return false
		}
		s = s[i+len(lit):]
		pattern = pattern[next:]
	}
}

// Limits bound resource use. See the package doc for 0 and negatives.
type Limits struct {
	MaxConnections       int     `json:"max_connections"`
	MaxConnectionsPerIP  int     `json:"max_connections_per_ip"`
	MaxStreamsPerSession int     `json:"max_streams_per_session"`
	MaxPayloadBytes      int     `json:"max_payload_bytes"`
	StreamWindowBytes    int     `json:"stream_window_bytes"`
	MaxBufferedBytes     int64   `json:"max_buffered_bytes"`
	StreamOpensPerSecond float64 `json:"stream_opens_per_second"`
	StreamOpensBurst     int     `json:"stream_opens_burst"`
	MessagesPerSecond    float64 `json:"messages_per_second"`
	MessagesBurst        int     `json:"messages_burst"`
	BytesPerSecond       float64 `json:"bytes_per_second"`
	BytesBurst           int     `json:"bytes_burst"`
	// Quotas per identity (docs/ingress-and-auth.md#quotas). A user is a
	// signed-token identity; any other identity is a subject.
	MaxConnectionsPerUser    int `json:"max_connections_per_user"`
	MaxConnectionsPerDevice  int `json:"max_connections_per_device"`
	MaxRegistrationsPerUser  int `json:"max_registrations_per_user"`
	MaxConnectionsPerSubject int `json:"max_connections_per_subject"`
	// New handshakes per second, before any TLS work
	// (docs/ingress-and-auth.md#handshake-rate).
	HandshakesPerSecond float64 `json:"handshakes_per_second"`
	HandshakesBurst     int     `json:"handshakes_burst"`
}

// Timeouts in seconds. See the package doc for 0 and negatives.
type Timeouts struct {
	HandshakeSeconds         int `json:"handshake_seconds"`
	DialSeconds              int `json:"dial_seconds"`
	OpenSeconds              int `json:"open_seconds"`
	WriteSeconds             int `json:"write_seconds"`
	KeepaliveIntervalSeconds int `json:"keepalive_interval_seconds"`
	KeepaliveTimeoutSeconds  int `json:"keepalive_timeout_seconds"`
	IdleSeconds              int `json:"idle_seconds"`
	StreamIdleSeconds        int `json:"stream_idle_seconds"`
	ShutdownGraceSeconds     int `json:"shutdown_grace_seconds"`
	ShutdownDelaySeconds     int `json:"shutdown_delay_seconds"`
	CertReloadSeconds        int `json:"cert_reload_seconds"`
}

// LogConfig selects log level (debug, info, warn, error) and format
// (json, text).
type LogConfig struct {
	Level  string `json:"level"`
	Format string `json:"format"`
}

// TracingConfig exports spans over OTLP/HTTP to an OpenTelemetry
// Collector. W3C trace context is propagated whether or not it is
// enabled; see docs/observability.md.
type TracingConfig struct {
	Enabled bool `json:"enabled"`
	// Endpoint is the collector's OTLP/HTTP base URL, for example
	// http://otel-collector:4318; /v1/traces is appended.
	Endpoint string `json:"endpoint"`
	// SampleRatio samples the traces that start at relayd (streams whose
	// client sent no sampled traceparent): 0 or absent means 1 (all),
	// negative means none. A client's sampling decision is always
	// followed.
	SampleRatio float64 `json:"sample_ratio"`
	// ServiceName is the service.name resource attribute; default
	// "relayd".
	ServiceName string `json:"service_name"`
	// CAFile verifies an https endpoint instead of the system roots.
	CAFile string `json:"ca_file"`
	// TimeoutSeconds bounds one export request; default 10.
	TimeoutSeconds int `json:"timeout_seconds"`
}

// Ratio returns the effective root sampling ratio.
func (t TracingConfig) Ratio() float64 {
	switch {
	case t.SampleRatio < 0:
		return 0
	case t.SampleRatio == 0:
		return 1
	default:
		return t.SampleRatio
	}
}

// Service returns the effective service name.
func (t TracingConfig) Service() string {
	if t.ServiceName == "" {
		return "relayd"
	}
	return t.ServiceName
}

// Timeout returns the effective export timeout.
func (t TracingConfig) Timeout() time.Duration { return required(t.TimeoutSeconds, 10*time.Second) }

func seconds(v int, def time.Duration) time.Duration {
	switch {
	case v < 0:
		return 0
	case v == 0:
		return def
	default:
		return time.Duration(v) * time.Second
	}
}

// required is seconds for settings that cannot be disabled: zero and
// negative values both mean the default.
func required(v int, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return time.Duration(v) * time.Second
}

func count(v, def int) int {
	switch {
	case v < 0:
		return 0
	case v == 0:
		return def
	default:
		return v
	}
}

func rate(v, def float64) float64 {
	switch {
	case v < 0:
		return 0
	case v == 0:
		return def
	default:
		return v
	}
}

// Effective timeouts. A zero duration means disabled. Handshake, Dial,
// Open, KeepaliveTimeout and ShutdownGrace cannot be disabled.
func (t Timeouts) Handshake() time.Duration { return required(t.HandshakeSeconds, 5*time.Second) }
func (t Timeouts) Dial() time.Duration      { return required(t.DialSeconds, 5*time.Second) }

// Open bounds the whole upstream open: dial, handshake and OPEN_ACK.
func (t Timeouts) Open() time.Duration  { return required(t.OpenSeconds, 10*time.Second) }
func (t Timeouts) Write() time.Duration { return seconds(t.WriteSeconds, 15*time.Second) }
func (t Timeouts) KeepaliveInterval() time.Duration {
	return seconds(t.KeepaliveIntervalSeconds, 30*time.Second)
}
func (t Timeouts) KeepaliveTimeout() time.Duration {
	return required(t.KeepaliveTimeoutSeconds, 15*time.Second)
}
func (t Timeouts) Idle() time.Duration       { return seconds(t.IdleSeconds, 300*time.Second) }
func (t Timeouts) StreamIdle() time.Duration { return seconds(t.StreamIdleSeconds, 0) }
func (t Timeouts) ShutdownGrace() time.Duration {
	return required(t.ShutdownGraceSeconds, 30*time.Second)
}
func (t Timeouts) ShutdownDelay() time.Duration { return seconds(t.ShutdownDelaySeconds, 0) }
func (t Timeouts) CertReload() time.Duration    { return seconds(t.CertReloadSeconds, 60*time.Second) }

// Effective limits. Zero means unlimited/disabled.
func (l Limits) Connections() int      { return count(l.MaxConnections, 10000) }
func (l Limits) ConnectionsPerIP() int { return count(l.MaxConnectionsPerIP, 0) }

// ConnectionsPerUser bounds one signed-token user's connections, across
// its devices. Default 32.
func (l Limits) ConnectionsPerUser() int { return count(l.MaxConnectionsPerUser, 32) }

// ConnectionsPerDevice bounds one device's connections. Default 4: a
// token rotation or a GOAWAY briefly overlaps two.
func (l Limits) ConnectionsPerDevice() int { return count(l.MaxConnectionsPerDevice, 4) }

// RegistrationsPerUser bounds the names one user's connections register,
// counted per connection. Default 256.
func (l Limits) RegistrationsPerUser() int { return count(l.MaxRegistrationsPerUser, 256) }

// ConnectionsPerSubject bounds the connections of any other identity.
// Off by default: a static token is often shared by many processes.
func (l Limits) ConnectionsPerSubject() int { return count(l.MaxConnectionsPerSubject, 0) }

// HandshakesRate bounds how many handshakes start per second, and in a
// burst. Default 500 per second per CPU (GOMAXPROCS), about a sixth of
// what a CPU completes, so that a reconnecting crowd leaves the open
// sessions most of the CPU. The burst defaults to a tenth of a second's
// worth: the handshakes a burst admits run at once, and a second's worth
// held every CPU for about 150 ms (docs/load-tests.md#reconnect-storms).
func (l Limits) HandshakesRate() (float64, int) {
	r := rate(l.HandshakesPerSecond, 500*float64(runtime.GOMAXPROCS(0)))
	return r, count(l.HandshakesBurst, max(1, int(r/10)))
}
func (l Limits) StreamsPerSession() int {
	return count(l.MaxStreamsPerSession, protocol.DefaultMaxStreams)
}
func (l Limits) PayloadBytes() int { return count(l.MaxPayloadBytes, protocol.DefaultMaxPayloadBytes) }
func (l Limits) WindowBytes() int {
	return count(l.StreamWindowBytes, protocol.DefaultStreamWindowBytes)
}
func (l Limits) BufferedBytes() int64 {
	switch {
	case l.MaxBufferedBytes < 0:
		return 0
	case l.MaxBufferedBytes == 0:
		return 1 << 30
	default:
		return l.MaxBufferedBytes
	}
}
func (l Limits) OpensRate() (float64, int) {
	return rate(l.StreamOpensPerSecond, 100), count(l.StreamOpensBurst, 200)
}
func (l Limits) MessagesRate() (float64, int) {
	return rate(l.MessagesPerSecond, 0), count(l.MessagesBurst, 0)
}
func (l Limits) BytesRate() (float64, int) {
	return rate(l.BytesPerSecond, 0), count(l.BytesBurst, 0)
}

// Path returns the file the config was loaded from.
func (c *Config) Path() string { return c.path }

// TokenEntries returns inline tokens plus those from tokens_file.
func (c *Config) TokenEntries() []auth.TokenEntry {
	out := append([]auth.TokenEntry(nil), c.Auth.Tokens...)
	return append(out, c.fileTokens...)
}

// IsYAML reports whether a file is read as YAML: by its .yaml or .yml
// extension. Anything else is JSON.
func IsYAML(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return true
	}
	return false
}

// Load reads, resolves and validates the config at path. A missing or
// unreadable file is an error.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config: a config file is required (use -dev for local development)")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	if IsYAML(path) {
		if data, err = yaml.ToJSON(data); err != nil {
			return nil, fmt.Errorf("config: %s: %w", path, err)
		}
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("config: %s: %w", path, err)
	}
	cfg.path = path
	applyEnv(cfg)
	if err := cfg.Resolve(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Parse decodes JSON strictly: unknown fields and trailing data fail.
func Parse(data []byte) (*Config, error) {
	cfg := &Config{}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if dec.More() {
		return nil, errors.New("parse: trailing data after the config object")
	}
	return cfg, nil
}

// Environment overrides for deployment-specific values.
func applyEnv(c *Config) {
	if v := os.Getenv("RELAYD_LISTEN_ADDR"); v != "" {
		c.ListenAddr = v
	}
	if v := os.Getenv("RELAYD_ADMIN_ADDR"); v != "" {
		c.Admin.Addr = v
	}
	if v := os.Getenv("RELAYD_LOG_LEVEL"); v != "" {
		c.Log.Level = v
	}
}

// Resolve loads secrets referenced by the config: per-target upstream
// tokens and the tokens file.
func (c *Config) Resolve() error {
	for name, t := range c.Targets {
		if t == nil {
			return fmt.Errorf("config: target %q is null", name)
		}
		switch {
		case t.TokenFile != "" && t.TokenEnv != "":
			return fmt.Errorf("config: target %q: set token_file or token_env, not both", name)
		case t.TokenFile != "":
			b, err := os.ReadFile(t.TokenFile)
			if err != nil {
				return fmt.Errorf("config: target %q: read token_file: %w", name, err)
			}
			t.Token = strings.TrimSpace(string(b))
		case t.TokenEnv != "":
			v, ok := os.LookupEnv(t.TokenEnv)
			if !ok {
				return fmt.Errorf("config: target %q: environment variable %s is not set", name, t.TokenEnv)
			}
			t.Token = strings.TrimSpace(v)
		}
	}
	c.fileTokens = nil
	if c.Auth.TokensFile != "" {
		entries, err := auth.LoadTokenFile(c.Auth.TokensFile)
		if err != nil {
			return fmt.Errorf("config: %w", err)
		}
		c.fileTokens = entries
	}
	c.fileRevoked = nil
	if c.Auth.RevokedFile != "" {
		if err := readList(c.Auth.RevokedFile, &c.fileRevoked); err != nil {
			return fmt.Errorf("config: auth.revoked_file: %w", err)
		}
	}
	for i := range c.Auth.Issuers {
		is := &c.Auth.Issuers[i]
		if strings.TrimSpace(is.KeysFile) == "" {
			return fmt.Errorf("config: auth.issuers[%d]: keys_file is required", i)
		}
		keys, err := auth.LoadJWKS(is.KeysFile)
		if err != nil {
			return fmt.Errorf("config: auth.issuers[%d]: %w", i, err)
		}
		is.keys = keys
	}
	return nil
}

// Issuers builds the verifier of signed tokens from auth.issuers, with
// the keys Resolve read.
func (c *Config) Issuers() (*auth.Issuers, error) {
	list := make([]auth.Issuer, 0, len(c.Auth.Issuers))
	for _, is := range c.Auth.Issuers {
		list = append(list, auth.Issuer{Issuer: is.Issuer, Audience: is.Audience, SubjectPrefix: is.SubjectPrefix,
			MaxLifetime: is.MaxLifetime(), Keys: is.keys})
	}
	return auth.NewIssuers(list)
}

// Revocations builds the revocations from auth.revoked and the entries
// Resolve read from auth.revoked_file.
func (c *Config) Revocations() (*auth.Revocations, error) {
	entries := append(append([]RevocationEntry(nil), c.Auth.Revoked...), c.fileRevoked...)
	list := make([]auth.Revocation, 0, len(entries))
	for i, e := range entries {
		r := auth.Revocation{Subject: e.Subject, Device: e.Device}
		if e.IssuedBefore != "" {
			t, err := time.Parse(time.RFC3339, e.IssuedBefore)
			if err != nil {
				return nil, fmt.Errorf("auth: revocation %d (%s): issued_before must be an RFC 3339 time", i, e.Subject)
			}
			r.IssuedBefore = t
		}
		list = append(list, r)
	}
	return auth.NewRevocations(list)
}

// ClusterMembership builds the membership from the cluster section; nil
// without one. Self defaults to the host name.
func (c *Config) ClusterMembership() (*cluster.Membership, error) {
	if c.Cluster == nil {
		return nil, nil
	}
	self := c.Cluster.Self
	if self == "" {
		h, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("cluster: self is not set, and the host name is unknown: %v", err)
		}
		self = h
	}
	members := make([]cluster.Member, 0, len(c.Cluster.Members))
	for _, m := range c.Cluster.Members {
		members = append(members, cluster.Member{ID: m.ID, Addr: m.Addr})
	}
	return cluster.New(self, members)
}

// readList decodes a YAML (.yaml, .yml) or JSON file holding an array
// into v, refusing unknown fields.
func readList(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if IsYAML(path) {
		if data, err = yaml.ToJSON(data); err != nil {
			return err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// clientAuth reports whether native clients must present a credential:
// tokens, signed tokens, or certificates.
func (c *Config) clientAuth() bool {
	return len(c.TokenEntries()) > 0 || len(c.Auth.Issuers) > 0 || (c.TLS != nil && c.TLS.RequireClientCert)
}

// Validate rejects unusable or, outside dev_mode, insecure configs.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("config: "+format, a...)) }
	if strings.TrimSpace(c.ListenAddr) == "" {
		add("listen_addr is required")
	}
	if len(c.Targets) == 0 && len(c.Registration) == 0 {
		add("at least one target or registration rule is required")
	}
	for name, t := range c.Targets {
		if strings.TrimSpace(name) == "" {
			add("target names must not be empty")
		}
		switch {
		case t == nil || (len(t.Addrs) == 0 && t.URL == ""):
			add("target %q: addrs (a native target) or url (an HTTP target) is required", name)
			continue
		case len(t.Addrs) > 0 && t.URL != "":
			add("target %q: set addrs or url, not both", name)
			continue
		case t.IsHTTP():
			errs = append(errs, c.validateHTTPTarget(name, t)...)
		default:
			for _, a := range t.Addrs {
				if _, _, err := net.SplitHostPort(a); err != nil {
					add("target %q: bad address %q: %v", name, a, err)
				}
			}
			if len(t.Methods) > 0 || len(t.Headers) > 0 || t.TokenHeader != "" || t.SystemRoots {
				add("target %q: methods, headers, token_header and system_roots apply to url targets only", name)
			}
		}
		if t.MaxConns < 0 {
			add("target %q: max_conns must not be negative", name)
		}
	}
	if c.HTTP != nil {
		errs = append(errs, c.validateHTTP()...)
	}
	if _, err := c.Issuers(); err != nil && len(c.Auth.Issuers) > 0 {
		add("auth.issuers: %v", strings.TrimPrefix(err.Error(), "auth: "))
	}
	for i, r := range c.Delegation {
		if len(r.Subjects) == 0 {
			add("delegation[%d]: subjects is required", i)
		}
		if len(r.Users) == 0 {
			add("delegation[%d]: users is required", i)
		}
	}
	if _, err := c.Revocations(); err != nil {
		add("auth.revoked: %v", strings.TrimPrefix(err.Error(), "auth: "))
	}
	if _, err := c.ClusterMembership(); err != nil {
		add("%v", err)
	}
	if n := c.Limits.MaxConnectionsPerDevice; n == 1 {
		add("limits.max_connections_per_device must be at least 2: a token rotation overlaps two connections")
	}
	// A signed token names a user under its issuer's prefix: no other
	// identity may live there, and no user may become a delegator.
	for _, is := range c.Auth.Issuers {
		if is.SubjectPrefix == "" {
			continue
		}
		for _, e := range c.TokenEntries() {
			if strings.HasPrefix(e.Subject, is.SubjectPrefix) {
				add("auth.tokens: subject %q is under subject_prefix %q of issuer %q: a signed token could claim it", e.Subject, is.SubjectPrefix, is.Issuer)
			}
		}
		for i, r := range c.Delegation {
			for _, p := range r.Subjects {
				if MayMatchUnder(p, is.SubjectPrefix) {
					add("delegation[%d]: subject %q matches users of issuer %q (subject_prefix %q): users may not act for others", i, p, is.Issuer, is.SubjectPrefix)
				}
			}
		}
	}
	for name := range c.Targets {
		if strings.HasPrefix(name, protocol.ReservedTargetPrefix) {
			add("target %q: names starting with %q are reserved for relayd", name, protocol.ReservedTargetPrefix)
		}
	}
	for i, r := range c.Registration {
		if len(r.Subjects) == 0 {
			add("registration[%d]: subjects is required", i)
		}
		if len(r.Targets) == 0 {
			add("registration[%d]: targets is required", i)
		}
		for _, tg := range r.Targets {
			switch {
			case !protocol.ValidServeName(strings.ReplaceAll(tg, "*", "x")):
				add("registration[%d]: target %q: want 1-%d letters, digits or . _ - : / @, with * patterns, not starting with %q", i, tg, protocol.MaxServeNameLen, protocol.ReservedTargetPrefix)
			case c.Targets[tg] != nil:
				add("registration[%d]: target %q is configured; a configured target cannot be registered", i, tg)
			}
		}
	}
	for _, n := range c.AllowTargets {
		if !strings.Contains(n, "*") && !c.known(n) {
			add("allow_targets: %q is neither a configured target nor a name a registration rule allows", n)
		}
	}
	for i, r := range c.ACL {
		if len(r.Subjects) == 0 {
			add("acl[%d]: subjects is required", i)
		}
		for _, tg := range r.Targets {
			if !strings.Contains(tg, "*") && !c.known(tg) {
				add("acl[%d]: target %q is neither a configured target nor a name a registration rule allows", i, tg)
			}
		}
	}
	if err := (&auth.TokenStore{}).Replace(c.TokenEntries()); err != nil {
		add("auth: %v", err)
	}
	l := c.Limits
	if w := l.StreamWindowBytes; w > 0 && w < protocol.MinStreamWindowBytes {
		add("limits.stream_window_bytes must be at least %d", protocol.MinStreamWindowBytes)
	}
	if p := l.MaxPayloadBytes; p > 1<<30 {
		add("limits.max_payload_bytes must be at most 1 GiB")
	}
	if l.Connections() == 0 && !c.DevMode {
		add("limits.max_connections must not be unlimited outside dev_mode")
	}
	if err := c.TLS.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := c.EgressTLS.Validate(); err != nil {
		errs = append(errs, err)
	}
	if c.EgressTLS != nil && c.EgressTLS.ServerName != "" && len(c.Targets) > 1 {
		add("egress_tls.server_name applies to every target; set targets.<name>.server_name instead")
	}
	switch strings.ToLower(c.Log.Level) {
	case "", "debug", "info", "warn", "error":
	default:
		add("log.level %q: want debug, info, warn or error", c.Log.Level)
	}
	switch strings.ToLower(c.Log.Format) {
	case "", "json", "text":
	default:
		add("log.format %q: want json or text", c.Log.Format)
	}
	if tr := c.Tracing; tr.Enabled {
		u, err := url.Parse(tr.Endpoint)
		switch {
		case strings.TrimSpace(tr.Endpoint) == "":
			add("tracing.endpoint is required when tracing is enabled")
		case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "":
			add("tracing.endpoint %q must be an http or https URL", tr.Endpoint)
		case tr.CAFile != "" && u.Scheme != "https":
			add("tracing.ca_file needs an https endpoint")
		}
		if tr.SampleRatio > 1 {
			add("tracing.sample_ratio must be at most 1")
		}
	}
	if !c.DevMode {
		if c.TLS == nil || !c.TLS.Enabled {
			add("tls.enabled must be true outside dev_mode")
		}
		if c.EgressTLS == nil || !c.EgressTLS.Enabled {
			add("egress_tls.enabled must be true outside dev_mode")
		}
		if !c.clientAuth() {
			add("clients must authenticate outside dev_mode: configure auth.tokens, auth.issuers or tls.require_client_cert")
		}
	}
	return errors.Join(errs...)
}

// validateHTTPTarget checks the fields of a url target.
func (c *Config) validateHTTPTarget(name string, t *Target) []error {
	var errs []error
	add := func(format string, a ...any) {
		errs = append(errs, fmt.Errorf("config: target %q: "+format, append([]any{name}, a...)...))
	}
	u, err := httpmap.ParseTargetURL(t.URL)
	if err != nil {
		add("%v", err)
		return errs
	}
	if u.Scheme != "https" && !c.DevMode {
		add("url must be https outside dev_mode")
	}
	if t.SystemRoots && u.Scheme != "https" {
		add("system_roots needs an https url")
	}
	for m, line := range t.Methods {
		if strings.TrimSpace(m) == "" {
			add("methods: empty method name")
		}
		if _, err := httpmap.ParseRequestLine(line); err != nil {
			add("methods.%s: %v", m, err)
		}
	}
	for _, h := range t.Headers {
		if err := httpmap.CheckPattern(h); err != nil {
			add("headers: %v", err)
		}
	}
	if t.TokenHeader != "" && (!httpmap.ValidName(t.TokenHeader) || (httpmap.Denied(t.TokenHeader) && !strings.EqualFold(t.TokenHeader, "Authorization") && !strings.EqualFold(t.TokenHeader, "X-Api-Key"))) {
		add("token_header %q is not a usable header field name", t.TokenHeader)
	}
	return errs
}

// validateHTTP checks the HTTP edge.
func (c *Config) validateHTTP() []error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("config: http: "+format, a...)) }
	h := c.HTTP
	if _, _, err := net.SplitHostPort(h.ListenAddr); err != nil {
		add("bad listen_addr %q: %v", h.ListenAddr, err)
	}
	if len(h.Routes) == 0 {
		add("at least one route is required")
	}
	mux := http.NewServeMux()
	for i, r := range h.Routes {
		if !c.known(r.Target) {
			add("routes[%d]: target %q is neither a configured target nor a name a registration rule allows", i, r.Target)
		}
		if strings.TrimSpace(r.Method) == "" {
			add("routes[%d]: method is required", i)
		}
		if err := httpmap.RegisterPattern(mux, r.Match, http.NotFoundHandler()); err != nil {
			add("routes[%d]: match %q: %v", i, r.Match, err)
		}
	}
	tlsOn := c.TLS != nil && c.TLS.Enabled
	requireCert := tlsOn && c.TLS.RequireClientCert
	if h.RequireClientCert != nil {
		requireCert = *h.RequireClientCert
		if requireCert && (!tlsOn || strings.TrimSpace(c.TLS.ClientCAFile) == "") {
			add("require_client_cert needs tls enabled with client_ca_file")
		}
	}
	if !c.DevMode && !requireCert && len(c.TokenEntries()) == 0 && len(c.Auth.Issuers) == 0 {
		add("clients must authenticate outside dev_mode: configure auth.tokens, auth.issuers or require client certificates")
	}
	return errs
}

// ServerName returns the name to verify for target name.
func (c *Config) ServerName(name string) string {
	if t := c.Targets[name]; t != nil && t.ServerName != "" {
		return t.ServerName
	}
	if t := c.Targets[name]; t.IsHTTP() {
		if u, err := url.Parse(t.URL); err == nil {
			return u.Hostname()
		}
	}
	if c.EgressTLS != nil && c.EgressTLS.ServerName != "" {
		return c.EgressTLS.ServerName
	}
	return name
}

// DevToken is the well-known development token. Dev mode only.
const DevToken = "test-token"

// Dev returns the built-in development config: plaintext on both legs,
// one echo target, and the well-known test token. It is what `relayd
// -dev` runs; it is rejected by Validate unless DevMode stays true.
func Dev() *Config {
	return &Config{
		DevMode:      true,
		ListenAddr:   "127.0.0.1:9000",
		Admin:        AdminConfig{Addr: "127.0.0.1:9090"},
		Auth:         AuthConfig{Tokens: []auth.TokenEntry{{Subject: "dev", SHA256: auth.HashToken(DevToken)}}},
		Targets:      map[string]*Target{"echo": {Addrs: []string{"127.0.0.1:9001"}, Token: DevToken}},
		AllowTargets: []string{"echo"},
		Log:          LogConfig{Level: "info", Format: "text"},
	}
}
