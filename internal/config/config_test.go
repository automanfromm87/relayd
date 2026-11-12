package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"relayd/internal/auth"
	"relayd/internal/yaml"
)

var yamlToJSON = yaml.ToJSON

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func prodConfig(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	caPath, certPath, keyPath := writeTestCerts(t, dir)
	body := `{
  "listen_addr": ":9000",
  "auth": {"tokens": [{"subject": "agent", "sha256": "` + auth.HashToken("secret") + `"}]},
  "targets": {"echo": "echo:9001", "llm": {"addrs": ["10.0.0.1:9001", "10.0.0.2:9001"], "server_name": "llm.internal", "token_env": "TEST_LLM_TOKEN", "max_conns": 8}},
  "allow_targets": ["echo", "llm"],
  "acl": [{"subjects": ["agent"], "targets": ["echo"]}],
  "tls": {"enabled": true, "cert_file": "` + certPath + `", "key_file": "` + keyPath + `", "client_ca_file": "` + caPath + `", "require_client_cert": true},
  "egress_tls": {"enabled": true, "cert_file": "` + certPath + `", "key_file": "` + keyPath + `", "ca_file": "` + caPath + `"}
}`
	return dir, write(t, dir, "relayd.json", body)
}

func TestLoadProductionConfig(t *testing.T) {
	t.Setenv("TEST_LLM_TOKEN", "upstream-secret\n")
	_, path := prodConfig(t)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Targets["echo"].Addrs; len(got) != 1 || got[0] != "echo:9001" {
		t.Fatalf("string target form: %v", got)
	}
	llm := cfg.Targets["llm"]
	if len(llm.Addrs) != 2 || llm.Token != "upstream-secret" || llm.MaxConns != 8 {
		t.Fatalf("object target form: %+v", llm)
	}
	if cfg.ServerName("llm") != "llm.internal" || cfg.ServerName("echo") != "echo" {
		t.Fatal("server name defaults to the logical target name")
	}
	if cfg.Timeouts.Open() != 10*time.Second || cfg.Timeouts.StreamIdle() != 0 || cfg.Limits.Connections() != 10000 {
		t.Fatal("defaults")
	}
}

func TestLoadFailsClosed(t *testing.T) {
	t.Setenv("TEST_LLM_TOKEN", "x")
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("a missing config file must be an error, never a fallback to defaults")
	}
	if _, err := Load(""); err == nil {
		t.Fatal("an empty path must be an error")
	}
	dir, path := prodConfig(t)
	good, _ := os.ReadFile(path)

	mutate := func(from, to string) string {
		if !strings.Contains(string(good), from) {
			t.Fatalf("fixture does not contain %q", from)
		}
		return write(t, dir, "m.json", strings.Replace(string(good), from, to, 1))
	}
	for name, p := range map[string]string{
		"typo in a field name":       mutate(`"require_client_cert"`, `"require_client_certs"`),
		"tls disabled":               mutate(`"tls": {"enabled": true`, `"tls": {"enabled": false`),
		"egress tls disabled":        mutate(`"egress_tls": {"enabled": true`, `"egress_tls": {"enabled": false`),
		"allow unknown target":       mutate(`"allow_targets": ["echo", "llm"]`, `"allow_targets": ["ech0"]`),
		"bad token hash":             mutate(`"sha256": "`, `"sha256": "zz`),
		"acl unknown target":         mutate(`"targets": ["echo"]}`, `"targets": ["nope"]}`),
		"bad address":                mutate(`"echo:9001"`, `"echo"`),
		"unknown target field":       mutate(`"max_conns": 8`, `"max_conns": 8, "maxconns": 1`),
		"global server_name":         mutate(`"ca_file": "`, `"server_name": "echo", "ca_file": "`),
		"unlimited connections":      mutate(`"listen_addr": ":9000",`, `"listen_addr": ":9000", "limits": {"max_connections": -1},`),
		"tracing without endpoint":   mutate(`"listen_addr": ":9000",`, `"listen_addr": ":9000", "tracing": {"enabled": true},`),
		"tracing endpoint not a URL": mutate(`"listen_addr": ":9000",`, `"listen_addr": ":9000", "tracing": {"enabled": true, "endpoint": "collector:4318"},`),
		"tracing ratio above 1":      mutate(`"listen_addr": ":9000",`, `"listen_addr": ":9000", "tracing": {"enabled": true, "endpoint": "http://c:4318", "sample_ratio": 2},`),
		"tracing ca without https":   mutate(`"listen_addr": ":9000",`, `"listen_addr": ":9000", "tracing": {"enabled": true, "endpoint": "http://c:4318", "ca_file": "ca.crt"},`),
		"tracing typo":               mutate(`"listen_addr": ":9000",`, `"listen_addr": ":9000", "tracing": {"enabled": true, "endpoint": "http://c:4318", "sample_rate": 0.5},`),
	} {
		if _, err := Load(p); err == nil {
			t.Errorf("%s: want a load error", name)
		}
	}
	// No client authentication at all outside dev mode.
	noAuth := mutate(`"require_client_cert": true`, `"require_client_cert": false`)
	noAuthBody, _ := os.ReadFile(noAuth)
	stripped := strings.Replace(string(noAuthBody), `"auth": {"tokens": [{"subject": "agent", "sha256": "`+auth.HashToken("secret")+`"}]},`, "", 1)
	if _, err := Load(write(t, dir, "noauth.json", stripped)); err == nil || !strings.Contains(err.Error(), "authenticate") {
		t.Fatalf("no client auth: got %v", err)
	}
	os.Unsetenv("TEST_LLM_TOKEN")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "TEST_LLM_TOKEN") {
		t.Fatalf("missing token_env: got %v", err)
	}
}

func TestDevConfig(t *testing.T) {
	cfg := Dev()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("dev config must validate: %v", err)
	}
	cfg.DevMode = false
	if err := cfg.Validate(); err == nil {
		t.Fatal("the dev config must not validate without dev_mode")
	}
}

func TestDurationConvention(t *testing.T) {
	to := Timeouts{IdleSeconds: -1, KeepaliveIntervalSeconds: 7}
	if to.Idle() != 0 || to.KeepaliveInterval() != 7*time.Second || to.Write() != 15*time.Second {
		t.Fatalf("0 = default, negative = disabled: %v %v %v", to.Idle(), to.KeepaliveInterval(), to.Write())
	}
	l := Limits{StreamOpensPerSecond: -1, MaxBufferedBytes: -1, HandshakesPerSecond: -1}
	if r, _ := l.OpensRate(); r != 0 || l.BufferedBytes() != 0 {
		t.Fatal("negative disables limits")
	}
	if r, _ := l.HandshakesRate(); r != 0 {
		t.Fatalf("handshakes_per_second -1 must be unlimited, got %v", r)
	}
	// The handshake rate scales with the CPUs by default; the burst is a
	// tenth of a second's worth.
	if r, burst := (Limits{}).HandshakesRate(); r != 500*float64(runtime.GOMAXPROCS(0)) || burst != int(r/10) {
		t.Fatalf("default handshake rate %v, burst %d", r, burst)
	}
	if r, burst := (Limits{HandshakesPerSecond: 50, HandshakesBurst: 7}).HandshakesRate(); r != 50 || burst != 7 {
		t.Fatalf("handshake rate %v, burst %d, want 50 and 7", r, burst)
	}
	tr := TracingConfig{}
	if tr.Ratio() != 1 || tr.Service() != "relayd" || tr.Timeout() != 10*time.Second {
		t.Fatalf("tracing defaults: %v %q %v", tr.Ratio(), tr.Service(), tr.Timeout())
	}
	if (TracingConfig{SampleRatio: -1}).Ratio() != 0 || (TracingConfig{SampleRatio: 0.25}).Ratio() != 0.25 {
		t.Fatal("tracing ratio: negative samples nothing, a value in (0, 1] is kept")
	}
	// Timeouts that cannot be disabled take the default for negatives.
	// A negative shutdown grace used to become 0, and the drain was then
	// forced after 5 s (forceMargin).
	neg := Timeouts{HandshakeSeconds: -1, DialSeconds: -1, OpenSeconds: -1, KeepaliveTimeoutSeconds: -1, ShutdownGraceSeconds: -1}
	if neg.Handshake() != 5*time.Second || neg.Dial() != 5*time.Second || neg.Open() != 10*time.Second ||
		neg.KeepaliveTimeout() != 15*time.Second || neg.ShutdownGrace() != 30*time.Second {
		t.Fatalf("negative must mean the default: %v %v %v %v %v",
			neg.Handshake(), neg.Dial(), neg.Open(), neg.KeepaliveTimeout(), neg.ShutdownGrace())
	}
}

func TestTokensFile(t *testing.T) {
	t.Setenv("TEST_LLM_TOKEN", "x")
	dir, path := prodConfig(t)
	tf := write(t, dir, "tokens.json", `[{"subject":"from-file","sha256":"`+auth.HashToken("f")+`"}]`)
	body, _ := os.ReadFile(path)
	p := write(t, dir, "with-file.json", strings.Replace(string(body), `"auth": {`, `"auth": {"tokens_file": "`+tf+`", `, 1))
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.TokenEntries()); n != 2 {
		t.Fatalf("inline + file tokens: %d", n)
	}
}

// The production fixture as YAML, with an HTTP edge and HTTP targets:
// the same strict rules apply, and the result matches the JSON form.
func yamlConfig(t *testing.T, dir string) string {
	t.Helper()
	caPath, certPath, keyPath := writeTestCerts(t, dir)
	return `# relayd, YAML form
listen_addr: ":9000"
auth:
  tokens:
  - subject: agent
    sha256: "` + auth.HashToken("secret") + `"
targets:
  echo: echo:9001
  llm:
    addrs: [10.0.0.1:9001, 10.0.0.2:9001]
    server_name: llm.internal
    token_env: TEST_LLM_TOKEN
    max_conns: 8
  openai:
    url: https://api.openai.com
    system_roots: true
    token_env: TEST_LLM_TOKEN
    headers: [OpenAI-Beta, "x-ratelimit-*"]
  tools: https://tools.internal/mcp
allow_targets: [echo, llm, openai, tools]
acl:
- subjects: [agent]
  targets: [echo]
http:
  listen_addr: ":8443"
  require_client_cert: false
  routes:
  - {match: POST /v1/chat/completions, target: openai, method: chat.completions}
  - match: /mcp
    target: tools
    method: mcp
tls:
  enabled: true
  cert_file: ` + certPath + `
  key_file: ` + keyPath + `
  client_ca_file: ` + caPath + `
  require_client_cert: true
  min_version: 1.3
egress_tls:
  enabled: true
  cert_file: ` + certPath + `
  key_file: ` + keyPath + `
  ca_file: ` + caPath + `
`
}

func TestLoadYAML(t *testing.T) {
	t.Setenv("TEST_LLM_TOKEN", "upstream-secret")
	dir := t.TempDir()
	path := write(t, dir, "relayd.yaml", yamlConfig(t, dir))
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TLS.MinVersion != "1.3" || cfg.Targets["llm"].Token != "upstream-secret" || cfg.Targets["echo"].Addrs[0] != "echo:9001" {
		t.Fatalf("decoded %+v", cfg)
	}
	if tools := cfg.Targets["tools"]; !tools.IsHTTP() || tools.URL != "https://tools.internal/mcp" || cfg.ServerName("tools") != "tools.internal" {
		t.Fatalf("a URL string is an HTTP target: %+v", tools)
	}
	if h := cfg.HTTP; h == nil || len(h.Routes) != 2 || h.Routes[1].Match != "/mcp" || h.RequireClientCert == nil || *h.RequireClientCert {
		t.Fatalf("http: %+v", cfg.HTTP)
	}
	// The same content as JSON loads to the same config.
	raw, _ := os.ReadFile(path)
	j, err := yamlToJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	fromJSON, err := Load(write(t, dir, "relayd.json", string(j)))
	if err != nil {
		t.Fatal(err)
	}
	fromJSON.path, cfg.path = "", ""
	if !reflect.DeepEqual(fromJSON, cfg) {
		t.Fatal("YAML and JSON forms differ")
	}
	// YAML syntax errors name the line.
	bad := write(t, dir, "bad.yaml", "listen_addr: \":9000\"\ntargets:\n\techo: x\n")
	if _, err := Load(bad); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("got %v", err)
	}
}

func TestHTTPValidation(t *testing.T) {
	t.Setenv("TEST_LLM_TOKEN", "x")
	dir := t.TempDir()
	good := yamlConfig(t, dir)
	if _, err := Load(write(t, dir, "good.yaml", good)); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ from, to, msg string }{
		"unknown target":     {"target: openai, method", "target: nope, method", `target "nope" is neither a configured target nor a name a registration rule allows`},
		"no method":          {", method: chat.completions}", "}", "method is required"},
		"conflicting routes": {"  - match: /mcp\n", "  - match: POST /v1/chat/completions\n", "conflicts"},
		"spaces in pattern":  {"match: /mcp", "match: GET x /mcp", "no other spaces"},
		"plain http url":     {"tools: https://tools.internal/mcp", "tools: http://tools.internal/mcp", "must be https outside dev_mode"},
		"url and addrs":      {"    system_roots: true\n", "    system_roots: true\n    addrs: [x:1]\n", "not both"},
		"denied header":      {"[OpenAI-Beta,", "[Authorization,", "never crosses the relay"},
		"bad request line":   {"    system_roots: true\n", "    system_roots: true\n    methods: {chat: post /x}\n", "want \"METHOD /path\""},
		"native with fields": {"    max_conns: 8\n", "    max_conns: 8\n    headers: [X-A]\n", "apply to url targets only"},
	} {
		if !strings.Contains(good, tc.from) {
			t.Fatalf("%s: fixture lacks %q", name, tc.from)
		}
		_, err := Load(write(t, dir, "m.yaml", strings.Replace(good, tc.from, tc.to, 1)))
		if err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.msg)
		}
	}
	// Without tokens, HTTP clients that need no certificate would be
	// anonymous outside dev_mode.
	cfg, err := Load(write(t, dir, "good.yaml", good))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Auth.Tokens = nil
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "http: clients must authenticate") {
		t.Fatalf("anonymous HTTP edge: %v", err)
	}
	cfg, _ = Load(write(t, dir, "good.yaml", good))
	cfg.HTTP.Routes = nil
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "at least one route") {
		t.Fatalf("no routes: %v", err)
	}
}

// Registration rules need subjects and valid target patterns, never name
// a configured target, and make their names addressable: allow_targets,
// ACL rules and routes may name them, and a relay may have no configured
// target at all.
func TestRegistrationValidation(t *testing.T) {
	base := func() *Config {
		c := Dev()
		c.Targets = map[string]*Target{"echo": {Addrs: []string{"127.0.0.1:9001"}}}
		c.Registration = []RegistrationRule{{Subjects: []string{"svc-*"}, Targets: []string{"local.*", "search"}}}
		c.AllowTargets = []string{"echo", "search", "local.files", "local.*"}
		c.ACL = []ACLRule{{Subjects: []string{"agent"}, Targets: []string{"search", "local.files"}}}
		c.HTTP = &HTTPConfig{ListenAddr: "127.0.0.1:0", Routes: []HTTPRoute{{Match: "POST /search", Target: "search", Method: "query"}}}
		return c
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("registrable names must be addressable: %v", err)
	}
	only := base()
	only.Targets = nil
	only.AllowTargets = []string{"search"}
	if err := only.Validate(); err != nil {
		t.Fatalf("registration rules alone are enough: %v", err)
	}
	only.Registration = nil
	only.AllowTargets, only.ACL, only.HTTP = nil, nil, nil
	if err := only.Validate(); err == nil || !strings.Contains(err.Error(), "at least one target or registration rule") {
		t.Fatalf("neither targets nor rules: %v", err)
	}
	for name, tc := range map[string]struct {
		mutate func(*Config)
		msg    string
	}{
		"no subjects":       {func(c *Config) { c.Registration[0].Subjects = nil }, "registration[0]: subjects is required"},
		"no targets":        {func(c *Config) { c.Registration[0].Targets = nil }, "registration[0]: targets is required"},
		"invalid name":      {func(c *Config) { c.Registration[0].Targets = []string{"bad name"} }, `registration[0]: target "bad name": want`},
		"configured target": {func(c *Config) { c.Registration[0].Targets = []string{"echo"} }, `target "echo" is configured; a configured target cannot be registered`},
		"allow unknown":     {func(c *Config) { c.AllowTargets = []string{"nope"} }, `allow_targets: "nope" is neither a configured target`},
		"acl unknown":       {func(c *Config) { c.ACL[0].Targets = []string{"remote.files"} }, `acl[0]: target "remote.files" is neither`},
		"route unknown":     {func(c *Config) { c.HTTP.Routes[0].Target = "nope" }, `routes[0]: target "nope" is neither`},
	} {
		c := base()
		tc.mutate(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.msg)
		}
	}
}

// Signed-token issuers need a readable JWKS of public keys, an audience
// and a subject prefix; delegation rules need subjects and users; names
// starting with "relayd." are relayd's own. Issuers count as client
// authentication in production.
// MayMatchUnder agrees with Match: a pattern may match a name under a
// prefix exactly when some such name matches it. Checked exhaustively on
// short names over a small alphabet.
func TestMayMatchUnder(t *testing.T) {
	var names []string
	var grow func(string)
	grow = func(s string) {
		names = append(names, s)
		if len(s) < 6 {
			grow(s + "a")
			grow(s + "b")
		}
	}
	grow("")
	var patterns []string
	var pat func(string)
	pat = func(s string) {
		patterns = append(patterns, s)
		if len(s) < 4 {
			for _, c := range []string{"a", "b", "*"} {
				pat(s + c)
			}
		}
	}
	pat("")
	for _, p := range patterns {
		for _, prefix := range []string{"", "a", "ab", "ba", "aab"} {
			want := false
			for _, n := range names {
				if strings.HasPrefix(n, prefix) && Match(p, n) {
					want = true
					break
				}
			}
			if got := MayMatchUnder(p, prefix); got != want {
				t.Errorf("MayMatchUnder(%q, %q) = %v, want %v", p, prefix, got, want)
			}
		}
	}
}

func TestIssuerAndDelegationValidation(t *testing.T) {
	dir := t.TempDir()
	x := "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" // 32 bytes, base64url
	jwks := write(t, dir, "keys.json", `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"`+x+`"}]}`)
	base := func() *Config {
		c := Dev()
		c.Auth.Issuers = []IssuerConfig{{Issuer: "https://platform.test", Audience: "relayd", KeysFile: jwks, SubjectPrefix: "user:"}}
		c.Delegation = []DelegationRule{{Subjects: []string{"platform"}, Users: []string{"user:*"}}}
		return c
	}
	c := base()
	if err := c.Resolve(); err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	is, err := c.Issuers()
	if err != nil || is.Len() != 1 || c.Auth.Issuers[0].MaxLifetime() != time.Hour {
		t.Fatalf("issuers %v, err %v", is, err)
	}

	for name, tc := range map[string]struct {
		mutate func(*Config)
		msg    string
	}{
		"no keys file": {func(c *Config) { c.Auth.Issuers[0].KeysFile = "" }, "keys_file is required"},
		"missing file": {func(c *Config) { c.Auth.Issuers[0].KeysFile = filepath.Join(dir, "nope.json") }, "read keys file"},
		"a private key": {func(c *Config) {
			c.Auth.Issuers[0].KeysFile = write(t, dir, "priv.json", `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"`+x+`","d":"`+x+`"}]}`)
		}, "private key"},
	} {
		c := base()
		tc.mutate(c)
		if err := c.Resolve(); err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.msg)
		}
	}
	for name, tc := range map[string]struct {
		mutate func(*Config)
		msg    string
	}{
		"no prefix":               {func(c *Config) { c.Auth.Issuers[0].SubjectPrefix = "" }, "subject_prefix is required"},
		"no audience":             {func(c *Config) { c.Auth.Issuers[0].Audience = "" }, "audience is required"},
		"issuer twice":            {func(c *Config) { c.Auth.Issuers = append(c.Auth.Issuers, c.Auth.Issuers[0]) }, "listed twice"},
		"delegation, no users":    {func(c *Config) { c.Delegation[0].Users = nil }, "delegation[0]: users is required"},
		"delegation, no subjects": {func(c *Config) { c.Delegation[0].Subjects = nil }, "delegation[0]: subjects is required"},
		"a reserved target":       {func(c *Config) { c.Targets["relayd.registry"] = &Target{Addrs: []string{"127.0.0.1:1"}} }, "reserved for relayd"},
		"a reserved registration": {func(c *Config) {
			c.Registration = []RegistrationRule{{Subjects: []string{"s"}, Targets: []string{"relayd.x"}}}
		}, `target "relayd.x": want`},
		"users as delegators":  {func(c *Config) { c.Delegation[0].Subjects = []string{"user:*"} }, "users may not act for others"},
		"everyone a delegator": {func(c *Config) { c.Delegation[0].Subjects = []string{"*"} }, "users may not act for others"},
		"a delegator user":     {func(c *Config) { c.Delegation[0].Subjects = []string{"user:ops"} }, "users may not act for others"},
		"a token under a prefix": {func(c *Config) {
			c.Auth.Tokens = append(c.Auth.Tokens, auth.TokenEntry{Subject: "user:admin", SHA256: auth.HashToken("x")})
		}, "a signed token could claim it"},
		"a revocation without a subject": {func(c *Config) { c.Auth.Revoked = []RevocationEntry{{Device: "laptop"}} }, "auth.revoked: revocation 0: subject is required"},
		"a revocation with a bad time": {func(c *Config) {
			c.Auth.Revoked = []RevocationEntry{{Subject: "user:a", IssuedBefore: "yesterday"}}
		}, "issued_before must be an RFC 3339 time"},
		"one connection per device": {func(c *Config) { c.Limits.MaxConnectionsPerDevice = 1 }, "at least 2"},
		"self not a member": {func(c *Config) {
			c.Cluster = &ClusterConfig{Self: "r9", Members: []ClusterMember{{ID: "r0", Addr: "relay-0:9000"}}}
		}, `self "r9" is not a member`},
		"a member without a port": {func(c *Config) {
			c.Cluster = &ClusterConfig{Self: "r0", Members: []ClusterMember{{ID: "r0", Addr: "relay-0"}}}
		}, "not host:port"},
		"overlapping prefixes": {func(c *Config) {
			c.Auth.Issuers = append(c.Auth.Issuers, c.Auth.Issuers[0])
			c.Auth.Issuers[1].Issuer, c.Auth.Issuers[1].SubjectPrefix = "https://other.test", "user:eu:"
		}, "overlap"},
	} {
		c := base()
		if err := c.Resolve(); err != nil {
			t.Fatal(err)
		}
		tc.mutate(c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.msg) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.msg)
		}
	}

	// Revocations from a file, appended to the inline ones; the cluster's
	// self defaults to the host name.
	revoked := write(t, dir, "revoked.yaml", "- {subject: \"user:a\", device: laptop}\n- {subject: \"user:b\", issued_before: \"2026-11-12T10:00:00Z\"}\n")
	withFile := base()
	withFile.Auth.Revoked = []RevocationEntry{{Subject: "agent-x"}}
	withFile.Auth.RevokedFile = revoked
	host, _ := os.Hostname()
	withFile.Cluster = &ClusterConfig{Members: []ClusterMember{{ID: host, Addr: "relay-0:9000"}, {ID: "other", Addr: "relay-1:9000"}}}
	if err := withFile.Resolve(); err != nil {
		t.Fatal(err)
	}
	if err := withFile.Validate(); err != nil {
		t.Fatal(err)
	}
	if r, err := withFile.Revocations(); err != nil || r.Len() != 3 {
		t.Fatalf("revocations: %v %v", r.Len(), err)
	}
	if m, err := withFile.ClusterMembership(); err != nil || m.Self().ID != host || m.Len() != 2 {
		t.Fatalf("membership: %v %v", m, err)
	}
	withFile.Auth.RevokedFile = write(t, dir, "bad.yaml", "- {subject: a, unknown: 1}\n")
	if err := withFile.Resolve(); err == nil || !strings.Contains(err.Error(), "auth.revoked_file") {
		t.Fatalf("an unknown field in the revocations file: %v", err)
	}

	prod := base()
	prod.DevMode = false
	if err := prod.Resolve(); err != nil {
		t.Fatal(err)
	}
	if err := prod.Validate(); err != nil && strings.Contains(err.Error(), "clients must authenticate") {
		t.Fatalf("issuers are client authentication: %v", err)
	}
}
