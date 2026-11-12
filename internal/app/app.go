// Package app assembles relayd from a validated config: listeners,
// TLS, authentication, policy, limits, the upstream pool, the relay and
// the admin endpoints. cmd/apps/relayd only parses flags and signals;
// tests run the exact same assembly.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"relayd/internal/admin"
	"relayd/internal/auth"
	"relayd/internal/cluster"
	"relayd/internal/config"
	"relayd/internal/egress"
	"relayd/internal/httpedge"
	"relayd/internal/ingress"
	"relayd/internal/metrics"
	"relayd/internal/protocol"
	"relayd/internal/relay"
	"relayd/internal/routing"
	"relayd/internal/session"
	"relayd/internal/tracing"
	"relayd/internal/transport"
)

// App is an assembled relay with its listeners bound.
type App struct {
	Metrics *metrics.Relay

	cfg        *config.Config
	version    string
	logger     *slog.Logger
	level      *slog.LevelVar
	tokens     *auth.TokenStore
	creds      *auth.Verifier                     // tokens, signed-token issuers and revocations: what both listeners authenticate with
	members    atomic.Pointer[cluster.Membership] // nil: a single relay
	ingressTLS *config.Reloadable
	egressTLS  *config.Reloadable
	pool       *egress.Pool
	relay      *relay.Server
	ingress    *ingress.Server
	ln         transport.Listener
	edge       *httpedge.Server // nil without the HTTP edge
	httpSrv    *http.Server
	httpLn     net.Listener
	admin      *admin.Server
	exporter   *tracing.Exporter // nil without tracing
	ready      atomic.Bool
	reloads    chan struct{}
}

// ParseLevel maps a config log level to slog.
func ParseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func targetSpec(cfg *config.Config, name string, t *config.Target) egress.TargetSpec {
	return egress.TargetSpec{
		Name: name, Addrs: t.Addrs, ServerName: cfg.ServerName(name), Token: t.Token, MaxConns: t.MaxConns,
		URL: t.URL, Methods: t.Methods, Headers: t.Headers, TokenHeader: t.TokenHeader, SystemRoots: t.SystemRoots,
	}
}

func targetSpecs(cfg *config.Config) []egress.TargetSpec {
	specs := make([]egress.TargetSpec, 0, len(cfg.Targets))
	for name, t := range cfg.Targets {
		specs = append(specs, targetSpec(cfg, name, t))
	}
	return specs
}

func newLimiter(l config.Limits) *routing.Limiter {
	or, ob := l.OpensRate()
	mr, mb := l.MessagesRate()
	br, bb := l.BytesRate()
	return &routing.Limiter{
		Opens:    routing.NewBuckets(or, ob, nil),
		Messages: routing.NewBuckets(mr, mb, nil),
		Bytes:    routing.NewBuckets(br, bb, nil),
	}
}

// New assembles the relay and binds its listeners. level, when set,
// receives log level changes on reload.
func New(cfg *config.Config, version string, logger *slog.Logger, level *slog.LevelVar) (*App, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, version: version, logger: logger, level: level, reloads: make(chan struct{}, 1)}
	budget := session.NewBudget(cfg.Limits.BufferedBytes())
	a.Metrics = metrics.NewRelay(version, budget.Used)
	a.Metrics.Draining.With().Set(0) // a sample from the start, so "== 0" matches before shutdown
	var err error
	if a.tokens, err = auth.NewTokenStore(cfg.TokenEntries()); err != nil {
		return nil, err
	}
	issuers, err := cfg.Issuers()
	if err != nil {
		return nil, err
	}
	a.creds = auth.NewVerifier(a.tokens, issuers)
	revoked, err := cfg.Revocations()
	if err != nil {
		return nil, err
	}
	a.creds.SetRevocations(revoked)
	members, err := cfg.ClusterMembership()
	if err != nil {
		return nil, err
	}
	a.members.Store(members)
	if cfg.TLS != nil && cfg.TLS.Enabled {
		if a.ingressTLS, err = config.NewServerTLS(cfg.TLS); err != nil {
			return nil, err
		}
		a.Metrics.CertExpiry.With("ingress").Set(a.ingressTLS.NotAfter().Unix())
	}
	if cfg.EgressTLS != nil && cfg.EgressTLS.Enabled {
		if a.egressTLS, err = config.NewClientTLS(cfg.EgressTLS); err != nil {
			return nil, err
		}
		a.Metrics.CertExpiry.With("egress").Set(a.egressTLS.NotAfter().Unix())
	}

	t := cfg.Timeouts
	settings := protocol.Settings{
		MaxPayloadBytes:   cfg.Limits.PayloadBytes(),
		StreamWindowBytes: cfg.Limits.WindowBytes(),
		MaxStreams:        cfg.Limits.StreamsPerSession(),
		KeepaliveSeconds:  int(t.KeepaliveInterval() / time.Second),
	}
	sessCfg := session.Config{
		MaxStreams:        settings.MaxStreams,
		RecvWindow:        settings.StreamWindowBytes,
		KeepaliveInterval: t.KeepaliveInterval(),
		KeepaliveTimeout:  t.KeepaliveTimeout(),
		IdleTimeout:       t.Idle(),
		WriteTimeout:      t.Write(),
		Budget:            budget,
	}
	dialer := &egress.TCPDialer{Timeout: t.Dial()}
	var httpTLS func() *tls.Config
	if a.egressTLS != nil {
		dialer.TLS = a.egressTLS.Current
		httpTLS = a.egressTLS.Current
	}
	a.pool = egress.NewPool(egress.Options{
		Dialer: dialer, HandshakeTimeout: t.Handshake(), Agent: "relayd/" + version,
		Settings: settings, Session: sessCfg, Metrics: a.Metrics, Logger: logger,
		HTTPTLS: httpTLS, DialTimeout: t.Dial(),
	}, targetSpecs(cfg))
	tracer, err := a.newTracer()
	if err != nil {
		return nil, err
	}
	a.relay = relay.New(relay.Options{
		Pool:        a.pool,
		Limiter:     newLimiter(cfg.Limits),
		Policy:      routing.NewPolicy(routing.RulesOf(cfg)),
		OpenTimeout: t.Open(),
		StreamIdle:  t.StreamIdle(),
		Metrics:     a.Metrics,
		Logger:      logger,
		Tracer:      tracer,
	})
	a.relay.SetCluster(members)
	handshakes, handshakesBurst := cfg.Limits.HandshakesRate()
	a.ingress = ingress.New(ingress.Options{
		Authenticator: a.creds, Handler: a.relay, Registry: registry{a}, HandshakeTimeout: t.Handshake(),
		Settings: settings, Session: sessCfg,
		MaxConns: cfg.Limits.Connections(), MaxConnsPerIP: cfg.Limits.ConnectionsPerIP(),
		HandshakeRate: handshakes, HandshakeBurst: handshakesBurst,
		Quotas: ingress.Quotas{
			PerUser: cfg.Limits.ConnectionsPerUser(), PerDevice: cfg.Limits.ConnectionsPerDevice(),
			RegistrationsPerUser: cfg.Limits.RegistrationsPerUser(), PerSubject: cfg.Limits.ConnectionsPerSubject(),
		},
		Recheck: a.creds.Recheck, Place: a.place,
		ShutdownGrace: t.ShutdownGrace(), Server: "relayd/" + version, Metrics: a.Metrics, Logger: logger,
	})
	if a.ingressTLS != nil {
		a.ln, err = transport.ListenTLS(cfg.ListenAddr, a.ingressTLS.ServerConfig())
	} else {
		a.ln, err = transport.Listen(cfg.ListenAddr)
	}
	if err != nil {
		a.stopExporter(time.Second)
		return nil, err
	}
	if cfg.HTTP != nil {
		if err := a.newHTTPEdge(settings.MaxStreams); err != nil {
			_ = a.ln.Close()
			a.stopExporter(time.Second)
			return nil, err
		}
	}
	if cfg.Admin.Addr != "" {
		a.admin, err = admin.Start(admin.Options{Addr: cfg.Admin.Addr, Registry: a.Metrics.Registry, Ready: a.ready.Load, Pprof: cfg.Admin.Pprof, Logger: logger})
		if err != nil {
			_ = a.ln.Close()
			if a.httpLn != nil {
				_ = a.httpLn.Close()
			}
			a.stopExporter(time.Second)
			return nil, fmt.Errorf("admin listener: %w", err)
		}
	}
	return a, nil
}

// place keeps a user's devices with the user's home relay: a device that
// registers anywhere else is sent there (wrong_relay). Other connections
// may use any relay.
func (a *App) place(id auth.Identity, serve []string) error {
	if id.Device == "" || len(serve) == 0 {
		return nil
	}
	home, local := a.members.Load().Local(id.Subject)
	if local {
		return nil
	}
	return protocol.WrongRelay(home.Addr, "%q is served by relay %s", id.Subject, home.ID)
}

// registry admits services' connections (ingress.Registry): the relay
// authorizes their names against the policy in force, and the pool
// opens streams on them.
type registry struct{ a *App }

func (r registry) Authorize(id auth.Identity, names []string) error {
	return r.a.relay.AuthorizeServe(id, names)
}

// Register checks the names again once the connection is an instance: a
// reload between the handshake and now has swapped the policy before it
// revoked, so this check or the revocation sees the registration, and
// none escapes a withdrawn rule.
func (r registry) Register(sess *session.Session, names []string) func() {
	release := r.a.pool.Register(sess, names)
	if r.a.relay.AuthorizeServe(sess.Identity(), names) != nil {
		release()
		r.a.drainRevoked(sess)
	}
	return release
}

// newHTTPEdge binds the HTTP edge: routes to the relay, the client
// token store, the ingress certificate (with HTTP/2), and the connection
// limit applied to this listener on its own.
func (a *App) newHTTPEdge(maxStreams int) error {
	cfg, t := a.cfg, a.cfg.Timeouts
	edge, err := httpedge.New(httpedge.Options{
		Routes: edgeRoutes(cfg.HTTP), Relay: a.relay, Authenticator: a.creds, MaxBody: cfg.Limits.PayloadBytes(),
		WriteTimeout: t.Write(), Metrics: a.Metrics, Logger: a.logger,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.HTTP.ListenAddr)
	if err != nil {
		return fmt.Errorf("http listener: %w", err)
	}
	ln = httpedge.LimitListener(ln, cfg.Limits.Connections(), a.Metrics, a.logger)
	if a.ingressTLS != nil {
		ln = tls.NewListener(ln, a.httpTLSConfig())
	}
	a.edge, a.httpLn = edge, ln
	a.httpSrv = &http.Server{
		Handler:           edge,
		ReadHeaderTimeout: t.Handshake(),
		IdleTimeout:       t.Idle(),
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          httpedge.ErrorLog(a.logger, a.Metrics),
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: maxStreams},
	}
	return nil
}

func edgeRoutes(h *config.HTTPConfig) []httpedge.Route {
	routes := make([]httpedge.Route, len(h.Routes))
	for i, r := range h.Routes {
		routes[i] = httpedge.Route{Pattern: r.Match, Target: r.Target, Method: r.Method}
	}
	return routes
}

// httpTLSConfig serves the ingress certificate in force on the HTTP
// edge, offering HTTP/2, with http.require_client_cert overriding
// tls.require_client_cert.
func (a *App) httpTLSConfig() *tls.Config {
	require := a.cfg.TLS.RequireClientCert
	if r := a.cfg.HTTP.RequireClientCert; r != nil {
		require = *r
	}
	protos := []string{"h2", "http/1.1"}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: protos,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			c := a.ingressTLS.Current().Clone()
			c.NextProtos = protos
			switch {
			case require:
				c.ClientAuth = tls.RequireAndVerifyClientCert
			case c.ClientCAs != nil:
				c.ClientAuth = tls.VerifyClientCertIfGiven
			default:
				c.ClientAuth = tls.NoClientCert
			}
			return c, nil
		},
	}
}

// HTTPAddr returns the bound HTTP edge address, or nil without one.
func (a *App) HTTPAddr() net.Addr {
	if a.httpLn == nil {
		return nil
	}
	return a.httpLn.Addr()
}

// newTracer builds the tracer and its OTLP exporter when tracing is
// enabled; without it the relay still propagates trace context.
func (a *App) newTracer() (*tracing.Tracer, error) {
	tc := a.cfg.Tracing
	if !tc.Enabled {
		return nil, nil
	}
	tlsCfg, err := tc.ClientTLS()
	if err != nil {
		return nil, err
	}
	resource := []tracing.Attr{tracing.String("service.name", tc.Service()), tracing.String("service.version", a.version)}
	if host, err := os.Hostname(); err == nil {
		resource = append(resource, tracing.String("service.instance.id", host))
	}
	exp, err := tracing.NewExporter(tracing.ExporterOptions{
		Endpoint: tc.Endpoint, TLS: tlsCfg, Timeout: tc.Timeout(), Resource: resource,
		Scope: "relayd", ScopeVersion: a.version,
		Result:     func(result string, n int) { a.Metrics.TraceSpans.With(result).Add(uint64(n)) },
		Logger:     a.logger,
		Suppressed: a.Metrics.LogsSuppressed.With("tracing").Inc,
	})
	if err != nil {
		return nil, err
	}
	a.exporter = exp
	// Every result is reported from the start, so a first drop is a
	// visible increase rather than a new series.
	for _, r := range []string{tracing.ResultExported, tracing.ResultQueueFull, tracing.ResultExportFailed} {
		a.Metrics.TraceSpans.With(r)
	}
	return tracing.NewTracer(tc.Ratio(), exp.Export), nil
}

// stopExporter sends the spans still queued, for at most d.
func (a *App) stopExporter(d time.Duration) {
	if a.exporter == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	_ = a.exporter.Shutdown(ctx)
}

// Addr returns the bound data-plane address.
func (a *App) Addr() net.Addr { return a.ln.Addr() }

// AdminAddr returns the bound admin address, or nil when disabled.
func (a *App) AdminAddr() net.Addr {
	if a.admin == nil {
		return nil
	}
	return a.admin.Addr()
}

// Ready reports whether the relay accepts new work.
func (a *App) Ready() bool { return a.ready.Load() }

// Reload asks Run to reload tokens, policy and registration rules,
// upstream credentials, HTTP target settings and routes, log level and
// certificates (SIGHUP).
func (a *App) Reload() {
	select {
	case a.reloads <- struct{}{}:
	default:
	}
}

// Run serves until ctx ends, then shuts down gracefully: readiness off,
// shutdown_delay, GOAWAY and drain up to shutdown_grace, then upstream
// connections close.
func (a *App) Run(ctx context.Context) error {
	t := a.cfg.Timeouts
	loopCtx, stopLoop := context.WithCancel(context.Background())
	defer stopLoop()
	go a.reloadLoop(loopCtx, t.CertReload())

	names := make([]string, 0, len(a.cfg.Targets))
	for n := range a.cfg.Targets {
		names = append(names, n)
	}
	sort.Strings(names)
	httpAddr := ""
	if a.httpLn != nil {
		httpAddr = a.httpLn.Addr().String()
	}
	args := []any{"addr", a.ln.Addr().String(), "version", a.version, "tls", a.ingressTLS != nil,
		"egress_tls", a.egressTLS != nil, "targets", names, "registration_rules", len(a.cfg.Registration),
		"admin", a.cfg.Admin.Addr, "dev_mode", a.cfg.DevMode, "tracing", a.exporter != nil, "http", httpAddr}
	if r, burst := a.cfg.Limits.HandshakesRate(); r > 0 {
		args = append(args, "handshakes_per_second", r, "handshakes_burst", burst)
	}
	if m := a.members.Load(); m != nil {
		args = append(args, "cluster_self", m.Self().ID, "cluster_members", m.Len())
	}
	a.logger.Info("relayd listening", args...)
	// Ready before the shutdown watcher starts, so an early signal can
	// only ever turn readiness off, never be overwritten by startup.
	a.ready.Store(true)

	serveCtx, stopServe := context.WithCancel(context.Background())
	defer stopServe()
	go func() {
		select {
		case <-ctx.Done():
		case <-serveCtx.Done():
			return
		}
		a.ready.Store(false)
		a.Metrics.Draining.With().Set(1)
		a.logger.Info("shutdown requested", "grace", t.ShutdownGrace().String(), "delay", t.ShutdownDelay().String())
		if d := t.ShutdownDelay(); d > 0 {
			time.Sleep(d) // let load balancers observe /readyz first
		}
		stopServe()
	}()

	serveDone := make(chan error, 1)
	go func() { serveDone <- a.ingress.Serve(serveCtx, a.ln) }()
	httpFailed := make(chan error, 1)
	if a.httpSrv != nil {
		go func() {
			if err := a.httpSrv.Serve(a.httpLn); !errors.Is(err, http.ErrServerClosed) {
				httpFailed <- fmt.Errorf("http listener: %w", err)
			}
		}()
	}
	var serveErr error
	select {
	case serveErr = <-serveDone:
		a.stopHTTP(0)
	case serveErr = <-httpFailed:
		a.logger.Error("http listener failed; shutting down", "err", serveErr)
		a.ready.Store(false)
		stopServe()
		_ = a.drainAll(serveDone, t.ShutdownGrace())
	case <-serveCtx.Done():
		serveErr = a.drainAll(serveDone, t.ShutdownGrace())
	}
	a.ready.Store(false)
	// The last spans go out while the upstream connections drain, so the
	// flush adds nothing to the shutdown bound.
	flushed := make(chan struct{})
	go func() {
		a.stopExporter(2 * time.Second)
		close(flushed)
	}()
	poolCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	a.pool.Close(poolCtx)
	cancel()
	if a.admin != nil {
		actx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = a.admin.Shutdown(actx)
		cancel()
	}
	<-flushed
	a.logger.Info("relayd stopped")
	return serveErr
}

// drainAll drains both listeners at once, within the same bound.
func (a *App) drainAll(serveDone <-chan error, grace time.Duration) error {
	httpDrained := make(chan struct{})
	go func() {
		a.stopHTTP(grace)
		close(httpDrained)
	}()
	err := a.awaitDrain(serveDone, grace)
	<-httpDrained
	return err
}

// stopHTTP drains the HTTP edge: no new connections, idle ones closed,
// requests in flight given up to grace; then the rest are cut, which
// cancels their streams, and their relay work is waited for.
func (a *App) stopHTTP(grace time.Duration) {
	if a.httpSrv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	if err := a.httpSrv.Shutdown(ctx); err != nil {
		a.logger.Warn("http drain overran shutdown_grace; closing connections")
		_ = a.httpSrv.Close()
	}
	done := make(chan struct{})
	go func() {
		a.edge.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(forceMargin):
		a.logger.Error("http stream handlers did not exit")
	}
}

// forceMargin is how long past shutdown_grace the drain may take before
// upstream connections are closed underneath stuck stream handlers, and
// how long they then get to exit.
const forceMargin = 5 * time.Second

// awaitDrain waits for the ingress drain. Past grace+forceMargin, a
// stream handler is stuck on its upstream side (for example a target
// that stopped reading): closing the upstream connections releases it,
// so shutdown is always bounded.
func (a *App) awaitDrain(serveDone <-chan error, grace time.Duration) error {
	timer := time.NewTimer(grace + forceMargin)
	defer timer.Stop()
	select {
	case err := <-serveDone:
		return err
	case <-timer.C:
	}
	a.logger.Warn("drain overran shutdown_grace; closing upstream connections")
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // reset upstream streams immediately
	a.pool.Close(ctx)
	timer.Reset(forceMargin)
	select {
	case err := <-serveDone:
		return err
	case <-timer.C:
		return errors.New("shutdown: stream handlers did not exit")
	}
}

func (a *App) reloadLoop(ctx context.Context, certEvery time.Duration) {
	var tick <-chan time.Time
	if certEvery > 0 {
		t := time.NewTicker(certEvery)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.reloads:
			a.reloadCerts(true)
			a.reloadConfig()
		case <-tick:
			a.reloadCerts(false)
		}
	}
}

func (a *App) reloadCerts(force bool) {
	for _, r := range []struct {
		role string
		rl   *config.Reloadable
	}{{"ingress", a.ingressTLS}, {"egress", a.egressTLS}} {
		if r.rl == nil {
			continue
		}
		changed, err := r.rl.Reload(force)
		switch {
		case err != nil:
			a.Metrics.ConfigReloads.With("cert_error").Inc()
			a.logger.Error("certificate reload failed; keeping the previous certificate", "role", r.role, "err", err)
		case changed:
			a.Metrics.ConfigReloads.With("cert_ok").Inc()
			a.Metrics.CertExpiry.With(r.role).Set(r.rl.NotAfter().Unix())
			a.logger.Info("certificate loaded", "role", r.role, "not_after", r.rl.NotAfter())
		}
	}
}

func (a *App) reloadConfig() {
	if a.cfg.Path() == "" {
		return // -dev has no file to reload
	}
	next, err := config.Load(a.cfg.Path())
	var rules map[string]*egress.HTTPRules
	var routes *httpedge.Routes
	var issuers *auth.Issuers
	var revoked *auth.Revocations
	var members *cluster.Membership
	if err == nil {
		issuers, err = next.Issuers()
	}
	if err == nil {
		revoked, err = next.Revocations()
	}
	if err == nil {
		members, err = next.ClusterMembership()
	}
	if err == nil {
		rules, err = a.compileTargetRules(next)
	}
	if err == nil {
		routes, err = a.compileRoutes(next)
	}
	if err != nil {
		a.Metrics.ConfigReloads.With("error").Inc()
		a.logger.Error("config reload failed; keeping the running config", "err", err)
		return
	}
	if err := a.tokens.Replace(next.TokenEntries()); err != nil {
		a.Metrics.ConfigReloads.With("error").Inc()
		a.logger.Error("token reload failed; keeping the running tokens", "err", err)
		return
	}
	a.creds.SetIssuers(issuers)
	a.creds.SetRevocations(revoked)
	policy := routing.NewPolicy(routing.RulesOf(next))
	a.relay.SetPolicy(policy)
	a.revokeRegistrations(policy)
	// After the credentials, the policy and the membership: a session
	// whose credential no longer holds ends now, and a device whose user
	// moved to another relay is sent there.
	a.members.Store(members)
	a.relay.SetCluster(members)
	ended, moved := a.ingress.Recheck()
	for name, t := range next.Targets {
		a.pool.SetToken(name, t.Token)
	}
	for _, name := range slices.Sorted(maps.Keys(rules)) {
		if changed := a.pool.SetHTTPRules(name, rules[name]); len(changed) > 0 {
			a.logger.Info("http target settings reloaded", "target", name, "fields", changed)
		}
	}
	// After the policy and the targets, so a new route serves under both.
	if routes != nil {
		if c := a.edge.SetRoutes(routes); c != (httpedge.RouteChanges{}) {
			a.logger.Info("http routes reloaded", "routes", routes.Len(), "added", c.Added, "removed", c.Removed, "changed", c.Changed)
		}
	}
	if a.level != nil {
		a.level.Set(ParseLevel(next.Log.Level))
	}
	if changed := restartOnly(a.cfg, next); len(changed) > 0 {
		a.logger.Warn("config reloaded, but these settings only take effect after a restart", "fields", changed)
	}
	a.Metrics.ConfigReloads.With("ok").Inc()
	a.logger.Info("config reloaded", "tokens", a.tokens.Len(), "issuers", issuers.Len(), "revocations", revoked.Len(),
		"cluster_members", members.Len(), "sessions_revoked", ended, "sessions_moved", moved)
}

// revokeRegistrations drops the registrations policy no longer allows.
// Their connections are drained as at shutdown: GOAWAY, then the streams
// open on them get the shutdown grace to finish. The service,
// registering again, is refused with a clear error.
func (a *App) revokeRegistrations(policy *routing.Policy) {
	revoked := a.pool.Revoke(func(id auth.Identity, name string) bool { return policy.AllowServe(id, name) == nil })
	for _, sess := range revoked {
		a.drainRevoked(sess)
	}
}

// drainRevoked logs a revoked registration and drains its connection,
// which no longer gets new streams.
func (a *App) drainRevoked(sess *session.Session) {
	a.logger.Warn("service registration revoked", "session", sess.ID(), "subject", sess.Identity().Subject,
		"remote", sess.RemoteAddr().String())
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), a.cfg.Timeouts.ShutdownGrace())
		defer cancel()
		sess.Drain(ctx, protocol.NewErrorInfo(protocol.CodeForbidden, "registration revoked"))
	}()
}

// compileTargetRules builds the reloaded methods, headers and token_header
// of the running HTTP targets. A target whose url the same edit changes
// is left out: its new settings wait for the restart that applies the
// url, so they never apply to a service they were not written for.
func (a *App) compileTargetRules(next *config.Config) (map[string]*egress.HTTPRules, error) {
	out := map[string]*egress.HTTPRules{}
	for name, t := range next.Targets {
		if old := a.cfg.Targets[name]; !t.IsHTTP() || old == nil || old.URL != t.URL {
			continue
		}
		r, err := egress.CompileHTTPRules(targetSpec(next, name, t))
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", name, err)
		}
		out[name] = r
	}
	return out, nil
}

// compileRoutes builds the reloaded HTTP routes, or returns nil when they
// wait for a restart: the HTTP edge is added or removed, or a route names
// a target the running relay does not have yet. Requests then keep
// reaching the running routes' targets instead of failing.
func (a *App) compileRoutes(next *config.Config) (*httpedge.Routes, error) {
	if a.edge == nil || next.HTTP == nil || len(newRouteTargets(a.cfg, next)) > 0 {
		return nil, nil
	}
	return a.edge.Compile(edgeRoutes(next.HTTP))
}

// newRouteTargets lists the targets that next's routes name and that the
// relay started from old does not have; configured targets need a
// restart. A name next lets services register needs none.
func newRouteTargets(old, next *config.Config) []string {
	var out []string
	if next.HTTP == nil {
		return out
	}
	for _, r := range next.HTTP.Routes {
		if old.Targets[r.Target] == nil && !next.Registrable(r.Target) && !slices.Contains(out, r.Target) {
			out = append(out, r.Target)
		}
	}
	return out
}

// restartOnly lists changed settings that a reload cannot apply.
func restartOnly(old, next *config.Config) []string {
	var out []string
	cmp := func(name string, x, y any) {
		if !reflect.DeepEqual(x, y) {
			out = append(out, name)
		}
	}
	cmp("dev_mode", old.DevMode, next.DevMode)
	cmp("listen_addr", old.ListenAddr, next.ListenAddr)
	cmp("admin", old.Admin, next.Admin)
	cmp("limits", old.Limits, next.Limits)
	cmp("timeouts", old.Timeouts, next.Timeouts)
	cmp("tls", old.TLS, next.TLS)
	cmp("egress_tls", old.EgressTLS, next.EgressTLS)
	cmp("log.format", old.Log.Format, next.Log.Format)
	cmp("tracing", old.Tracing, next.Tracing)
	switch {
	case (old.HTTP == nil) != (next.HTTP == nil):
		out = append(out, "http")
	case old.HTTP != nil:
		cmp("http.listen_addr", old.HTTP.ListenAddr, next.HTTP.ListenAddr)
		cmp("http.require_client_cert", old.HTTP.RequireClientCert, next.HTTP.RequireClientCert)
		if len(newRouteTargets(old, next)) > 0 {
			out = append(out, "http.routes")
		}
	}
	shape := func(c *config.Config) map[string][]string {
		m := map[string][]string{}
		for n, t := range c.Targets {
			m[n] = append(append([]string(nil), t.Addrs...), t.ServerName, fmt.Sprint(t.MaxConns),
				t.URL, fmt.Sprint(t.SystemRoots))
		}
		return m
	}
	cmp("targets", shape(old), shape(next))
	return out
}
