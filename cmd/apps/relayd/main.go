// Command relayd is the relay server binary. It parses flags and
// signals; internal/app assembles everything else.
//
// Signals: SIGTERM/SIGINT start a graceful shutdown (readiness off,
// optional delay, GOAWAY, drain up to shutdown_grace); a second signal
// exits immediately. SIGHUP reloads tokens, ACLs, allow-lists,
// registration rules, upstream credentials, HTTP target rules and routes,
// log level and certificates without a restart.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"relayd/internal/app"
	"relayd/internal/auth"
	"relayd/internal/config"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	configPath := flag.String("config", "", "config file (required unless -dev)")
	dev := flag.Bool("dev", false, "run the built-in development config: plaintext, token \"test-token\", target echo=127.0.0.1:9001 (override with RELAYD_ECHO_ADDR). Never in production.")
	check := flag.Bool("check-config", false, "validate the config and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	hashToken := flag.Bool("hash-token", false, "read a token from stdin and print its sha256 for auth.tokens")
	flag.Parse()

	switch {
	case *showVersion:
		fmt.Println("relayd", version)
		return
	case *hashToken:
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(os.Stderr, "relayd: read token from stdin:", err)
			os.Exit(1)
		}
		fmt.Println(auth.HashToken(strings.TrimRight(line, "\r\n")))
		return
	}
	cfg, err := loadConfig(*configPath, *dev)
	if err != nil {
		fmt.Fprintln(os.Stderr, "relayd:", err)
		os.Exit(1)
	}
	if *check {
		if err := cfg.CheckTLS(); err != nil {
			fmt.Fprintln(os.Stderr, "relayd:", err)
			os.Exit(1)
		}
		fmt.Println("relayd: config OK")
		return
	}

	level := new(slog.LevelVar)
	level.Set(app.ParseLevel(cfg.Log.Level))
	opts := &slog.HandlerOptions{Level: level}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, opts))
	if strings.EqualFold(cfg.Log.Format, "text") {
		logger = slog.New(slog.NewTextHandler(os.Stdout, opts))
	}
	slog.SetDefault(logger)
	if cfg.DevMode {
		logger.Warn("DEV MODE: plaintext and test credentials may be in use; never run this in production")
	}

	a, err := app.New(cfg, version, logger, level)
	if err != nil {
		logger.Error("startup failed", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop() // restore default handling: a second signal exits immediately
	}()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			a.Reload()
		}
	}()
	if err := a.Run(ctx); err != nil {
		logger.Error("relayd stopped with error", "err", err)
		os.Exit(1)
	}
}

func loadConfig(path string, dev bool) (*config.Config, error) {
	switch {
	case dev && path != "":
		return nil, errors.New("-dev and -config are mutually exclusive (set dev_mode in the file instead)")
	case dev:
		cfg := config.Dev()
		if v := os.Getenv("RELAYD_LISTEN_ADDR"); v != "" {
			cfg.ListenAddr = v
		}
		if v := os.Getenv("RELAYD_ECHO_ADDR"); v != "" {
			cfg.Targets["echo"].Addrs = []string{v}
		}
		return cfg, cfg.Validate()
	case path == "":
		return nil, errors.New("a config file is required: -config <file> (or -dev for local development)")
	default:
		return config.Load(path)
	}
}
