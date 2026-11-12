package sdk

import (
	"crypto/tls"

	"relayd/internal/config"
)

// ClientTLS builds the TLS configuration for connecting to relayd.
//   - caFile verifies relayd's certificate. It is required: verification
//     is never skipped.
//   - certFile and keyFile, when given, present a client certificate
//     (mutual TLS).
//   - serverName overrides the name verified in relayd's certificate.
//     When empty, Dial verifies the host part of ClientConfig.Addr.
func ClientTLS(caFile, certFile, keyFile, serverName string) (*tls.Config, error) {
	return config.ClientTLSConfig(certFile, keyFile, caFile, serverName)
}

// ServerTLS builds the TLS configuration for a target.
//   - certFile and keyFile are the target's certificate.
//   - clientCAFile, when given, requires relayd to present a client
//     certificate signed by it (mutual TLS).
func ServerTLS(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	c := &config.TLSConfig{
		Enabled: true, CertFile: certFile, KeyFile: keyFile,
		ClientCAFile: clientCAFile, RequireClientCert: clientCAFile != "", MinVersion: "1.2",
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c.ServerConfig()
}
