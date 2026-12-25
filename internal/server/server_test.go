package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLoadConfigFromEnv(t *testing.T) {
	t.Setenv("GOPHKEEPER_DATABASE_DSN", "postgres://user:pass@localhost:5432/gophkeeper")
	t.Setenv("GOPHKEEPER_JWT_SECRET", "0123456789abcdef")
	t.Setenv("GOPHKEEPER_TOKEN_TTL", "12h")
	t.Setenv("GOPHKEEPER_ADDR", ":9443")
	t.Setenv("GOPHKEEPER_TLS_CERT", "cert.pem")
	t.Setenv("GOPHKEEPER_TLS_KEY", "key.pem")

	cfg, err := LoadConfigFromEnv()

	if err != nil {
		t.Fatalf("LoadConfigFromEnv failed: %v", err)
	}

	if cfg.Addr != ":9443" || cfg.TokenTTL != 12*time.Hour {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	t.Setenv("GOPHKEEPER_TOKEN_TTL", "not-a-duration")

	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatalf("expected error for invalid GOPHKEEPER_TOKEN_TTL")
	}
}

func TestConfigValidate(t *testing.T) {
	valid := Config{
		Addr:        ":8443",
		DatabaseDSN: "postgres://localhost/db",
		JWTSecret:   "0123456789abcdef",
		TLSCertFile: "cert.pem",
		TLSKeyFile:  "key.pem",
	}

	if err := valid.Validate(); err != nil {
		t.Fatalf("unexpected error for valid config: %v", err)
	}

	invalidCases := []Config{
		{Addr: "", DatabaseDSN: "dsn", JWTSecret: "0123456789abcdef", TLSCertFile: "cert.pem", TLSKeyFile: "key.pem"},
		{Addr: ":8443", DatabaseDSN: "", JWTSecret: "0123456789abcdef", TLSCertFile: "cert.pem", TLSKeyFile: "key.pem"},
		{Addr: ":8443", DatabaseDSN: "dsn", JWTSecret: "short", TLSCertFile: "cert.pem", TLSKeyFile: "key.pem"},
		{Addr: ":8443", DatabaseDSN: "dsn", JWTSecret: "0123456789abcdef"},
		{Addr: ":8443", DatabaseDSN: "dsn", JWTSecret: "0123456789abcdef", TLSCertFile: "cert.pem"},
		{Addr: ":8443", DatabaseDSN: "dsn", JWTSecret: "0123456789abcdef", TLSKeyFile: "key.pem"},
	}

	for _, c := range invalidCases {
		if err := c.Validate(); err == nil {
			t.Fatalf("expected error for config %+v", c)
		}
	}
}

func TestHeartzAndGracefulShutdown(t *testing.T) {
	router := NewRouter(nil, nil, nil)
	rec := httptest.NewRecorder()

	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/heartz", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /heartz, got %d", rec.Code)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := New(Config{Addr: ln.Addr().String()}, router)

	done := make(chan error, 1)

	go func() {
		done <- srv.Serve(ctx, ln)
	}()

	resp, err := http.Get("http://" + ln.Addr().String() + "/heartz")
	if err != nil {
		cancel()
		t.Fatalf("GET /heartz failed: %v", err)
	}

	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve returned error on graceful shutdown: %v", err)
	}
}
