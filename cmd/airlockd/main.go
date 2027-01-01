// Command airlockd is the Airlock control plane daemon.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/axliupore/airlock/internal/control/api"
	"github.com/axliupore/airlock/internal/control/reconcile"
	"github.com/axliupore/airlock/internal/control/service"
	"github.com/axliupore/airlock/internal/control/store"
	"github.com/axliupore/airlock/internal/control/token"
	"github.com/axliupore/airlock/internal/guard/llm"
	"github.com/axliupore/airlock/internal/obs"
	rootstore "github.com/axliupore/airlock/internal/store"
	"github.com/axliupore/airlock/internal/store/blob"
)

func envOr(flagVal, env, def string) string {
	if flagVal != "" {
		return flagVal
	}
	if v := os.Getenv(env); v != "" {
		return v
	}
	return def
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isWildcardAddr reports whether addr binds every interface. Wildcard binds
// must never be treated as loopback (an empty host means "all interfaces").
func isWildcardAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsUnspecified()
}

func main() {
	var (
		listenAddr   = flag.String("listen", "127.0.0.1:8080", "listen address")
		dbURL        = flag.String("database-url", "", "Postgres DSN (env AIRLOCK_DATABASE_URL)")
		workerToken  = flag.String("worker-token", "", "bootstrap worker token (env AIRLOCK_WORKER_TOKEN)")
		jwtKeyPath   = flag.String("jwt-key", "", "Ed25519 private key PEM path (env AIRLOCK_JWT_KEY_PATH; empty = generate per boot in state dir)")
		stateDir     = flag.String("state-dir", "", "state directory for generated jwt key (default /var/lib/airlock)")
		blobDir      = flag.String("blob-dir", "", "local blob store directory (env AIRLOCK_BLOB_DIR, default /var/lib/airlock/blobs)")
		blobBackend  = flag.String("blob-backend", "", "blob backend: local (default) or s3 (env AIRLOCK_BLOB_BACKEND)")
		s3Endpoint   = flag.String("s3-endpoint", "", "S3 endpoint, e.g. http://127.0.0.1:9000 (env AIRLOCK_S3_ENDPOINT)")
		s3Bucket     = flag.String("s3-bucket", "", "S3 bucket (env AIRLOCK_S3_BUCKET)")
		s3Region     = flag.String("s3-region", "", "S3 region (env AIRLOCK_S3_REGION, default us-east-1)")
		s3AccessKey  = flag.String("s3-access-key-id", "", "S3 access key id (env AIRLOCK_S3_ACCESS_KEY_ID)")
		s3SecretKey  = flag.String("s3-secret-access-key", "", "S3 secret access key (env AIRLOCK_S3_SECRET_ACCESS_KEY)")
		s3Prefix     = flag.String("s3-prefix", "", "object key prefix (env AIRLOCK_S3_PREFIX)")
		s3Vhost      = flag.Bool("s3-virtual-host", false, "use virtual-host bucket addressing instead of path style")
		tlsCert      = flag.String("tls-cert", "", "TLS certificate path")
		tlsKey       = flag.String("tls-key", "", "TLS private key path")
		migrate      = flag.Bool("migrate", true, "apply embedded migrations on startup")
		reconcileSec = flag.Int("reconcile-interval", 5, "reconcile loop interval seconds")
		metricsPub   = flag.Bool("metrics-public", false, "expose GET /metrics without authentication (not recommended outside a private scrape network)")
	)
	flag.Parse()
	dsn := envOr(*dbURL, "AIRLOCK_DATABASE_URL", "")
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "airlockd: --database-url or AIRLOCK_DATABASE_URL is required")
		os.Exit(2)
	}
	bootstrap := envOr(*workerToken, "AIRLOCK_WORKER_TOKEN", "")
	if bootstrap == "" {
		fmt.Fprintln(os.Stderr, "airlockd: --worker-token or AIRLOCK_WORKER_TOKEN is required")
		os.Exit(2)
	}
	if (!isLoopbackAddr(*listenAddr) || isWildcardAddr(*listenAddr)) && (*tlsCert == "" || *tlsKey == "") {
		fmt.Fprintln(os.Stderr, "airlockd: refusing plaintext HTTP on non-loopback address; provide --tls-cert and --tls-key or bind 127.0.0.1")
		os.Exit(2)
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		fmt.Fprintln(os.Stderr, "airlockd: --tls-cert and --tls-key must both be set")
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *migrate {
		if err := rootstore.MigrateUp(ctx, dsn); err != nil {
			fmt.Fprintf(os.Stderr, "airlockd: migrate: %v\n", err)
			os.Exit(1)
		}
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlockd: open store: %v\n", err)
		os.Exit(1)
	}
	defer st.Close()

	keyPath := envOr(*jwtKeyPath, "AIRLOCK_JWT_KEY_PATH", "")
	if keyPath == "" {
		sd := envOr(*stateDir, "AIRLOCK_STATE_DIR", "/var/lib/airlock")
		if err := os.MkdirAll(sd, 0o700); err != nil {
			fmt.Fprintf(os.Stderr, "airlockd: state dir %s: %v\n", sd, err)
			os.Exit(1)
		}
		keyPath = sd + "/jwt-ed25519.pem"
	}
	signer, err := token.LoadOrGenerateSigner(keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlockd: jwt key: %v\n", err)
		os.Exit(1)
	}
	var blobStore blob.Store
	switch strings.ToLower(envOr(*blobBackend, "AIRLOCK_BLOB_BACKEND", "local")) {
	case "s3":
		cfg := blob.S3Config{
			Endpoint:        envOr(*s3Endpoint, "AIRLOCK_S3_ENDPOINT", ""),
			Bucket:          envOr(*s3Bucket, "AIRLOCK_S3_BUCKET", ""),
			Region:          envOr(*s3Region, "AIRLOCK_S3_REGION", ""),
			AccessKeyID:     envOr(*s3AccessKey, "AIRLOCK_S3_ACCESS_KEY_ID", ""),
			SecretAccessKey: envOr(*s3SecretKey, "AIRLOCK_S3_SECRET_ACCESS_KEY", ""),
			UsePathStyle:    !*s3Vhost,
			Prefix:          *s3Prefix,
		}
		s3Store, berr := blob.NewS3(cfg)
		if berr != nil {
			fmt.Fprintf(os.Stderr, "airlockd: blob store s3: %v\n", berr)
			os.Exit(1)
		}
		blobStore = s3Store
	default:
		blobDirVal := envOr(*blobDir, "AIRLOCK_BLOB_DIR", "/var/lib/airlock/blobs")
		local, berr := blob.NewLocal(blobDirVal)
		if berr != nil {
			fmt.Fprintf(os.Stderr, "airlockd: blob store: %v\n", berr)
			os.Exit(1)
		}
		blobStore = local
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	metrics := obs.NewRegistry()
	svc := service.New(st, signer, service.NewHTTPWorkerClient(), metrics, service.Config{})
	svc.Blob = blobStore
	// Optional LLM risk reviewer (OpenAI-compatible). When unset, policies
	// requesting LLM review fail closed according to llm_review.on_error.
	if baseURL := os.Getenv("AIRLOCK_LLM_BASE_URL"); baseURL != "" {
		model := os.Getenv("AIRLOCK_LLM_MODEL")
		if model == "" {
			model = "gpt-4o-mini"
		}
		svc.Guard.LLM = llm.NewClient(llm.Config{
			BaseURL: baseURL, Model: model, APIKey: os.Getenv("AIRLOCK_LLM_API_KEY"),
			Timeout: 4 * time.Second, Cache: llm.NewMemoryCache(24 * time.Hour),
			CacheEnabled: true, Metrics: metrics,
		})
	}
	srv := api.NewServer(svc, api.Config{WorkerBootstrapToken: bootstrap, Logger: logger, MetricsPublic: *metricsPub})
	httpServer := &http.Server{Addr: *listenAddr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	// CP reconcile loop: offline workers, creating timeout, expired leases,
	// TTL expiry, reservation/idempotency reaping (default every 5s).
	go (&reconcile.Loop{
		Reaper: svc, Interval: time.Duration(*reconcileSec) * time.Second,
		Logger: logger, Metrics: metrics,
	}).Run(ctx)

	errCh := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			errCh <- httpServer.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			log.Printf("airlockd: listening on http://%s (loopback dev mode)", *listenAddr)
			errCh <- httpServer.ListenAndServe()
		}
	}()
	select {
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpServer.Shutdown(shCtx)
		cancel()
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "airlockd: server: %v\n", err)
			os.Exit(1)
		}
	}
}
