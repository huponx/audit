// Package appconfig is the environment configuration of the audit API and of its worker.
package appconfig

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/huponx/audit/internal/blob"
	"github.com/huponx/gocommon/config"
)

// Retention bounds shared by the API (validation of SetRetention) and the worker (the purge).
type Retention struct {
	// MinDays is the shortest retention an administrator can set.
	MinDays int `env:"AUDIT_RETENTION_MIN_DAYS" envDefault:"7"`
	// MaxDays is the longest one (0 is "for ever", which needs allow_forever in the database).
	MaxDays int `env:"AUDIT_RETENTION_MAX_DAYS" envDefault:"3650"`
}

// Audit is the configuration of the gRPC API. Every variable has the prefix AUDIT_ except the shared blocks of
// gocommon (HOST, PORT, LOG_*, POSTGRES_*, METRICS_ADDR, GRPC_TLS_*).
type Audit struct {
	config.Log
	config.Postgres
	config.Metrics
	config.GRPCTLS
	Retention
	// Where the files of the exports are kept (AUDIT_EXPORT_STORAGE: db, fs or s3).
	blob.Config

	Host            string        `env:"HOST" envDefault:"0.0.0.0"`
	Port            int           `env:"PORT" envDefault:"9090"`
	ShutdownTimeout time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"15s"`

	// Issuer, JWKSURL and AuthAudience verify the tokens identity issues for this service.
	Issuer       string `env:"AUDIT_ISSUER,required"`
	JWKSURL      string `env:"AUDIT_JWKS_URL,required"`
	AuthAudience string `env:"AUDIT_AUTH_AUDIENCE" envDefault:"audit"`

	// PseudonymKey keys the HMAC that turns a user id into actor_ref (the part of the hash chain that stands for the
	// user). The actor_ref of an event is part of its hash, so a key is never dropped while events made with it exist:
	// to rotate, put the old key in PseudonymKeyPrevious (README, "Rotating the pseudonym key").
	PseudonymKey string `env:"AUDIT_PSEUDONYM_KEY,required"`
	// PseudonymKeyPrevious lists, separated by commas, the keys used before a rotation: they only verify old events.
	PseudonymKeyPrevious string `env:"AUDIT_PSEUDONYM_KEY_PREVIOUS"`

	// IdentityAddr is where the permissions of this service are registered (permissions.proto), as the service
	// itself (a client with the role service_registrar). Empty: not registered, a warning is logged.
	IdentityAddr           string        `env:"AUDIT_IDENTITY_ADDR"`
	IdentityInsecure       bool          `env:"AUDIT_IDENTITY_INSECURE" envDefault:"true"`
	IdentityAudience       string        `env:"AUDIT_IDENTITY_AUDIENCE" envDefault:"identity"`
	TokenURL               string        `env:"AUDIT_TOKEN_URL"`
	ClientID               string        `env:"AUDIT_CLIENT_ID"`
	ClientSecret           string        `env:"AUDIT_CLIENT_SECRET"`
	PermissionsSyncTimeout time.Duration `env:"PERMISSIONS_SYNC_TIMEOUT" envDefault:"2m"`

	// WorkspaceAddr is the workspace service, asked whether the caller owns or administers a workspace
	// (ListWorkspaceEvents, exports of a workspace). The call is made on behalf of the user (token exchange
	// audit -> workspace). Empty: those RPCs answer NOT_FOUND.
	WorkspaceAddr     string `env:"AUDIT_WORKSPACE_ADDR"`
	WorkspaceInsecure bool   `env:"AUDIT_WORKSPACE_INSECURE" envDefault:"true"`
	WorkspaceAudience string `env:"AUDIT_WORKSPACE_AUDIENCE" envDefault:"workspace"`

	// MaxBatch is the most events of one RecordEvents.
	MaxBatch int `env:"AUDIT_MAX_BATCH" envDefault:"500"`
	// MaxFuture is how far in the future an event may be dated (clock skew of the recording service).
	MaxFuture time.Duration `env:"AUDIT_MAX_FUTURE" envDefault:"5m"`
	// RatePerSecond and Burst limit the events a client may record (0 turns the limit off).
	RatePerSecond float64 `env:"AUDIT_RATE_PER_SECOND" envDefault:"2000"`
	Burst         int     `env:"AUDIT_RATE_BURST" envDefault:"5000"`

	// ExportMaxRows caps an export (PDFMaxRows the PDF one); ExportMaxRange is the longest time range of an export.
	ExportMaxRows  int           `env:"AUDIT_EXPORT_MAX_ROWS" envDefault:"100000"`
	PDFMaxRows     int           `env:"AUDIT_EXPORT_PDF_MAX_ROWS" envDefault:"20000"`
	ExportMaxRange time.Duration `env:"AUDIT_EXPORT_MAX_RANGE" envDefault:"8760h"`
	ExportTTL      time.Duration `env:"AUDIT_EXPORT_TTL" envDefault:"24h"`
}

// Addr is the gRPC listen address.
func (c Audit) Addr() string { return fmt.Sprintf("%s:%d", c.Host, c.Port) }

// IsLocal reports a local development run (reflection on, http JWKS allowed).
func (c Audit) IsLocal() bool { return strings.EqualFold(c.Env, "local") }

// Validate rejects settings that would start the service unsafely or uselessly.
func (c Audit) Validate() error {
	if err := config.ValidatePort(c.Port); err != nil {
		return err
	}
	if err := c.Config.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(c.AuthAudience) == "" {
		return fmt.Errorf("AUDIT_AUTH_AUDIENCE must not be blank")
	}
	if !c.IsLocal() && !strings.HasPrefix(c.Issuer, "https://") {
		return fmt.Errorf("AUDIT_ISSUER must be https outside ENV=local")
	}
	if err := httpURL("AUDIT_JWKS_URL", c.JWKSURL); err != nil {
		return err
	}
	if err := checkKeys(c.PseudonymKey, c.PseudonymKeyPrevious); err != nil {
		return err
	}
	if c.IdentityAddr != "" {
		if strings.TrimSpace(c.IdentityAudience) == "" || strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.ClientSecret) == "" {
			return fmt.Errorf("AUDIT_IDENTITY_ADDR needs AUDIT_CLIENT_ID, AUDIT_CLIENT_SECRET and AUDIT_IDENTITY_AUDIENCE")
		}
		if err := httpURL("AUDIT_TOKEN_URL", c.TokenURL); err != nil {
			return err
		}
	}
	if c.WorkspaceAddr != "" {
		if strings.TrimSpace(c.WorkspaceAudience) == "" || strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.ClientSecret) == "" {
			return fmt.Errorf("AUDIT_WORKSPACE_ADDR needs AUDIT_CLIENT_ID, AUDIT_CLIENT_SECRET and AUDIT_WORKSPACE_AUDIENCE")
		}
		if err := httpURL("AUDIT_TOKEN_URL", c.TokenURL); err != nil {
			return err
		}
	}
	if err := c.Retention.validate(); err != nil {
		return err
	}
	if c.MaxBatch < 1 || c.MaxBatch > 5000 {
		return fmt.Errorf("AUDIT_MAX_BATCH must be between 1 and 5000")
	}
	if c.MaxFuture < 0 || c.MaxFuture > time.Hour {
		return fmt.Errorf("AUDIT_MAX_FUTURE must be between 0 and 1h")
	}
	if c.ExportMaxRows < 1 || c.PDFMaxRows < 1 || c.PDFMaxRows > c.ExportMaxRows {
		return fmt.Errorf("AUDIT_EXPORT_MAX_ROWS and AUDIT_EXPORT_PDF_MAX_ROWS must be positive, the PDF one not above the other")
	}
	if c.ExportTTL < time.Hour {
		return fmt.Errorf("AUDIT_EXPORT_TTL must be at least 1h")
	}
	return nil
}

func (r Retention) validate() error {
	if r.MinDays < 1 || r.MaxDays < r.MinDays {
		return fmt.Errorf("AUDIT_RETENTION_MIN_DAYS must be at least 1 and not above AUDIT_RETENTION_MAX_DAYS")
	}
	return nil
}

// Worker is the configuration of audit-worker: the stream consumer, the purge, the exports, the alerts.
type Worker struct {
	config.Log
	config.Postgres
	config.Redis
	config.Metrics
	config.GRPCTLS
	Retention
	// Where the files of the exports are kept: the same as the API (it serves the download).
	blob.Config

	HealthAddr      string        `env:"HEALTH_ADDR" envDefault:":8081"`
	ShutdownTimeout time.Duration `env:"SHUTDOWN_TIMEOUT" envDefault:"30s"`

	PseudonymKey         string `env:"AUDIT_PSEUDONYM_KEY,required"`
	PseudonymKeyPrevious string `env:"AUDIT_PSEUDONYM_KEY_PREVIOUS"`

	// Stream ingestion: services XADD their events to Stream; the worker reads them with the consumer group.
	// After StreamMaxDeliveries failed attempts an entry moves to StreamDead.
	Stream              string        `env:"AUDIT_STREAM" envDefault:"audit:events"`
	StreamDead          string        `env:"AUDIT_STREAM_DEAD" envDefault:"audit:events:dead"`
	StreamGroup         string        `env:"AUDIT_STREAM_GROUP" envDefault:"audit"`
	StreamBatch         int           `env:"AUDIT_STREAM_BATCH" envDefault:"100"`
	StreamMaxDeliveries int           `env:"AUDIT_STREAM_MAX_DELIVERIES" envDefault:"5"`
	StreamClaimIdle     time.Duration `env:"AUDIT_STREAM_CLAIM_IDLE" envDefault:"1m"`
	StreamMaxLen        int64         `env:"AUDIT_STREAM_MAXLEN" envDefault:"1000000"`
	MaxFuture           time.Duration `env:"AUDIT_MAX_FUTURE" envDefault:"5m"`

	// Purge: when the daily job runs (every PurgeEvery), how many rows per delete, how many months of partitions
	// are created ahead, how long an idempotency key is remembered.
	PurgeEvery       time.Duration `env:"AUDIT_PURGE_EVERY" envDefault:"6h"`
	PurgeBatch       int           `env:"AUDIT_PURGE_BATCH" envDefault:"5000"`
	PartitionsAhead  int           `env:"AUDIT_PARTITIONS_AHEAD" envDefault:"3"`
	IdempotencyKeep  time.Duration `env:"AUDIT_IDEMPOTENCY_KEEP" envDefault:"168h"`
	ChainVerifyEvery time.Duration `env:"AUDIT_CHAIN_VERIFY_EVERY" envDefault:"24h"`

	// Exports.
	ExportMaxRows int           `env:"AUDIT_EXPORT_MAX_ROWS" envDefault:"100000"`
	PDFMaxRows    int           `env:"AUDIT_EXPORT_PDF_MAX_ROWS" envDefault:"20000"`
	ExportTTL     time.Duration `env:"AUDIT_EXPORT_TTL" envDefault:"24h"`
	// ExportWorkers runs this many exports at once, of which at most PDFWorkers are PDFs (a PDF is built in memory).
	ExportWorkers int           `env:"AUDIT_EXPORT_WORKERS" envDefault:"2"`
	PDFWorkers    int           `env:"AUDIT_EXPORT_PDF_WORKERS" envDefault:"1"`
	ExportLease   time.Duration `env:"AUDIT_EXPORT_LEASE" envDefault:"2m"`
	ExportTimeout time.Duration `env:"AUDIT_EXPORT_TIMEOUT" envDefault:"30m"`
	ExportRetries int           `env:"AUDIT_EXPORT_RETRIES" envDefault:"3"`
	ExportPoll    time.Duration `env:"AUDIT_EXPORT_POLL" envDefault:"3s"`
	// ExportStatementTimeout bounds a query of an export so that it cannot hold a connection for ever.
	ExportStatementTimeout time.Duration `env:"AUDIT_EXPORT_STATEMENT_TIMEOUT" envDefault:"5m"`

	// Alerts: how often the rules are evaluated.
	AlertEvery time.Duration `env:"AUDIT_ALERT_EVERY" envDefault:"1m"`

	// Courier sends the export-ready mails and the alerts. Empty CourierTarget: nothing is sent, a warning is logged.
	CourierTarget    string `env:"AUDIT_COURIER_TARGET"`
	CourierTokenFile string `env:"AUDIT_COURIER_TOKEN_FILE"`
	CourierInsecure  bool   `env:"AUDIT_COURIER_INSECURE" envDefault:"true"`
	// WebOrigin is the origin of the web app the export-ready mail points to.
	WebOrigin string `env:"AUDIT_WEB_ORIGIN"`
}

// IsLocal reports a local development run.
func (c Worker) IsLocal() bool { return strings.EqualFold(c.Env, "local") }

// PreviousKeys are the pseudonym keys of before a rotation.
func (c Audit) PreviousKeys() [][]byte { return splitKeys(c.PseudonymKeyPrevious) }

// PreviousKeys are the pseudonym keys of before a rotation.
func (c Worker) PreviousKeys() [][]byte { return splitKeys(c.PseudonymKeyPrevious) }

func splitKeys(list string) [][]byte {
	var out [][]byte
	for _, k := range strings.Split(list, ",") {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, []byte(k))
		}
	}
	return out
}

// checkKeys validates the current pseudonym key and the previous ones: long enough, and the current one is not listed
// as a previous one (a rotation to the same key would hide that nothing changed).
func checkKeys(current, previous string) error {
	if len(current) < 16 {
		return fmt.Errorf("AUDIT_PSEUDONYM_KEY must be at least 16 characters")
	}
	for _, k := range splitKeys(previous) {
		if len(k) < 16 {
			return fmt.Errorf("every key of AUDIT_PSEUDONYM_KEY_PREVIOUS must be at least 16 characters")
		}
		if string(k) == current {
			return fmt.Errorf("AUDIT_PSEUDONYM_KEY_PREVIOUS must not contain the current AUDIT_PSEUDONYM_KEY")
		}
	}
	return nil
}

// Validate rejects settings that would start the worker unsafely or uselessly.
func (c Worker) Validate() error {
	if err := checkKeys(c.PseudonymKey, c.PseudonymKeyPrevious); err != nil {
		return err
	}
	if err := c.Config.Validate(); err != nil {
		return err
	}
	if err := c.Retention.validate(); err != nil {
		return err
	}
	if c.StreamBatch < 1 || c.StreamMaxDeliveries < 1 {
		return fmt.Errorf("AUDIT_STREAM_BATCH and AUDIT_STREAM_MAX_DELIVERIES must be positive")
	}
	if c.PurgeEvery < time.Minute || c.PurgeBatch < 1 {
		return fmt.Errorf("AUDIT_PURGE_EVERY must be at least 1m and AUDIT_PURGE_BATCH positive")
	}
	if c.PartitionsAhead < 1 || c.PartitionsAhead > 24 {
		return fmt.Errorf("AUDIT_PARTITIONS_AHEAD must be between 1 and 24")
	}
	if c.IdempotencyKeep < time.Hour {
		return fmt.Errorf("AUDIT_IDEMPOTENCY_KEEP must be at least 1h")
	}
	if c.ExportWorkers < 1 || c.PDFWorkers < 1 || c.PDFWorkers > c.ExportWorkers {
		return fmt.Errorf("AUDIT_EXPORT_WORKERS and AUDIT_EXPORT_PDF_WORKERS must be positive, the PDF one not above the other")
	}
	if c.ExportMaxRows < 1 || c.PDFMaxRows < 1 || c.PDFMaxRows > c.ExportMaxRows {
		return fmt.Errorf("AUDIT_EXPORT_MAX_ROWS and AUDIT_EXPORT_PDF_MAX_ROWS must be positive, the PDF one not above the other")
	}
	if c.ExportLease < 10*time.Second || c.ExportTimeout < c.ExportLease {
		return fmt.Errorf("AUDIT_EXPORT_LEASE must be at least 10s and not above AUDIT_EXPORT_TIMEOUT")
	}
	if c.AlertEvery < 10*time.Second {
		return fmt.Errorf("AUDIT_ALERT_EVERY must be at least 10s")
	}
	if c.WebOrigin != "" {
		if err := httpURL("AUDIT_WEB_ORIGIN", c.WebOrigin); err != nil {
			return err
		}
	}
	return nil
}

func httpURL(name, v string) error {
	if u, err := url.Parse(v); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%s must be an http(s) URL, got %q", name, v)
	}
	return nil
}
