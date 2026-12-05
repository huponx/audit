// Package blob keeps the files of the exports. The rest of the service only knows the three calls of Store (write a
// file, read it, delete it), so where the bytes live is one setting (AUDIT_EXPORT_STORAGE):
//
//	db   the rows of audit_export_chunks in Postgres (the default: nothing to run besides the database)
//	fs   a directory, one file per export (needs a volume the audit and audit-worker pods share)
//	s3   an S3 bucket (AWS, or MinIO and the like through AUDIT_EXPORT_S3_ENDPOINT)
//
// A file is named by the id of its export. Delete is idempotent, so a failed export, a retry and the expiry can all call
// it without checking.
package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/uuid"

	"github.com/huponx/audit/internal/store"
)

// ErrNotFound is returned by Open for a file that does not exist (never written, or deleted).
var ErrNotFound = errors.New("blob: not found")

// Writer writes one file. The file exists only after Close returned nil; Abort drops what was written.
type Writer interface {
	io.Writer
	Close() error
	Abort()
}

// Store keeps files by the id of an export.
type Store interface {
	// Create starts the file of an export. lease is the lease the worker holds on it: a backend that can check it does
	// (db), the others ignore it.
	Create(ctx context.Context, id, lease string) (Writer, error)
	// Open reads the file; ErrNotFound if there is none.
	Open(ctx context.Context, id string) (io.ReadCloser, error)
	// Delete removes the file; no error if there is none.
	Delete(ctx context.Context, id string) error
}

// Config picks and sets the backend.
type Config struct {
	Storage string `env:"AUDIT_EXPORT_STORAGE" envDefault:"db"`

	// fs
	Dir string `env:"AUDIT_EXPORT_DIR"`

	// s3
	S3Bucket    string `env:"AUDIT_EXPORT_S3_BUCKET"`
	S3Prefix    string `env:"AUDIT_EXPORT_S3_PREFIX" envDefault:"audit-exports/"`
	S3Region    string `env:"AUDIT_EXPORT_S3_REGION"`
	S3Endpoint  string `env:"AUDIT_EXPORT_S3_ENDPOINT"`
	S3PathStyle bool   `env:"AUDIT_EXPORT_S3_PATH_STYLE"`
	// S3SSE is the server-side encryption of the objects: "", "AES256" or "aws:kms".
	S3SSE      string `env:"AUDIT_EXPORT_S3_SSE"`
	S3KMSKeyID string `env:"AUDIT_EXPORT_S3_KMS_KEY_ID"`
}

// Validate checks that the backend picked has what it needs.
func (c Config) Validate() error {
	switch strings.ToLower(c.Storage) {
	case "db":
	case "fs":
		if c.Dir == "" {
			return errors.New("AUDIT_EXPORT_DIR is required when AUDIT_EXPORT_STORAGE=fs")
		}
	case "s3":
		if c.S3Bucket == "" {
			return errors.New("AUDIT_EXPORT_S3_BUCKET is required when AUDIT_EXPORT_STORAGE=s3")
		}
		switch c.S3SSE {
		case "", "AES256", "aws:kms":
		default:
			return errors.New(`AUDIT_EXPORT_S3_SSE must be "", "AES256" or "aws:kms"`)
		}
	default:
		return fmt.Errorf("AUDIT_EXPORT_STORAGE must be db, fs or s3, not %q", c.Storage)
	}
	return nil
}

// New opens the backend. st is used by the db backend only.
func New(ctx context.Context, c Config, st *store.Store) (Store, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	switch strings.ToLower(c.Storage) {
	case "fs":
		return NewFS(c.Dir)
	case "s3":
		return NewS3(ctx, c)
	}
	return NewDB(st), nil
}

// checkID keeps a name that is not the id of an export (a path, say) out of the backends.
func checkID(id string) error {
	if _, err := uuid.Parse(id); err != nil {
		return fmt.Errorf("blob: %q is not an export id", id)
	}
	return nil
}
