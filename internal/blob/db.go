package blob

import (
	"context"
	"errors"
	"io"

	"github.com/huponx/audit/internal/export"
	"github.com/huponx/audit/internal/store"
)

// DB keeps the file as rows of audit_export_chunks, at most export.ChunkSize each, so that every replica can serve it.
// A chunk is written only while the export still runs under the lease of the worker (store.ErrLeaseLost otherwise).
type DB struct{ st *store.Store }

// NewDB returns the database backend.
func NewDB(st *store.Store) *DB { return &DB{st: st} }

type dbWriter struct{ c *export.Chunker }

func (w dbWriter) Write(p []byte) (int, error) { return w.c.Write(p) }
func (w dbWriter) Close() error                { _, _, err := w.c.Close(); return err }
func (dbWriter) Abort()                        {}

// Create starts over: chunks of an earlier attempt would be mixed in.
func (d *DB) Create(ctx context.Context, id, lease string) (Writer, error) {
	if err := d.st.ClearChunks(ctx, id); err != nil {
		return nil, err
	}
	return dbWriter{export.NewChunker(func(n int, data []byte) error { return d.st.PutChunk(ctx, id, lease, n, data) })}, nil
}

// Open reads the chunks one after the other.
func (d *DB) Open(ctx context.Context, id string) (io.ReadCloser, error) {
	// the first chunk tells whether there is a file at all (an empty file has one empty chunk? no: none, so size is
	// checked by the caller); the rest is read when asked
	r := &dbReader{ctx: ctx, st: d.st, id: id}
	if err := r.fill(); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return r, nil
}

// Delete drops the chunks.
func (d *DB) Delete(ctx context.Context, id string) error { return d.st.ClearChunks(ctx, id) }

type dbReader struct {
	ctx context.Context
	st  *store.Store
	id  string
	n   int
	buf []byte
}

func (r *dbReader) fill() error {
	b, err := r.st.Chunk(r.ctx, r.id, r.n)
	if errors.Is(err, store.ErrNotFound) {
		return io.EOF
	}
	if err != nil {
		return err
	}
	r.n++
	r.buf = b
	return nil
}

func (r *dbReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if err := r.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (*dbReader) Close() error { return nil }
