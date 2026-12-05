package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// FS keeps one file per export in a directory. The audit service (which serves the download) and the audit-worker
// (which writes) must see the same directory.
type FS struct{ dir string }

// NewFS creates the directory if needed.
func NewFS(dir string) (*FS, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("export directory: %w", err)
	}
	return &FS{dir: dir}, nil
}

func (f *FS) path(id string) string { return filepath.Join(f.dir, id) }

type fsWriter struct {
	f    *os.File
	dest string
	done bool
}

func (w *fsWriter) Write(p []byte) (int, error) { return w.f.Write(p) }

// Close makes the file appear under its name in one step, so a reader never sees half of it.
func (w *fsWriter) Close() error {
	w.done = true
	if err := w.f.Sync(); err != nil {
		w.drop()
		return err
	}
	if err := w.f.Close(); err != nil {
		_ = os.Remove(w.f.Name())
		return err
	}
	if err := os.Rename(w.f.Name(), w.dest); err != nil {
		_ = os.Remove(w.f.Name())
		return err
	}
	return nil
}

func (w *fsWriter) Abort() {
	if !w.done {
		w.done = true
		w.drop()
	}
}

func (w *fsWriter) drop() {
	_ = w.f.Close()
	_ = os.Remove(w.f.Name())
}

// Create writes to a temporary file in the same directory.
func (f *FS) Create(_ context.Context, id, _ string) (Writer, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(f.dir, id+".*.part")
	if err != nil {
		return nil, err
	}
	return &fsWriter{f: tmp, dest: f.path(id)}, nil
}

// Open opens the file.
func (f *FS) Open(_ context.Context, id string) (io.ReadCloser, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	r, err := os.Open(f.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	return r, err
}

// Delete removes the file, and the leftovers of an attempt that died.
func (f *FS) Delete(_ context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	if err := os.Remove(f.path(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parts, _ := filepath.Glob(filepath.Join(f.dir, id+".*.part"))
	for _, p := range parts {
		_ = os.Remove(p)
	}
	return nil
}
