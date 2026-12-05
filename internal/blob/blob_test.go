package blob

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
)

// contract is what every backend must do.
func contract(t *testing.T, s Store, lease string) {
	t.Helper()
	ctx := context.Background()
	id := uuid.NewString()

	if _, err := s.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a file never written: %v", err)
	}
	if err := s.Delete(ctx, id); err != nil {
		t.Fatalf("deleting a file that is not there must not fail: %v", err)
	}

	// bigger than one piece of the db backend, so the pieces are put together in order
	want := bytes.Repeat([]byte("0123456789abcdef"), (2<<20)/16+37)
	w, err := s.Create(ctx, id, lease)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(want); i += 100_000 {
		if _, err := w.Write(want[i:min(i+100_000, len(want))]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := s.Open(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read back %d bytes, err %v (want %d)", len(got), err, len(want))
	}

	if err := s.Delete(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after Delete: %v", err)
	}
	if err := s.Delete(ctx, id); err != nil {
		t.Fatalf("a second Delete: %v", err)
	}
}

func TestFSContract(t *testing.T) {
	fs, err := NewFS(filepath.Join(t.TempDir(), "exports"))
	if err != nil {
		t.Fatal(err)
	}
	contract(t, fs, "")
}

func TestFSAbortLeavesNothingAndANewAttemptReplaces(t *testing.T) {
	dir := t.TempDir()
	fs, _ := NewFS(dir)
	ctx := context.Background()
	id := uuid.NewString()

	w, _ := fs.Create(ctx, id, "")
	_, _ = w.Write([]byte("half"))
	w.Abort()
	w.Abort() // twice is fine
	if _, err := fs.Open(ctx, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an aborted file must not exist: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("the temporary file stayed: %v", left)
	}

	for _, body := range []string{"first", "second"} {
		w, _ := fs.Create(ctx, id, "")
		_, _ = w.Write([]byte(body))
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	r, _ := fs.Open(ctx, id)
	b, _ := io.ReadAll(r)
	_ = r.Close()
	if string(b) != "second" {
		t.Fatalf("a new attempt must replace the file: %q", b)
	}
}

func TestFSRefusesANameThatIsNotAnExportID(t *testing.T) {
	fs, _ := NewFS(t.TempDir())
	ctx := context.Background()
	for _, id := range []string{"../secret", "a/b", "", "x"} {
		if _, err := fs.Create(ctx, id, ""); err == nil {
			t.Errorf("Create(%q) must fail", id)
		}
		if _, err := fs.Open(ctx, id); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Open(%q) must fail as invalid, got %v", id, err)
		}
		if err := fs.Delete(ctx, id); err == nil {
			t.Errorf("Delete(%q) must fail", id)
		}
	}
}

func TestDeleteDropsTheLeftoversOfADeadAttempt(t *testing.T) {
	dir := t.TempDir()
	fs, _ := NewFS(dir)
	id := uuid.NewString()
	if err := os.WriteFile(filepath.Join(dir, id+".123.part"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := fs.Delete(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("left over: %v", left)
	}
}

func TestConfigValidate(t *testing.T) {
	for _, tc := range []struct {
		c  Config
		ok bool
	}{
		{Config{Storage: "db"}, true},
		{Config{Storage: "DB"}, true},
		{Config{Storage: "fs"}, false},
		{Config{Storage: "fs", Dir: "/data"}, true},
		{Config{Storage: "s3"}, false},
		{Config{Storage: "s3", S3Bucket: "b"}, true},
		{Config{Storage: "s3", S3Bucket: "b", S3SSE: "aws:kms"}, true},
		{Config{Storage: "s3", S3Bucket: "b", S3SSE: "rot13"}, false},
		{Config{Storage: "tape"}, false},
	} {
		if err := tc.c.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.c, err)
		}
	}
}
