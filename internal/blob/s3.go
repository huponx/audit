package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// S3 keeps one object per export. The credentials come from the usual AWS chain (environment, shared files, the role of
// the pod). The size of a file is not known when it starts, so it is uploaded as a stream (multipart); the object
// appears when the upload completes, and a failed or aborted upload leaves nothing.
//
// Set a lifecycle rule on the prefix (expire after a few days) as a second net for a file the service failed to delete.
type S3 struct {
	cli    *s3.Client
	up     *manager.Uploader
	bucket string
	prefix string
	sse    types.ServerSideEncryption
	kms    string
}

// NewS3 connects (no request is made until the first use).
func NewS3(ctx context.Context, c Config) (*S3, error) {
	opts := []func(*awsconfig.LoadOptions) error{}
	if c.S3Region != "" {
		opts = append(opts, awsconfig.WithRegion(c.S3Region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	cli := s3.NewFromConfig(cfg, func(o *s3.Options) {
		if c.S3Endpoint != "" {
			o.BaseEndpoint = aws.String(c.S3Endpoint)
		}
		o.UsePathStyle = c.S3PathStyle
	})
	prefix := c.S3Prefix
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	return &S3{cli: cli, up: manager.NewUploader(cli), bucket: c.S3Bucket, prefix: prefix, sse: types.ServerSideEncryption(c.S3SSE), kms: c.S3KMSKeyID}, nil
}

func (s *S3) key(id string) string { return s.prefix + id }

type s3Writer struct {
	pw   *io.PipeWriter
	done chan error
	over bool
}

func (w *s3Writer) Write(p []byte) (int, error) { return w.pw.Write(p) }

// Close ends the stream and waits for the upload to complete.
func (w *s3Writer) Close() error {
	w.over = true
	_ = w.pw.Close()
	return <-w.done
}

// Abort cancels the upload: the manager aborts the multipart upload, so no object is left.
func (w *s3Writer) Abort() {
	if w.over {
		return
	}
	w.over = true
	_ = w.pw.CloseWithError(errors.New("aborted"))
	<-w.done
}

// Create starts the upload in the background, fed by the writer.
func (s *S3) Create(ctx context.Context, id, _ string) (Writer, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	in := &s3.PutObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(id)), Body: pr, ContentType: aws.String("application/octet-stream")}
	if s.sse != "" {
		in.ServerSideEncryption = s.sse
		if s.sse == types.ServerSideEncryptionAwsKms && s.kms != "" {
			in.SSEKMSKeyId = aws.String(s.kms)
		}
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.up.Upload(ctx, in)
		// a failed upload must unblock a writer that is still writing
		_ = pr.CloseWithError(err)
		done <- err
	}()
	return &s3Writer{pw: pw, done: done}, nil
}

// Open streams the object.
func (s *S3) Open(ctx context.Context, id string) (io.ReadCloser, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	out, err := s.cli.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(id))})
	if err != nil {
		var nf *types.NoSuchKey
		var api smithy.APIError
		if errors.As(err, &nf) || (errors.As(err, &api) && (api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NotFound")) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return out.Body, nil
}

// Delete removes the object (S3 answers success for one that is not there).
func (s *S3) Delete(ctx context.Context, id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	_, err := s.cli.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.key(id))})
	return err
}
