package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// S3 is a bucket (optionally under a prefix) in S3 or an S3-compatible
// store such as MinIO. Set REWRAP_S3_ENDPOINT to use a custom endpoint
// (path-style addressing is then used).
type S3 struct {
	client *s3.Client
	bucket string
	prefix string
}

// OpenS3 opens "s3://bucket/prefix" using the standard AWS credential chain.
func OpenS3(ctx context.Context, location string) (*S3, error) {
	rest := strings.TrimPrefix(location, "s3://")
	bucket, prefix, _ := strings.Cut(rest, "/")
	if bucket == "" {
		return nil, fmt.Errorf("store: missing bucket in %q", location)
	}
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, err
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	endpoint := os.Getenv("REWRAP_S3_ENDPOINT")
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
			o.UsePathStyle = true
		}
	})
	return &S3{client: client, bucket: bucket, prefix: prefix}, nil
}

// CreateBucket creates the bucket (used by demos and tests).
func (s *S3) CreateBucket(ctx context.Context) error {
	_, err := s.client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(s.bucket)})
	return err
}

// URL implements Store.
func (s *S3) URL(key string) string { return "s3://" + s.bucket + "/" + s.prefix + key }

// Walk implements Store.
func (s *S3) Walk(ctx context.Context, fn func(Object) error) error {
	p := s3.NewListObjectsV2Paginator(s.client, &s3.ListObjectsV2Input{
		Bucket: aws.String(s.bucket), Prefix: aws.String(s.prefix),
	})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, o := range page.Contents {
			key := strings.TrimPrefix(aws.ToString(o.Key), s.prefix)
			if key == "" || strings.HasSuffix(key, "/") {
				continue
			}
			if err := fn(Object{Key: key, Size: aws.ToInt64(o.Size)}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ReadHead implements Store with a ranged GET. The response also carries the
// object's server-side encryption settings, reported as labels.
func (s *S3) ReadHead(ctx context.Context, key string, n int) ([]byte, map[string]string, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key),
		Range: aws.String(fmt.Sprintf("bytes=0-%d", n-1)),
	})
	if err != nil {
		return nil, nil, err
	}
	defer out.Body.Close()
	buf, err := io.ReadAll(io.LimitReader(out.Body, int64(n)))
	if err != nil {
		return nil, nil, err
	}
	labels := map[string]string{}
	if sse := string(out.ServerSideEncryption); sse != "" {
		labels["s3_sse"] = sse
	}
	if k := aws.ToString(out.SSEKMSKeyId); k != "" {
		labels["s3_kms_key"] = k
	}
	if c := aws.ToString(out.SSECustomerAlgorithm); c != "" {
		labels["s3_sse_c"] = c
	}
	return buf, labels, nil
}

// Open implements Store.
func (s *S3) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)})
	if err != nil {
		return nil, err
	}
	return out.Body, nil
}

// Put implements Store. S3 PUTs are atomic: readers see the old or the new
// object, never a partial one. With bucket versioning on, the old version is
// kept.
func (s *S3) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	return s.put(ctx, key, r, size, "")
}

func (s *S3) put(ctx context.Context, key string, r io.Reader, size int64, ifMatch string) error {
	in := &s3.PutObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key), Body: r}
	if ifMatch != "" {
		in.IfMatch = aws.String(ifMatch)
	}
	if size >= 0 {
		in.ContentLength = aws.Int64(size)
	}
	if _, ok := r.(io.Seeker); !ok {
		// The SDK needs a seekable body to sign the payload; buffer small
		// streams (migrations hand us byte readers, so this is rare).
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		in.Body = bytes.NewReader(b)
		in.ContentLength = aws.Int64(int64(len(b)))
	}
	_, err := s.client.PutObject(ctx, in)
	var ae interface{ ErrorCode() string }
	if errors.As(err, &ae) && ae.ErrorCode() == "PreconditionFailed" {
		return ErrChanged
	}
	return err
}

// Version implements Versioned: the object's ETag.
func (s *S3) Version(ctx context.Context, key string) (string, error) {
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)})
	if err != nil {
		return "", err
	}
	return aws.ToString(out.ETag), nil
}

// PutIf implements Versioned with a conditional write (If-Match): S3 refuses
// the PUT if the object changed since its ETag was read. Stores that ignore
// If-Match are also checked just before writing.
func (s *S3) PutIf(ctx context.Context, key string, r io.Reader, size int64, version string) error {
	if version != "" {
		if cur, err := s.Version(ctx, key); err != nil || cur != version {
			return ErrChanged
		}
	}
	return s.put(ctx, key, r, size, version)
}

// Delete implements Store.
func (s *S3) Delete(ctx context.Context, key string) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)})
	return err
}
