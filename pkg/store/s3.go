package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// S3 is a bucket (optionally under a prefix) in S3 or an S3-compatible
// store such as MinIO. Set REWRAP_S3_ENDPOINT to use a custom endpoint
// (path-style addressing is then used).
type S3 struct {
	client *s3.Client
	bucket string
	prefix string

	lastUploadParts atomic.Int32 // for tests; written by concurrent uploads
}

// Objects larger than multipartThreshold are uploaded in parts (a single
// PUT is limited to 5 GB).
var multipartThreshold int64 = 1 << 30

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
	var ae interface{ ErrorCode() string }
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "InvalidRange": // an empty object has no byte 0
			return []byte{}, map[string]string{}, nil
		case "InvalidObjectState":
			return nil, nil, fmt.Errorf("%s is archived (Glacier/Deep Archive): restore it before scanning or migrating: %w", key, err)
		}
	}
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

// attrs are the attributes of an object that a replacement must keep.
type attrs struct {
	contentType, contentEncoding, contentDisposition, contentLanguage, cacheControl *string
	metadata                                                                        map[string]string
	storageClass                                                                    types.StorageClass
	sse                                                                             types.ServerSideEncryption
	kmsKey                                                                          *string
	bucketKey                                                                       *bool
	lockMode                                                                        types.ObjectLockMode
	lockUntil                                                                       *time.Time
	legalHold                                                                       types.ObjectLockLegalHoldStatus
	tagging                                                                         *string
}

// currentAttrs reads the attributes of an existing object (nil if none).
// When they cannot be read, the object is not replaced: writing it with
// the bucket's defaults would silently drop its encryption key, metadata,
// lock or tags.
func (s *S3) currentAttrs(ctx context.Context, key string) (*attrs, error) {
	h, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)})
	if err != nil {
		var nf *types.NotFound
		var ae interface{ ErrorCode() string }
		if errors.As(err, &nf) || (errors.As(err, &ae) && (ae.ErrorCode() == "NotFound" || ae.ErrorCode() == "NoSuchKey")) {
			return nil, nil
		}
		return nil, fmt.Errorf("cannot read the object's attributes, so it was not replaced: %w", err)
	}
	a := &attrs{contentType: h.ContentType, contentEncoding: h.ContentEncoding, contentDisposition: h.ContentDisposition,
		contentLanguage: h.ContentLanguage, cacheControl: h.CacheControl, metadata: h.Metadata, storageClass: types.StorageClass(h.StorageClass),
		sse: h.ServerSideEncryption, kmsKey: h.SSEKMSKeyId, bucketKey: h.BucketKeyEnabled,
		lockMode: types.ObjectLockMode(h.ObjectLockMode), lockUntil: h.ObjectLockRetainUntilDate, legalHold: h.ObjectLockLegalHoldStatus}
	t, err := s.client.GetObjectTagging(ctx, &s3.GetObjectTaggingInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)})
	if err != nil {
		return nil, fmt.Errorf("cannot read the object's tags (s3:GetObjectTagging), so it was not replaced: %w", err)
	}
	if len(t.TagSet) > 0 {
		v := url.Values{}
		for _, tag := range t.TagSet {
			v.Set(aws.ToString(tag.Key), aws.ToString(tag.Value))
		}
		a.tagging = aws.String(v.Encode())
	}
	return a, nil
}

// createOnly, passed as ifMatch, writes only if the key is absent
// (If-None-Match: *).
const createOnly = "\x00create-only"

// PutNew implements Exclusive.
func (s *S3) PutNew(ctx context.Context, key string, r io.Reader, size int64) error {
	err := s.put(ctx, key, r, size, createOnly)
	if errors.Is(err, ErrChanged) {
		return ErrExists
	}
	return err
}

// DeleteIf implements Exclusive with a conditional delete (If-Match).
func (s *S3) DeleteIf(ctx context.Context, key, version string) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key), IfMatch: aws.String(version)})
	return conditionErr(err)
}

func (s *S3) put(ctx context.Context, key string, r io.Reader, size int64, ifMatch string) error {
	var a *attrs
	if ifMatch != createOnly {
		var err error
		if a, err = s.currentAttrs(ctx, key); err != nil {
			return err
		}
	}
	if size > multipartThreshold {
		return s.multipart(ctx, key, r, a, ifMatch)
	}
	in := &s3.PutObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key), Body: r}
	switch ifMatch {
	case "":
	case createOnly:
		in.IfNoneMatch = aws.String("*")
	default:
		in.IfMatch = aws.String(ifMatch)
	}
	if a != nil {
		in.ContentType, in.ContentEncoding, in.ContentDisposition, in.ContentLanguage, in.CacheControl = a.contentType, a.contentEncoding, a.contentDisposition, a.contentLanguage, a.cacheControl
		in.Metadata, in.StorageClass, in.ServerSideEncryption, in.SSEKMSKeyId, in.BucketKeyEnabled = a.metadata, a.storageClass, a.sse, a.kmsKey, a.bucketKey
		in.ObjectLockMode, in.ObjectLockRetainUntilDate, in.ObjectLockLegalHoldStatus, in.Tagging = a.lockMode, a.lockUntil, a.legalHold, a.tagging
	}
	if size >= 0 {
		in.ContentLength = aws.Int64(size)
	}
	if _, ok := r.(io.Seeker); !ok {
		// The SDK needs a seekable body to sign the payload; buffer small
		// streams (migrations hand us files, so this is rare).
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		in.Body = bytes.NewReader(b)
		in.ContentLength = aws.Int64(int64(len(b)))
	}
	s.lastUploadParts.Store(int32(1))
	_, err := s.client.PutObject(ctx, in)
	return conditionErr(err)
}

func conditionErr(err error) error {
	var ae interface{ ErrorCode() string }
	if errors.As(err, &ae) && ae.ErrorCode() == "PreconditionFailed" {
		return ErrChanged
	}
	return err
}

// multipart uploads large objects in parts, keeping attributes, and
// completes only if the object is unchanged (If-Match).
func (s *S3) multipart(ctx context.Context, key string, r io.Reader, a *attrs, ifMatch string) error {
	in := &s3.CreateMultipartUploadInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key)}
	if a != nil {
		in.ContentType, in.ContentEncoding, in.ContentDisposition, in.ContentLanguage, in.CacheControl = a.contentType, a.contentEncoding, a.contentDisposition, a.contentLanguage, a.cacheControl
		in.Metadata, in.StorageClass, in.ServerSideEncryption, in.SSEKMSKeyId, in.BucketKeyEnabled = a.metadata, a.storageClass, a.sse, a.kmsKey, a.bucketKey
		in.ObjectLockMode, in.ObjectLockRetainUntilDate, in.ObjectLockLegalHoldStatus, in.Tagging = a.lockMode, a.lockUntil, a.legalHold, a.tagging
	}
	up, err := s.client.CreateMultipartUpload(ctx, in)
	if err != nil {
		return err
	}
	abort := func(err error) error {
		s.client.AbortMultipartUpload(context.WithoutCancel(ctx), &s3.AbortMultipartUploadInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key), UploadId: up.UploadId})
		return err
	}
	partSize := max(int64(5<<20), min(int64(64<<20), multipartThreshold))
	buf := make([]byte, partSize)
	var parts []types.CompletedPart
	for n := int32(1); ; n++ {
		m, rerr := io.ReadFull(r, buf)
		if m > 0 {
			p, err := s.client.UploadPart(ctx, &s3.UploadPartInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key), UploadId: up.UploadId,
				PartNumber: aws.Int32(n), Body: bytes.NewReader(buf[:m]), ContentLength: aws.Int64(int64(m))})
			if err != nil {
				return abort(err)
			}
			parts = append(parts, types.CompletedPart{ETag: p.ETag, PartNumber: aws.Int32(n)})
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return abort(rerr)
		}
	}
	done := &s3.CompleteMultipartUploadInput{Bucket: aws.String(s.bucket), Key: aws.String(s.prefix + key), UploadId: up.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts}}
	switch ifMatch {
	case "":
	case createOnly:
		done.IfNoneMatch = aws.String("*")
	default:
		done.IfMatch = aws.String(ifMatch)
	}
	if _, err := s.client.CompleteMultipartUpload(ctx, done); err != nil {
		return abort(conditionErr(err))
	}
	s.lastUploadParts.Store(int32(len(parts)))
	return nil
}

// VersioningEnabled reports whether the bucket keeps previous object
// versions: those keep the old, quantum-vulnerable copies after a migration.
func (s *S3) VersioningEnabled(ctx context.Context) (bool, error) {
	out, err := s.client.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: aws.String(s.bucket)})
	if err != nil {
		return false, err
	}
	return out.Status == types.BucketVersioningStatusEnabled || out.Status == types.BucketVersioningStatusSuspended, nil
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
