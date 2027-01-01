package blob

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// S3Config configures the S3-compatible blob backend (MinIO, AWS S3, R2, ...).
type S3Config struct {
	Endpoint        string // scheme + host, e.g. "http://127.0.0.1:9000"
	Bucket          string
	Region          string // default "us-east-1"
	AccessKeyID     string
	SecretAccessKey string
	// UsePathStyle requests path-style URLs (/bucket/key) instead of virtual
	// host style (bucket.endpoint). Default true (MinIO friendly); forced on
	// for single-label endpoints where a virtual bucket cannot be resolved.
	UsePathStyle bool
	// Prefix is prepended to every object key (e.g. "airlock-prod/").
	Prefix string
}

// S3 implements Store backed by an S3-compatible API. It uses a minimal
// hand-rolled SigV4 signer so the control plane keeps its dependency
// footprint unchanged.
type S3 struct {
	cfg    S3Config
	client *http.Client
	now    func() time.Time
}

// NewS3 validates the config and returns an S3 store.
func NewS3(cfg S3Config) (*S3, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" {
		return nil, errors.New("blob: s3 endpoint and bucket are required")
	}
	if !strings.HasPrefix(cfg.Endpoint, "http://") && !strings.HasPrefix(cfg.Endpoint, "https://") {
		return nil, errors.New("blob: s3 endpoint must start with http:// or https://")
	}
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, errors.New("blob: s3 access key and secret are required")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	host := strings.TrimPrefix(strings.TrimPrefix(cfg.Endpoint, "https://"), "http://")
	if !cfg.UsePathStyle && !strings.Contains(host, ".") {
		cfg.UsePathStyle = true
	}
	return &S3{cfg: cfg, client: &http.Client{Timeout: 5 * time.Minute}, now: time.Now}, nil
}

// sign applies AWS SigV4 to req for objectKey. It sets the URL path, Host
// header, x-amz-date / x-amz-content-sha256 headers and the Authorization
// header. payloadHash is the hex sha256 of the request body.
func (s *S3) sign(req *http.Request, objectKey, payloadHash string) {
	now := s.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	endpointHost := strings.TrimPrefix(strings.TrimPrefix(s.cfg.Endpoint, "https://"), "http://")
	var host, path string
	if s.cfg.UsePathStyle {
		host = endpointHost
		path = "/" + s.cfg.Bucket
		if objectKey != "" {
			path += "/" + objectKey
		}
	} else {
		host = s.cfg.Bucket + "." + endpointHost
		path = "/" + objectKey
	}
	req.Host = host
	req.URL = &url.URL{Scheme: schemeOf(s.cfg.Endpoint), Host: host, Path: path}

	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
	var canonHeaders strings.Builder
	canonHeaders.WriteString("host:" + host + "\n")
	canonHeaders.WriteString("x-amz-content-sha256:" + payloadHash + "\n")
	canonHeaders.WriteString("x-amz-date:" + amzDate + "\n")

	canonicalRequest := req.Method + "\n" + path + "\n" + "\n" +
		canonHeaders.String() + strings.Join(signed, ";") + "\n" + payloadHash

	scope := dateStamp + "/" + s.cfg.Region + "/s3/aws4_request"
	h := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(h[:])

	kDate := hmacSHA256([]byte("AWS4"+s.cfg.SecretAccessKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(s.cfg.Region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	sig := hmacSHA256(kSigning, []byte(stringToSign))

	req.Header.Set("Authorization",
		"AWS4-HMAC-SHA256 Credential="+s.cfg.AccessKeyID+"/"+scope+
			", SignedHeaders="+strings.Join(signed, ";")+", Signature="+hex.EncodeToString(sig))
}

func schemeOf(endpoint string) string {
	if strings.HasPrefix(endpoint, "https://") {
		return "https"
	}
	return "http"
}

func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

const emptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// s3ObjectKey maps a store key to an object key with the configured prefix.
func (s *S3) s3ObjectKey(key string) string {
	if s.cfg.Prefix == "" {
		return key
	}
	return strings.TrimSuffix(s.cfg.Prefix, "/") + "/" + key
}

// signedRequest builds a signed request for one object operation.
func (s *S3) signedRequest(ctx context.Context, method, key string, body io.Reader, payloadHash string, length int64) (*http.Request, error) {
	if _, err := validKey(key); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, s.cfg.Endpoint, body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = length
	s.sign(req, s.s3ObjectKey(key), payloadHash)
	return req, nil
}

// hashPayload returns the hex sha256 of r, spooling to a temp file so large
// archives stream once and the exact Content-Length is known. The caller
// closes and removes the temp file.
func hashPayload(ctx context.Context, r io.Reader) (string, int64, *os.File, error) {
	tmp, err := os.CreateTemp("", "airlock-s3put-*")
	if err != nil {
		return "", 0, nil, err
	}
	h := sha256.New()
	var size int64
	buf := make([]byte, 64*1024)
	for {
		if err := ctx.Err(); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return "", 0, nil, err
		}
		n, rerr := r.Read(buf)
		if n > 0 {
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				_ = tmp.Close()
				_ = os.Remove(tmp.Name())
				return "", 0, nil, werr
			}
			h.Write(buf[:n])
			size += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
			return "", 0, nil, rerr
		}
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", 0, nil, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, tmp, nil
}

// Put streams r into the bucket. With an empty key the object is stored
// content-addressed at blobs/sha256/<digest>.
func (s *S3) Put(ctx context.Context, key string, r io.Reader) (int64, string, error) {
	payloadHash, size, tmp, err := hashPayload(ctx, r)
	if err != nil {
		return 0, "", err
	}
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}()
	if key == "" {
		key = "blobs/sha256/" + payloadHash
	}
	req, err := s.signedRequest(ctx, http.MethodPut, key, tmp, payloadHash, size)
	if err != nil {
		return 0, "", err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return 0, "", fmt.Errorf("blob: s3 put %s: HTTP %d: %s", key, resp.StatusCode, s.errorBody(resp))
	}
	return size, payloadHash, nil
}

// Open streams the object. Content-addressed keys are verified against the
// key's digest while reading.
func (s *S3) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	req, err := s.signedRequest(ctx, http.MethodGet, key, nil, emptyPayloadHash, 0)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	if resp.StatusCode/100 != 2 {
		defer resp.Body.Close()
		return nil, fmt.Errorf("blob: s3 get %s: HTTP %d: %s", key, resp.StatusCode, s.errorBody(resp))
	}
	if sum := contentDigest(key); sum != "" {
		return newVerifyingReader(resp.Body, sum), nil
	}
	return resp.Body, nil
}

// Delete removes the object. S3 DELETE is idempotent, so a missing object is
// not an error (matching the Local backend).
func (s *S3) Delete(ctx context.Context, key string) error {
	req, err := s.signedRequest(ctx, http.MethodDelete, key, nil, emptyPayloadHash, 0)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("blob: s3 delete %s: HTTP %d: %s", key, resp.StatusCode, s.errorBody(resp))
	}
	return nil
}

// Stat returns object metadata via HEAD.
func (s *S3) Stat(ctx context.Context, key string) (Info, error) {
	req, err := s.signedRequest(ctx, http.MethodHead, key, nil, emptyPayloadHash, 0)
	if err != nil {
		return Info{}, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return Info{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return Info{}, fmt.Errorf("%w: %s", ErrNotFound, key)
	}
	if resp.StatusCode/100 != 2 {
		return Info{}, fmt.Errorf("blob: s3 stat %s: HTTP %d: %s", key, resp.StatusCode, s.errorBody(resp))
	}
	info := Info{Key: key, Size: resp.ContentLength}
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if t, perr := http.ParseTime(lm); perr == nil {
			info.ModTime = t
		}
	}
	if sum := contentDigest(key); sum != "" {
		info.SHA256 = sum
	}
	return info, nil
}

func (s *S3) errorBody(resp *http.Response) string {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return strings.TrimSpace(string(raw))
}

// contentDigest returns the sha256 hex for content-addressed keys.
func contentDigest(key string) string {
	if strings.HasPrefix(key, "blobs/sha256/") {
		return strings.TrimPrefix(key, "blobs/sha256/")
	}
	return ""
}

// validKey reuses the Local key validation semantics (no traversal, no NUL).
func validKey(key string) (string, error) {
	if key == "" || strings.ContainsRune(key, 0) || strings.HasPrefix(key, "/") ||
		strings.Contains(key, "..") {
		return "", fmt.Errorf("%w: %q", ErrInvalidKey, key)
	}
	return key, nil
}

// verifyingReader checks the sha256 of a streamed object and fails the read
// on mismatch (tamper detection for content-addressed blobs).
type verifyingReader struct {
	rc io.ReadCloser
	h  interface {
		io.Writer
		Sum([]byte) []byte
	}
	want string
}

func newVerifyingReader(rc io.ReadCloser, want string) *verifyingReader {
	return &verifyingReader{rc: rc, h: sha256.New(), want: want}
}

func (v *verifyingReader) Read(p []byte) (int, error) {
	n, err := v.rc.Read(p)
	if n > 0 {
		if _, werr := v.h.Write(p[:n]); werr != nil {
			_ = v.rc.Close()
			return n, werr
		}
	}
	if errors.Is(err, io.EOF) {
		if !hmac.Equal(v.h.Sum(nil), mustHex(v.want)) {
			_ = v.rc.Close()
			return n, fmt.Errorf("blob: digest mismatch: want %s", v.want)
		}
	}
	return n, err
}

func (v *verifyingReader) Close() error { return v.rc.Close() }

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		return []byte(s)
	}
	return b
}
