package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// fakeS3 records signed requests and serves object bytes in memory.
type fakeS3 struct {
	srv      *httptest.Server
	objects  map[string][]byte
	lastReq  *http.Request
	lastBody []byte
}

func newFakeS3(t *testing.T) *fakeS3 {
	t.Helper()
	f := &fakeS3{objects: map[string][]byte{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.lastReq = r.Clone(r.Context())
		f.lastBody = body
		key := strings.TrimPrefix(r.URL.Path, "/testbucket/")
		switch r.Method {
		case http.MethodPut:
			f.objects[key] = body
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := f.objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", itoa(int64(len(data))))
			_, _ = w.Write(data)
		case http.MethodHead:
			data, ok := f.objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", itoa(int64(len(data))))
			w.Header().Set("Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT")
		case http.MethodDelete:
			delete(f.objects, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func s3TestStore(t *testing.T, endpoint string, pathStyle bool) *S3 {
	t.Helper()
	cfg := S3Config{
		Endpoint: endpoint, Bucket: "testbucket", Region: "us-east-1",
		AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI", UsePathStyle: pathStyle,
	}
	s, err := NewS3(cfg)
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}
	return s
}

func TestS3RoundTrip(t *testing.T) {
	f := newFakeS3(t)
	s := s3TestStore(t, f.srv.URL, true)
	ctx := context.Background()

	payload := "hello airlock snapshot\n"
	size, sum, err := s.Put(ctx, "", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if size != int64(len(payload)) || sum != sha256Hex(payload) {
		t.Fatalf("Put size=%d sum=%s, want %d %s", size, sum, len(payload), sha256Hex(payload))
	}
	key := "blobs/sha256/" + sum

	// Signed request shape.
	if hdr := f.lastReq.Header.Get("Authorization"); !strings.HasPrefix(hdr, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") ||
		!strings.Contains(hdr, "/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Fatalf("unexpected Authorization header: %q", hdr)
	}
	if got := f.lastReq.Header.Get("x-amz-content-sha256"); got != sha256Hex(payload) {
		t.Fatalf("payload hash mismatch: %s", got)
	}
	if !strings.HasPrefix(f.lastReq.URL.Path, "/testbucket/blobs/sha256/") {
		t.Fatalf("path-style URL missing bucket: %s", f.lastReq.URL.Path)
	}

	rc, err := s.Open(ctx, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("roundtrip mismatch: %q", got)
	}

	info, err := s.Stat(ctx, key)
	if err != nil || info.Size != int64(len(payload)) || info.SHA256 != sum {
		t.Fatalf("Stat: %+v err=%v", info, err)
	}
	if err := s.Delete(ctx, key); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := s.Open(ctx, key); err == nil {
		t.Fatal("Open after Delete should fail")
	}
	// Delete is idempotent.
	if err := s.Delete(ctx, key); err != nil {
		t.Fatalf("idempotent Delete: %v", err)
	}
}

func TestS3TamperDetection(t *testing.T) {
	f := newFakeS3(t)
	s := s3TestStore(t, f.srv.URL, true)
	ctx := context.Background()

	sum := sha256Hex("original")
	key := "blobs/sha256/" + sum
	if _, _, err := s.Put(ctx, key, strings.NewReader("original")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	// Tamper with the stored object.
	f.objects["blobs/sha256/"+sum] = []byte("tampered")
	rc, err := s.Open(ctx, key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	_, err = io.ReadAll(rc)
	_ = rc.Close()
	if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected digest mismatch, got %v", err)
	}
}

func TestS3VirtualHostStyle(t *testing.T) {
	// Virtual-host addressing cannot reach a 127.0.0.1 httptest server
	// (testbucket.127.0.0.1 does not resolve), so assert the signed request
	// construction directly instead of doing a roundtrip.
	s := s3TestStore(t, "http://s3.example.com:9000", false)
	req, err := http.NewRequest(http.MethodPut, "http://s3.example.com:9000", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.sign(req, "manifests/x.json", emptyPayloadHash)
	if host := req.Host; !strings.HasPrefix(host, "testbucket.") {
		t.Fatalf("virtual-host style Host=%q", host)
	}
	if !strings.HasPrefix(req.URL.Path, "/manifests/") || strings.Contains(req.URL.Path, "testbucket") {
		t.Fatalf("vhost path should not include bucket: %s", req.URL.Path)
	}
	if hdr := req.Header.Get("Authorization"); !strings.Contains(hdr, "Signature=") {
		t.Fatalf("Authorization header missing: %q", hdr)
	}
}

func TestS3ConfigValidation(t *testing.T) {
	if _, err := NewS3(S3Config{Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}); err == nil {
		t.Fatal("missing endpoint must fail")
	}
	if _, err := NewS3(S3Config{Endpoint: "ftp://x", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"}); err == nil {
		t.Fatal("bad scheme must fail")
	}
	s, err := NewS3(S3Config{Endpoint: "http://minio:9000", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s"})
	if err != nil {
		t.Fatalf("single-label endpoint: %v", err)
	}
	if !s.cfg.UsePathStyle {
		t.Fatal("single-label endpoint must force path style")
	}
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
