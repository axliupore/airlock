//go:build linux

package worker

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestComputeReferencedDigestsFailClosed(t *testing.T) {
	ctx := context.Background()
	// Oversized script must not be bound to a sentinel: fail closed.
	big := func(_ context.Context, _ string, w io.Writer) (int64, error) {
		n, err := io.WriteString(w, strings.Repeat("x", 2048))
		return int64(n), err
	}
	if _, err := computeReferencedDigestsWith(ctx, "/workspace", []string{"python3", "run.py"}, 1024, big); err == nil {
		t.Error("oversized referenced file must return an error (fail closed)")
	}
	// Unreadable script must fail closed.
	unreadable := func(context.Context, string, io.Writer) (int64, error) {
		return 0, errors.New("permission denied")
	}
	if _, err := computeReferencedDigestsWith(ctx, "/workspace", []string{"python3", "run.py"}, 1024, unreadable); err == nil {
		t.Error("unreadable referenced file must return an error (fail closed)")
	}
	// Full content digest: changing any byte changes the digest.
	mk := func(content string) func(context.Context, string, io.Writer) (int64, error) {
		return func(_ context.Context, _ string, w io.Writer) (int64, error) {
			n, err := io.WriteString(w, content)
			return int64(n), err
		}
	}
	a, err := computeReferencedDigestsWith(ctx, "/workspace", []string{"python3", "scripts/run.py"}, 1024, mk("print(1)\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := computeReferencedDigestsWith(ctx, "/workspace", []string{"python3", "scripts/run.py"}, 1024, mk("print(2)\n"))
	if err != nil {
		t.Fatal(err)
	}
	key := "/workspace/scripts/run.py"
	if a[key] == "" || a[key] == b[key] {
		t.Fatalf("digests not content-bound: a=%v b=%v", a, b)
	}
	if digestsEqual(a, b) {
		t.Error("digestsEqual must detect changed content (TOCTOU re-verification)")
	}
	if !digestsEqual(a, a) {
		t.Error("digestsEqual must accept identical digests")
	}
	// Commands without referenced scripts need no binding.
	if refs, err := computeReferencedDigestsWith(ctx, "/workspace", []string{"python3", "-c", "print(1)"}, 1024, unreadable); err != nil || len(refs) != 0 {
		t.Errorf("inline code should not require file binding: refs=%v err=%v", refs, err)
	}
}
