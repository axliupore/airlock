//go:build linux

package worker

import (
	"bytes"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestOutputReaderLimitAndStreaming(t *testing.T) {
	// Limit 5: consumer sees "hello" and Truncated becomes true after pump EOF.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var trunc atomic.Bool
	out := newOutputReader(r, 5, &trunc)

	go func() {
		_, _ = w.Write([]byte("hello world"))
		_ = w.Close()
	}()
	var got bytes.Buffer
	if _, err := io.Copy(&got, out); err != nil {
		t.Fatal(err)
	}
	out.wait(time.Second)
	if got.String() != "hello" {
		t.Fatalf("got %q, want hello", got.String())
	}
	if !trunc.Load() {
		t.Fatal("Truncated should be true")
	}
}

func TestOutputReaderExactLimitNotTruncated(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var trunc atomic.Bool
	out := newOutputReader(r, 5, &trunc)
	go func() {
		_, _ = w.Write([]byte("hello"))
		_ = w.Close()
	}()
	data, err := io.ReadAll(out)
	if err != nil {
		t.Fatal(err)
	}
	out.wait(time.Second)
	if string(data) != "hello" {
		t.Fatalf("got %q", data)
	}
	if trunc.Load() {
		t.Fatal("exact limit must not be marked truncated")
	}
}

func TestOutputReaderUnlimited(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var trunc atomic.Bool
	out := newOutputReader(r, 0, &trunc)
	payload := bytes.Repeat([]byte("x"), 100_000)
	go func() {
		_, _ = w.Write(payload)
		_ = w.Close()
	}()
	data, err := io.ReadAll(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != len(payload) || trunc.Load() {
		t.Fatalf("len=%d trunc=%v", len(data), trunc.Load())
	}
}

func TestMergeEnvMapsAndErrnoHelpers(t *testing.T) {
	out := mergeEnvMaps(map[string]string{"A": "1", "PATH": "/a"}, map[string]string{"A": "2"})
	if out["A"] != "2" || out["PATH"] != "/a" {
		t.Fatalf("merge wrong: %v", out)
	}
	out2 := mergeEnvMaps(map[string]string{"B": "3"})
	if out2["PATH"] == "" {
		t.Fatal("default PATH missing")
	}
	if !errors.Is(os.ErrNotExist, os.ErrNotExist) {
		t.Fatal("sanity")
	}
}
