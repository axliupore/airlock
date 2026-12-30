package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestLocalBlobStorePutOpenStatDelete(t *testing.T) {
	ctx := context.Background()
	st, err := NewLocal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("hello content-addressed blob")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	size, gotSum, err := st.Put(ctx, "", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	if size != int64(len(payload)) || gotSum != hexSum {
		t.Fatalf("Put size=%d sum=%s, want %d %s", size, gotSum, len(payload), hexSum)
	}
	key := ContentKey(hexSum)
	if key != "blobs/sha256/"+hexSum {
		t.Fatalf("ContentKey=%q", key)
	}
	info, err := st.Stat(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size != int64(len(payload)) || info.SHA256 != hexSum {
		t.Fatalf("Stat info=%+v", info)
	}
	rc, err := st.Open(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(data, payload) {
		t.Fatalf("Open data=%q", data)
	}
	// Dedupe: putting same content again uses the same key.
	_, sum2, err := st.Put(ctx, "", bytes.NewReader(payload))
	if err != nil || sum2 != hexSum {
		t.Fatalf("second Put sum=%s err=%v", sum2, err)
	}
	// Explicit key.
	if _, _, err := st.Put(ctx, "snapshots/t1/s1/layer.tar", bytes.NewReader([]byte("layer"))); err != nil {
		t.Fatal(err)
	}
	if info, err := st.Stat(ctx, "snapshots/t1/s1/layer.tar"); err != nil || info.Size != 5 {
		t.Fatalf("explicit key stat=%+v err=%v", info, err)
	}
	// Delete is idempotent.
	if err := st.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete(ctx, key); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Open(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Open after delete err=%v, want ErrNotFound", err)
	}
	// Traversal / invalid keys rejected.
	for _, bad := range []string{"../escape", "/abs", "a/../../b", "bad\x00key"} {
		if _, _, err := st.Put(ctx, bad, strings.NewReader("x")); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Put(%q) err=%v, want ErrInvalidKey", bad, err)
		}
		if _, err := st.Open(ctx, bad); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("Open(%q) err=%v, want ErrInvalidKey", bad, err)
		}
	}
}
