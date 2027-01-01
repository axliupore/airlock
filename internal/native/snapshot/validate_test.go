package snapshot

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

func buildTar(t *testing.T, hdrs []*tar.Header, bodies []string) *bytes.Reader {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i, h := range hdrs {
		h.Size = int64(len(bodies[i]))
		if h.Typeflag != tar.TypeReg && h.Typeflag != 0 {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatalf("WriteHeader: %v", err)
		}
		if h.Typeflag == tar.TypeReg || h.Typeflag == 0 {
			if _, err := tw.Write([]byte(bodies[i])); err != nil {
				t.Fatalf("Write: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return bytes.NewReader(buf.Bytes())
}

func TestValidateTarRejectsEscapes(t *testing.T) {
	cases := []struct {
		name string
		hdr  tar.Header
		body string
		want string
	}{
		{"dotdot", tar.Header{Name: "../x", Typeflag: tar.TypeReg, Mode: 0o644}, "x", "escapes"},
		{"abs", tar.Header{Name: "/etc/x", Typeflag: tar.TypeReg, Mode: 0o644}, "x", "absolute"},
		{"symlink traversal", tar.Header{Name: "escape/x", Typeflag: tar.TypeReg, Mode: 0o644}, "x", "traverses"},
	}
	for _, c := range cases {
		hdr := []*tar.Header{}
		if c.name == "symlink traversal" {
			hdr = append(hdr, &tar.Header{Name: "escape", Typeflag: tar.TypeSymlink, Linkname: "/tmp", Mode: 0o777})
		}
		hdr = append(hdr, &c.hdr)
		if err := ValidateTarStream(buildTar(t, hdr, []string{"", c.body}), DefaultLimits); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want substring %q", c.name, err, c.want)
		}
	}
}

func TestValidateTarRejectsDevicesAndBadXattrs(t *testing.T) {
	dev := &tar.Header{Name: "dev/null", Typeflag: tar.TypeChar, Mode: 0o600, Devmajor: 1, Devminor: 3}
	if err := ValidateTarStream(buildTar(t, []*tar.Header{dev}, []string{""}), DefaultLimits); err == nil {
		t.Error("non-whiteout device node should be rejected")
	}
	whiteout := &tar.Header{Name: "etc/.wh.passwd", Typeflag: tar.TypeChar, Mode: 0o600}
	if err := ValidateTarStream(buildTar(t, []*tar.Header{whiteout}, []string{""}), DefaultLimits); err != nil {
		t.Errorf("overlay whiteout should be accepted: %v", err)
	}
	bad := &tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644,
		PAXRecords: map[string]string{"SCHILY.xattr.security.capability": "x"}}
	if err := ValidateTarStream(buildTar(t, []*tar.Header{bad}, []string{"x"}), DefaultLimits); err == nil {
		t.Error("file capabilities xattr should be rejected")
	}
	unknown := &tar.Header{Name: "f", Typeflag: tar.TypeReg, Mode: 0o644,
		PAXRecords: map[string]string{"SCHILY.xattr.bogus.name": "x"}}
	if err := ValidateTarStream(buildTar(t, []*tar.Header{unknown}, []string{"x"}), DefaultLimits); err == nil {
		t.Error("unknown xattr namespace should be rejected")
	}
}

func TestValidateTarHardlinkAndLimits(t *testing.T) {
	// Hardlink to a member that does not exist yet is rejected.
	hl := &tar.Header{Name: "link", Typeflag: tar.TypeLink, Linkname: "missing", Mode: 0o644}
	if err := ValidateTarStream(buildTar(t, []*tar.Header{hl}, []string{""}), DefaultLimits); err == nil {
		t.Error("hardlink to missing target should be rejected")
	}
	// Valid archive passes.
	ok := []*tar.Header{
		{Name: "workspace", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "workspace/a.txt", Typeflag: tar.TypeReg, Mode: 0o644},
	}
	if err := ValidateTarStream(buildTar(t, ok, []string{"", "hello"}), DefaultLimits); err != nil {
		t.Fatalf("valid tar rejected: %v", err)
	}
	// Entry count and size caps.
	lim := Limits{MaxTarBytes: 1 << 20, MaxExtractedBytes: 4, MaxEntries: 10}
	big := []*tar.Header{{Name: "big", Typeflag: tar.TypeReg, Mode: 0o644}}
	if err := ValidateTarStream(buildTar(t, big, []string{"123456789"}), lim); err == nil {
		t.Error("oversized member should be rejected")
	}
	many := make([]*tar.Header, 0, 11)
	bodies := make([]string, 0, 11)
	for i := 0; i < 11; i++ {
		many = append(many, &tar.Header{Name: "f" + strings.Repeat("x", i), Typeflag: tar.TypeReg, Mode: 0o644})
		bodies = append(bodies, "")
	}
	if err := ValidateTarStream(buildTar(t, many, bodies), lim); err == nil {
		t.Error("too many entries should be rejected")
	}
}
