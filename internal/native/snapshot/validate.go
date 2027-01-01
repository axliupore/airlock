package snapshot

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

// Limits bound what one snapshot layer may contain. They protect the worker
// from decompression bombs and absurd archives before extraction.
type Limits struct {
	MaxTarBytes       int64
	MaxExtractedBytes int64
	MaxEntries        int
}

// DefaultLimits are the extraction limits for untrusted snapshot layers.
var DefaultLimits = Limits{
	MaxTarBytes:       4 << 30,
	MaxExtractedBytes: 8 << 30,
	MaxEntries:        200000,
}

// ValidateTarStream scans a tar stream before extraction and rejects entries
// that could escape the layer, smuggle device nodes, abuse xattrs, or rely on
// symlink/hardlink ordering tricks. It never writes to the filesystem.
func ValidateTarStream(r io.Reader, limits Limits) error {
	if limits.MaxTarBytes <= 0 {
		limits.MaxTarBytes = DefaultLimits.MaxTarBytes
	}
	if limits.MaxExtractedBytes <= 0 {
		limits.MaxExtractedBytes = DefaultLimits.MaxExtractedBytes
	}
	if limits.MaxEntries <= 0 {
		limits.MaxEntries = DefaultLimits.MaxEntries
	}
	tr := tar.NewReader(r)
	entries := 0
	var total int64
	typeKind := map[string]byte{}
	symlinks := map[string]bool{}
	seen := map[string]byte{}

	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("snapshot: read tar: %w", err)
		}
		entries++
		if entries > limits.MaxEntries {
			return fmt.Errorf("snapshot: layer has more than %d members", limits.MaxEntries)
		}
		name, clean, err := cleanMemberName(h.Name)
		if err != nil {
			return err
		}
		// Reject any member whose parent path is a symlink created earlier in
		// the same archive (tar would otherwise follow it during extraction).
		if err := checkAncestors(clean, symlinks); err != nil {
			return err
		}
		// Reject type changes for an existing member.
		if prev, ok := typeKind[clean]; ok && prev != h.Typeflag {
			return fmt.Errorf("snapshot: member %q changes type (0x%x -> 0x%x)", name, prev, h.Typeflag)
		}
		typeKind[clean] = h.Typeflag
		switch h.Typeflag {
		case tar.TypeReg, 0:
			if h.Size < 0 {
				return fmt.Errorf("snapshot: member %q has negative size", name)
			}
			total += h.Size
			if total > limits.MaxExtractedBytes {
				return fmt.Errorf("snapshot: extracted size exceeds %d bytes", limits.MaxExtractedBytes)
			}
			seen[clean] = 'r'
		case tar.TypeDir:
			seen[clean] = 'd'
		case tar.TypeSymlink:
			if h.Linkname == "" || strings.ContainsRune(h.Linkname, 0) {
				return fmt.Errorf("snapshot: symlink %q has invalid target", name)
			}
			symlinks[clean] = true
			seen[clean] = 'l'
		case tar.TypeLink:
			if _, _, err := cleanMemberName(h.Linkname); err != nil {
				return fmt.Errorf("snapshot: hardlink %q target %q rejected: %w", name, h.Linkname, err)
			}
			target := cleanPath(h.Linkname)
			if kind := seen[target]; kind != 'r' && kind != 'd' {
				return fmt.Errorf("snapshot: hardlink %q references unknown or non-regular target %q", name, h.Linkname)
			}
			if err := checkAncestors(target, symlinks); err != nil {
				return fmt.Errorf("snapshot: hardlink target %q: %w", h.Linkname, err)
			}
			seen[clean] = 'r'
		case tar.TypeChar:
			// Overlayfs whiteouts are character devices 0:0 with the name of
			// the deleted entry (AUFS-style ".wh." names are also accepted).
			// No other device node may be created inside a snapshot layer.
			if h.Devmajor != 0 || h.Devminor != 0 {
				return fmt.Errorf("snapshot: device node %q is not an overlay whiteout", name)
			}
		default:
			// Block devices, FIFOs, sockets, sparse/unknown types.
			return fmt.Errorf("snapshot: member %q has unsupported type %d", name, h.Typeflag)
		}
		if err := validatePAX(h.PAXRecords); err != nil {
			return fmt.Errorf("snapshot: member %q: %w", name, err)
		}
		// Consume the data so the next Next() advances to the following member.
		if h.Typeflag == tar.TypeReg || h.Typeflag == 0 {
			if _, err := io.CopyN(io.Discard, tr, h.Size); err != nil {
				return fmt.Errorf("snapshot: read member %q: %w", name, err)
			}
		}
	}
}

func validatePAX(recs map[string]string) error {
	for k, v := range recs {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return fmt.Errorf("sparse files are not supported (%s)", k)
		}
		if !strings.HasPrefix(k, "SCHILY.xattr.") {
			continue
		}
		xname := strings.TrimPrefix(k, "SCHILY.xattr.")
		if xname == "" || len(xname) > 255 || strings.ContainsRune(xname, 0) {
			return fmt.Errorf("invalid xattr name %q", xname)
		}
		if len(v) > 64*1024 {
			return fmt.Errorf("xattr %q value too large (%d bytes)", xname, len(v))
		}
		if xname == "security.capability" {
			return fmt.Errorf("file capabilities are not allowed in snapshot layers")
		}
		allowed := strings.HasPrefix(xname, "user.") ||
			strings.HasPrefix(xname, "trusted.") ||
			strings.HasPrefix(xname, "security.") ||
			strings.HasPrefix(xname, "system.posix_acl_")
		if !allowed {
			return fmt.Errorf("xattr %q is not allowed", xname)
		}
	}
	return nil
}

func cleanPath(name string) string {
	p := strings.TrimPrefix(path.Clean("/"+name), "/")
	if p == "" {
		return "."
	}
	return p
}

// cleanMemberName validates an archive member path and returns its original
// name plus the cleaned relative form.
func cleanMemberName(name string) (string, string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", "", fmt.Errorf("snapshot: empty or NUL member name")
	}
	trimmed := name
	for strings.HasPrefix(trimmed, "./") {
		trimmed = trimmed[2:]
	}
	if trimmed == "" || trimmed == "." {
		return name, ".", nil
	}
	if strings.HasPrefix(trimmed, "/") {
		return "", "", fmt.Errorf("snapshot: absolute member name %q", name)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", "", fmt.Errorf("snapshot: member %q escapes the extraction root", name)
		}
	}
	clean := path.Clean(trimmed)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", "", fmt.Errorf("snapshot: member %q escapes the extraction root", name)
	}
	return name, clean, nil
}

func checkAncestors(clean string, symlinks map[string]bool) error {
	if clean == "." {
		return nil
	}
	parts := strings.Split(clean, "/")
	for i := 1; i < len(parts); i++ {
		if symlinks[strings.Join(parts[:i], "/")] {
			return fmt.Errorf("snapshot: path %q traverses a symlink member", clean)
		}
	}
	return nil
}
