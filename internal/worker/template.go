package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/axliupore/airlock/internal/native/landlock"
	"github.com/axliupore/airlock/internal/native/seccomp"
	"github.com/axliupore/airlock/pkg/runtime"
)

// Manifest is the on-disk template description (manifest.json).
type Manifest struct {
	Name           string            `json:"name"`
	Layers         []string          `json:"layers,omitempty"` // relative layer dirs; default ["rootfs"]
	Rootfs         string            `json:"rootfs,omitempty"` // legacy single-layer field
	Workdir        string            `json:"workdir"`
	Env            map[string]string `json:"env,omitempty"`
	Resources      runtime.Resources `json:"resources"`
	SeccompProfile string            `json:"seccomp_profile,omitempty"`
	DefaultUID     uint32            `json:"default_uid,omitempty"`
	DefaultGID     uint32            `json:"default_gid,omitempty"`
	NoSymlinks     bool              `json:"no_symlinks,omitempty"`
}

// Template is a resolved template ready for sandbox creation.
type Template struct {
	Name       string
	Layers     []string // absolute read-only lower dirs, topmost first
	Workdir    string
	Env        map[string]string
	Resources  runtime.Resources
	Seccomp    seccomp.Profile
	Landlock   landlock.Policy
	DefaultUID uint32
	DefaultGID uint32
	NoSymlinks bool
}

// LoadTemplateDir loads a template from a directory containing manifest.json.
func LoadTemplateDir(dir string) (*Template, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(absDir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("template %s: %w", dir, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("template %s: parse manifest: %w", dir, err)
	}
	if m.Name == "" {
		m.Name = filepath.Base(absDir)
	}
	var relLayers []string
	switch {
	case len(m.Layers) > 0:
		relLayers = m.Layers
	case m.Rootfs != "":
		relLayers = []string{m.Rootfs}
	default:
		relLayers = []string{"rootfs"}
	}
	t := &Template{
		Name:       m.Name,
		Workdir:    m.Workdir,
		Env:        m.Env,
		Resources:  m.Resources,
		Landlock:   landlock.DefaultPolicy(),
		DefaultUID: m.DefaultUID,
		DefaultGID: m.DefaultGID,
		NoSymlinks: m.NoSymlinks,
	}
	if t.Workdir == "" {
		t.Workdir = "/workspace"
	}
	for _, rel := range relLayers {
		p := rel
		if !filepath.IsAbs(p) {
			p = filepath.Join(absDir, rel)
		}
		fi, err := os.Stat(p)
		if err != nil {
			return nil, fmt.Errorf("template %s: layer %s: %w", m.Name, rel, err)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("template %s: layer %s is not a directory", m.Name, rel)
		}
		t.Layers = append(t.Layers, p)
	}
	if m.SeccompProfile != "" {
		pp := m.SeccompProfile
		if !filepath.IsAbs(pp) {
			pp = filepath.Join(absDir, pp)
		}
		prof, err := seccomp.LoadProfileFile(pp)
		if err != nil {
			return nil, fmt.Errorf("template %s: seccomp profile: %w", m.Name, err)
		}
		t.Seccomp = prof
	} else {
		t.Seccomp = seccomp.DefaultDenyProfile()
	}
	return t, nil
}

// TemplateStore resolves templates under <dir>/<name>.
type TemplateStore struct {
	Dir string
}

// Load loads <Dir>/<name>.
func (s *TemplateStore) Load(name string) (*Template, error) {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return nil, errors.New("worker: invalid template name")
	}
	return LoadTemplateDir(filepath.Join(s.Dir, name))
}
