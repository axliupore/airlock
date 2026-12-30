//go:build linux

package worker

import (
	"bytes"
	"errors"
	"io/fs"
	"net/http"
	"strconv"
	"strings"

	"github.com/axliupore/airlock/internal/control/token"
	"github.com/axliupore/airlock/pkg/runtime"
)

// authorizeSandboxRequest validates the sandbox token for a non-WS sandbox
// endpoint (files, and later snapshot helpers).
func (s *Server) authorizeSandboxRequest(r *http.Request, id string) (token.Claims, int, string, string) {
	return s.authorizeWS(r, id)
}

func parseFileMode(h string) fs.FileMode {
	if strings.TrimSpace(h) == "" {
		return 0o644
	}
	v := strings.TrimPrefix(strings.TrimSpace(h), "0o")
	v = strings.TrimPrefix(v, "0")
	if v == "" {
		return 0o644
	}
	n, err := strconv.ParseUint(v, 8, 32)
	if err != nil || n > 0o7777 {
		return 0o644
	}
	return fs.FileMode(n)
}

func (s *Server) handleFilePut(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, status, code, msg := s.authorizeSandboxRequest(r, id); status != 0 {
		s.writeError(w, r, status, code, msg)
		return
	}
	sb := s.lookupSandbox(id)
	if sb == nil {
		s.writeError(w, r, http.StatusNotFound, "sandbox_not_found", "sandbox not found on this worker")
		return
	}
	p := r.URL.Query().Get("path")
	if p == "" {
		s.writeError(w, r, http.StatusBadRequest, "invalid_request", "path query parameter is required")
		return
	}
	limit := sb.mgr.cfg.MaxFileBytes
	if limit <= 0 {
		limit = 16 << 20
	}
	body := http.MaxBytesReader(w, r.Body, limit)
	err := sb.WriteFile(r.Context(), p, body, parseFileMode(r.Header.Get("X-File-Mode")))
	if err != nil {
		var mbe *http.MaxBytesError
		status := http.StatusBadRequest
		code := "file_write_failed"
		if errors.Is(err, errFileTooLarge) || errors.As(err, &mbe) {
			status = http.StatusRequestEntityTooLarge
			code = "file_too_large"
		}
		s.writeError(w, r, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": p})
}

func (s *Server) handleFileGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, status, code, msg := s.authorizeSandboxRequest(r, id); status != 0 {
		s.writeError(w, r, status, code, msg)
		return
	}
	sb := s.lookupSandbox(id)
	if sb == nil {
		s.writeError(w, r, http.StatusNotFound, "sandbox_not_found", "sandbox not found on this worker")
		return
	}
	p := r.URL.Query().Get("path")
	list := r.URL.Query().Get("list")
	if list == "1" || strings.EqualFold(list, "true") {
		if p == "" {
			p = "."
		}
		entries, err := sb.List(r.Context(), p)
		if err != nil {
			s.writeError(w, r, http.StatusNotFound, "file_list_failed", err.Error())
			return
		}
		if entries == nil {
			entries = []runtime.FileInfo{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"path": p, "entries": entries})
		return
	}
	if p == "" {
		s.writeError(w, r, http.StatusBadRequest, "invalid_request", "path query parameter is required")
		return
	}
	var buf bytes.Buffer
	if _, err := sb.ReadFile(r.Context(), p, &buf); err != nil {
		var mbe *http.MaxBytesError
		status := http.StatusNotFound
		code := "file_read_failed"
		if errors.Is(err, errFileTooLarge) || errors.As(err, &mbe) {
			status = http.StatusRequestEntityTooLarge
			code = "file_too_large"
		}
		s.writeError(w, r, status, code, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
