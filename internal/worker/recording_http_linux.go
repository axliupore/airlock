//go:build linux

package worker

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
)

// handleRecordingsList serves GET /v1/sandboxes/{id}/recordings: the list of
// stored exec recordings for one sandbox (asciinema v2 casts).
func (s *Server) handleRecordingsList(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, status, code, msg := s.authorizeWS(r, id); status != 0 {
		s.writeError(w, r, status, code, msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	recs, err := listRecordings(s.mgr.cfg.StateDir, id)
	if err != nil {
		s.writeError(w, r, http.StatusInternalServerError, "recordings_list_failed", err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"recordings": recs})
}

// handleRecordingGet serves GET /v1/sandboxes/{id}/recordings/{execID}: one
// recording download. The exec id is validated before any path is built.
func (s *Server) handleRecordingGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, status, code, msg := s.authorizeWS(r, id); status != 0 {
		s.writeError(w, r, status, code, msg)
		return
	}
	execID := r.PathValue("execID")
	f, size, err := openRecording(s.mgr.cfg.StateDir, id, execID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.writeError(w, r, http.StatusNotFound, "recording_not_found", "no recording for this exec id")
			return
		}
		s.writeError(w, r, http.StatusBadRequest, "invalid_recording", err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/vnd.asciinema+json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+execID+`.cast"`)
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	_, _ = io.Copy(w, f)
}
