//go:build linux

package worker

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"

	"github.com/axliupore/airlock/internal/control/execsvc"
)

// handleInternalPortOpen serves POST /internal/sandboxes/{id}/ports (CP only).
// The worker binds 127.0.0.1:<ephemeral> and forwards to the sandbox.
func (s *Server) handleInternalPortOpen(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	id := r.PathValue("id")
	var req execsvc.PortOpenRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	sb := s.lookupSandbox(id)
	if sb == nil {
		s.writeError(w, r, http.StatusNotFound, "sandbox_not_found", "sandbox not found on this worker")
		return
	}
	att := sb.netAttach
	if att == nil || att.HostIP == nil {
		s.writeError(w, r, http.StatusConflict, "network_not_attached", "sandbox has no proxy-mode network attachment")
		return
	}
	pf, hostPort, err := s.ports.open(id, req.Port, att.HostIP)
	if err != nil {
		if errors.Is(err, errPortAlreadyForwarded) {
			s.writeError(w, r, http.StatusConflict, "port_already_forwarded", err.Error())
			return
		}
		s.writeError(w, r, http.StatusInternalServerError, "port_open_failed", err.Error())
		return
	}
	_ = pf
	writeJSON(w, http.StatusOK, execsvc.PortOpenResponse{
		HostPort: hostPort,
		Address:  net.JoinHostPort("127.0.0.1", strconv.Itoa(hostPort)),
	})
}

// handleInternalPortClose serves DELETE /internal/sandboxes/{id}/ports/{hostPort}.
func (s *Server) handleInternalPortClose(w http.ResponseWriter, r *http.Request) {
	if !s.requireInternal(w, r) {
		return
	}
	id := r.PathValue("id")
	hostPort, err := strconv.Atoi(r.PathValue("hostPort"))
	if err != nil || hostPort < 1 || hostPort > 65535 {
		s.writeError(w, r, http.StatusBadRequest, "invalid_request", "invalid host port")
		return
	}
	if _, ok := s.ports.closeHostPort(id, hostPort); !ok {
		s.writeError(w, r, http.StatusNotFound, "port_not_found", "no such forwarding")
		return
	}
	writeJSON(w, http.StatusOK, execsvc.PortCloseResponse{HostPort: hostPort})
}
