//go:build linux

package worker

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// portForward is one live host-side TCP forwarding into a sandbox.
type portForward struct {
	sandboxID   string
	sandboxPort int
	listener    net.Listener

	mu      sync.Mutex
	closing bool
	conns   map[net.Conn]struct{}
	wg      sync.WaitGroup
}

// maxConnsPerPort bounds concurrent client connections per forwarding.
const maxConnsPerPort = 64

var errPortAlreadyForwarded = errors.New("port already forwarded for this sandbox")

// close stops accepting and tears down live connections.
func (pf *portForward) close() error {
	pf.mu.Lock()
	if pf.closing {
		pf.mu.Unlock()
		return nil
	}
	pf.closing = true
	for c := range pf.conns {
		_ = c.Close()
	}
	l := pf.listener
	pf.mu.Unlock()
	return l.Close()
}

// portManager owns all live port forwardings on this worker.
type portManager struct {
	mu    sync.Mutex
	bySbx map[string]map[int]*portForward // sandboxID -> hostPort -> forward
}

func newPortManager() *portManager {
	return &portManager{bySbx: make(map[string]map[int]*portForward)}
}

// open binds 127.0.0.1:<ephemeral> and forwards every accepted connection to
// sandboxIP:sandboxPort. The listener is returned with its chosen host port.
func (pm *portManager) open(sandboxID string, sandboxPort int, sandboxIP net.IP) (*portForward, int, error) {
	if sandboxPort < 1 || sandboxPort > 65535 {
		return nil, 0, errors.New("port out of range")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, 0, fmt.Errorf("bind host listener: %w", err)
	}
	hostPort := l.Addr().(*net.TCPAddr).Port
	pf := &portForward{
		sandboxID:   sandboxID,
		sandboxPort: sandboxPort,
		listener:    l,
		conns:       make(map[net.Conn]struct{}),
	}
	pm.mu.Lock()
	// Guard against an existing forwarding to the same sandbox port (the CP
	// enforces uniqueness, but a worker restart could leave a stale map).
	if existing := pm.bySbx[sandboxID]; existing != nil {
		for hp, f := range existing {
			if f.sandboxPort == sandboxPort {
				pm.mu.Unlock()
				_ = l.Close()
				return nil, hp, errPortAlreadyForwarded
			}
		}
	}
	if pm.bySbx[sandboxID] == nil {
		pm.bySbx[sandboxID] = make(map[int]*portForward)
	}
	pm.bySbx[sandboxID][hostPort] = pf
	pm.mu.Unlock()

	go pm.serve(pf, sandboxIP)
	return pf, hostPort, nil
}

// serve accepts client connections until the forwarding is closed.
func (pm *portManager) serve(pf *portForward, sandboxIP net.IP) {
	target := net.JoinHostPort(sandboxIP.String(), fmt.Sprintf("%d", pf.sandboxPort))
	for {
		client, err := pf.listener.Accept()
		if err != nil {
			return
		}
		pf.mu.Lock()
		if pf.closing || len(pf.conns) >= maxConnsPerPort {
			pf.mu.Unlock()
			_ = client.Close()
			if pf.closing {
				return
			}
			continue
		}
		pf.conns[client] = struct{}{}
		pf.mu.Unlock()

		pf.wg.Add(1)
		go func() {
			defer pf.wg.Done()
			defer func() {
				pf.mu.Lock()
				delete(pf.conns, client)
				pf.mu.Unlock()
				_ = client.Close()
			}()
			upstream, err := net.DialTimeout("tcp", target, 5*time.Second)
			if err != nil {
				return
			}
			defer upstream.Close()
			done := make(chan struct{}, 2)
			copyDir := func(dst io.Writer, src io.Reader) {
				_, _ = io.Copy(dst, src)
				// Half-close so the peer's pending read finishes promptly.
				if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				done <- struct{}{}
			}
			go copyDir(upstream, client)
			go copyDir(client, upstream)
			<-done
			<-done
		}()
	}
}

// closeForSandbox tears down every forwarding of a sandbox (destroy path).
func (pm *portManager) closeForSandbox(sandboxID string) int {
	pm.mu.Lock()
	ports := pm.bySbx[sandboxID]
	delete(pm.bySbx, sandboxID)
	pm.mu.Unlock()
	n := 0
	for _, pf := range ports {
		if pf.close() == nil {
			n++
		}
		pf.wg.Wait()
	}
	return n
}

// closeHostPort removes one forwarding by host port. It returns the sandbox
// it belonged to (empty when not found).
func (pm *portManager) closeHostPort(sandboxID string, hostPort int) (string, bool) {
	pm.mu.Lock()
	byPort, ok := pm.bySbx[sandboxID]
	if !ok {
		pm.mu.Unlock()
		return "", false
	}
	pf, ok := byPort[hostPort]
	if !ok {
		// Any-sandbox lookup: the CP tracks the mapping, but be forgiving.
		for sid, m := range pm.bySbx {
			if f, ok := m[hostPort]; ok {
				pf = f
				sandboxID = sid
				ok = true
				break
			}
		}
		if !ok {
			pm.mu.Unlock()
			return "", false
		}
	}
	delete(byPort, hostPort)
	if len(byPort) == 0 {
		delete(pm.bySbx, sandboxID)
	}
	pm.mu.Unlock()
	if err := pf.close(); err == nil {
		pf.wg.Wait()
	}
	return pf.sandboxID, true
}

// list returns live forwardings for a sandbox: hostPort -> sandboxPort.
func (pm *portManager) list(sandboxID string) map[int]int {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	out := map[int]int{}
	for hp, pf := range pm.bySbx[sandboxID] {
		out[hp] = pf.sandboxPort
	}
	return out
}
