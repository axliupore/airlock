//go:build integration && linux

package worker

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestPortForwardRoundTrip(t *testing.T) {
	// Backend echo server plays the role of an in-sandbox service.
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("backend listen: %v", err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()

	pm := newPortManager()
	pf, hostPort, err := pm.open("sb_test", backend.Addr().(*net.TCPAddr).Port, net.IPv4(127, 0, 0, 1))
	if err != nil {
		t.Fatalf("open forwarding: %v", err)
	}
	if pf == nil || hostPort <= 0 {
		t.Fatalf("unexpected open result: pf=%v hostPort=%d", pf, hostPort)
	}

	// Duplicate sandbox port must be rejected.
	if _, _, err := pm.open("sb_test", backend.Addr().(*net.TCPAddr).Port, net.IPv4(127, 0, 0, 1)); err == nil {
		t.Fatal("duplicate sandbox port open must fail")
	}

	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(hostPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial forwarding: %v", err)
	}
	msg := "hello through the tunnel\n"
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	_ = c.Close()
	if err != nil || line != msg {
		t.Fatalf("echo mismatch: got %q err=%v", line, err)
	}

	if _, ok := pm.closeHostPort("sb_test", hostPort); !ok {
		t.Fatal("closeHostPort failed")
	}
	if _, ok := pm.closeHostPort("sb_test", hostPort); ok {
		t.Fatal("closing the same port twice must fail")
	}
	if pm.closeForSandbox("sb_unknown") != 0 {
		t.Fatal("unknown sandbox cleanup must be a no-op")
	}
}
