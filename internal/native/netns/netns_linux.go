//go:build linux

package netns

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ErrUnavailable indicates a required host capability (nftables, netlink
// permissions, etc.) is missing. Callers must fail loudly, never silently
// degrade proxy mode.
var ErrUnavailable = errors.New("netns: capability unavailable")

// Attachment describes one sandbox veth/IP allocation.
type Attachment struct {
	SandboxID string `json:"sandbox_id"`
	HostIf    string `json:"host_if"`
	PeerIf    string `json:"peer_if"`
	HostIP    net.IP `json:"host_ip"`
	SandboxIP net.IP `json:"sandbox_ip"`
	Slot      int    `json:"slot"`
	ProxyPort int    `json:"proxy_port"`
}

// Manager owns the worker's IPAM, veth attachments and nftables table.
type Manager struct {
	cfg  Config
	ipam *IPAM

	mu        sync.Mutex
	active    map[string]*Attachment
	nftGCDone bool
}

// NewManager validates configuration and creates a Manager. No netlink/nft
// mutations happen until the first Attach or GC.
func NewManager(cfg Config) (*Manager, error) {
	cfg = cfg.withDefaults()
	ipam, err := NewIPAM(cfg.CIDR)
	if err != nil {
		return nil, err
	}
	return &Manager{cfg: cfg, ipam: ipam, active: make(map[string]*Attachment)}, nil
}

// Config returns the effective config.
func (m *Manager) Config() Config { return m.cfg }

// interfaceNames derives per-worker host/peer interface names.
func (m *Manager) interfaceNames(id string, taken func(string) bool) (host, peer string, err error) {
	hp, pp := m.cfg.hostPrefix(), m.cfg.peerPrefix()
	for attempt := 0; attempt < 256; attempt++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s#%d", id, attempt)))
		short := hex.EncodeToString(h[:3])
		candHost := hp + short
		candPeer := pp + short
		if taken != nil && (taken(candHost) || taken(candPeer)) {
			continue
		}
		return candHost, candPeer, nil
	}
	return "", "", errors.New("netns: unable to derive unique interface names")
}

func (m *Manager) ownsLink(name string) bool {
	return strings.HasPrefix(name, m.cfg.hostPrefix()) || strings.HasPrefix(name, m.cfg.peerPrefix())
}

// Lookup returns the attachment for sandboxID, if any.
func (m *Manager) Lookup(sandboxID string) *Attachment {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.active[sandboxID]; ok {
		cp := *a
		return &cp
	}
	return nil
}

// LookupByIP maps a sandbox IP back to its sandbox id (used by embedded proxy
// policy resolvers).
func (m *Manager) LookupByIP(ip net.IP) (string, bool) {
	ip4 := ip.To4()
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, a := range m.active {
		if a.SandboxIP.Equal(ip4) {
			return id, true
		}
	}
	return "", false
}

// UsedIPAM returns the number of allocated /30 blocks (tests/metrics).
func (m *Manager) UsedIPAM() int { return m.ipam.Used() }

func (m *Manager) takenLocked(name string) bool {
	if name == "" {
		return false
	}
	for _, a := range m.active {
		if a.HostIf == name || a.PeerIf == name {
			return true
		}
	}
	return false
}

// Attach creates a veth pair for sandboxID, moves the peer into the netns of
// initPid, configures IPs/routes/lo, and ensures the nftables guard table.
func (m *Manager) Attach(ctx context.Context, sandboxID string, initPid int) (*Attachment, error) {
	if sandboxID == "" || initPid <= 0 {
		return nil, errors.New("netns: invalid sandbox id or init pid")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.active[sandboxID]; ok {
		cp := *existing
		return &cp, nil
	}
	slot, hostIP, sandboxIP, err := m.ipam.Alloc()
	if err != nil {
		return nil, err
	}
	hostIf, peerIf, err := m.interfaceNames(sandboxID, m.takenLocked)
	if err != nil {
		m.ipam.Free(slot)
		return nil, err
	}
	cleanup := func() {
		if l, err := netlink.LinkByName(hostIf); err == nil {
			_ = netlink.LinkDel(l)
		}
		if l, err := netlink.LinkByName(peerIf); err == nil {
			_ = netlink.LinkDel(l)
		}
		m.ipam.Free(slot)
	}

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: hostIf, MTU: 1500},
		PeerName:  peerIf,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		m.ipam.Free(slot)
		return nil, fmt.Errorf("%w: create veth %s/%s: %v", ErrUnavailable, hostIf, peerIf, err)
	}
	peer, err := netlink.LinkByName(peerIf)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("netns: lookup peer %s: %w", peerIf, err)
	}
	if err := netlink.LinkSetNsPid(peer, initPid); err != nil {
		cleanup()
		return nil, fmt.Errorf("netns: move %s to netns of pid %d: %w", peerIf, initPid, err)
	}
	hostLink, err := netlink.LinkByName(hostIf)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("netns: lookup host link %s: %w", hostIf, err)
	}
	hostCIDR := &net.IPNet{IP: hostIP, Mask: net.CIDRMask(30, 32)}
	if err := netlink.AddrAdd(hostLink, &netlink.Addr{IPNet: hostCIDR}); err != nil {
		cleanup()
		return nil, fmt.Errorf("netns: add host addr %s: %w", hostCIDR, err)
	}
	if err := netlink.LinkSetUp(hostLink); err != nil {
		cleanup()
		return nil, fmt.Errorf("netns: set %s up: %w", hostIf, err)
	}
	if err := configureSandboxNetNS(initPid, peerIf, sandboxIP, hostIP); err != nil {
		cleanup()
		return nil, err
	}
	if err := m.ensureNFTLocked(); err != nil {
		// veth is configured; tear it down so no unguarded sandbox network
		// exists when nftables is unavailable.
		cleanup()
		return nil, err
	}
	att := &Attachment{
		SandboxID: sandboxID, HostIf: hostIf, PeerIf: peerIf,
		HostIP: hostIP, SandboxIP: sandboxIP, Slot: slot, ProxyPort: m.cfg.ProxyPort,
	}
	m.active[sandboxID] = att
	m.nftGCDone = false
	cp := *att
	return &cp, nil
}

func configureSandboxNetNS(initPid int, peerIf string, sandboxIP, hostIP net.IP) error {
	return withNetNS(initPid, func() error {
		peer, err := netlink.LinkByName(peerIf)
		if err != nil {
			return fmt.Errorf("netns: sandbox lookup peer %s: %w", peerIf, err)
		}
		sandboxCIDR := &net.IPNet{IP: sandboxIP, Mask: net.CIDRMask(30, 32)}
		if err := netlink.AddrAdd(peer, &netlink.Addr{IPNet: sandboxCIDR}); err != nil {
			return fmt.Errorf("netns: add sandbox addr %s: %w", sandboxCIDR, err)
		}
		if err := netlink.LinkSetUp(peer); err != nil {
			return fmt.Errorf("netns: set %s up: %w", peerIf, err)
		}
		if lo, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(lo)
		}
		route := &netlink.Route{
			LinkIndex: peer.Attrs().Index,
			Dst:       &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			Gw:        hostIP,
		}
		if err := netlink.RouteAdd(route); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("netns: add default route via %s: %w", hostIP, err)
		}
		return nil
	})
}

// withNetNS switches the locked OS thread into /proc/<pid>/ns/net, runs fn,
// and switches back to the original netns.
func withNetNS(pid int, fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	orig, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return err
	}
	defer orig.Close()
	target, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", pid))
	if err != nil {
		return fmt.Errorf("netns: open target netns pid %d: %w", pid, err)
	}
	defer target.Close()
	if err := unix.Setns(int(target.Fd()), unix.CLONE_NEWNET); err != nil {
		return fmt.Errorf("netns: setns target: %w", err)
	}
	defer func() { _ = unix.Setns(int(orig.Fd()), unix.CLONE_NEWNET) }()
	return fn()
}

// Detach deletes the sandbox's veth, frees IPAM and removes the nft table when
// no proxy-mode attachments remain.
func (m *Manager) Detach(ctx context.Context, sandboxID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	att, ok := m.active[sandboxID]
	if !ok {
		return nil
	}
	delete(m.active, sandboxID)
	m.ipam.Free(att.Slot)
	var firstErr error
	if link, err := netlink.LinkByName(att.HostIf); err == nil {
		if err := netlink.LinkDel(link); err != nil && !strings.Contains(err.Error(), "no such") {
			firstErr = fmt.Errorf("netns: delete veth %s: %w", att.HostIf, err)
		}
	}
	if len(m.active) == 0 {
		if err := m.deleteNFTTable(); err != nil && firstErr == nil {
			firstErr = err
		} else if err == nil {
			m.nftGCDone = true
		}
	}
	return firstErr
}

// GC removes stale links owned by this worker (matching its per-worker
// interface prefixes) and this worker's nft table when no active attachments
// exist. Other workers' links/tables are never touched.
func (m *Manager) GC(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var errs []error
	links, err := netlink.LinkList()
	if err == nil {
		for _, l := range links {
			name := l.Attrs().Name
			if !m.ownsLink(name) {
				continue
			}
			if m.takenLocked(name) {
				continue
			}
			if err := netlink.LinkDel(l); err != nil {
				errs = append(errs, fmt.Errorf("netns: GC delete link %s: %w", name, err))
			}
		}
	} else if !isPermErr(err) {
		errs = append(errs, fmt.Errorf("netns: GC list links: %w", err))
	}
	if len(m.active) == 0 && !m.nftGCDone {
		if err := m.deleteNFTTable(); err != nil {
			errs = append(errs, err)
		} else {
			m.nftGCDone = true
		}
	}
	return errors.Join(errs...)
}

func isPermErr(err error) bool {
	return errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES)
}

// nftScript builds the per-worker nftables rules. It only matches traffic
// arriving on this worker's sandbox veth interfaces and only allows the proxy
// port toward this worker's own IPAM range (the per-sandbox host gateway),
// never to arbitrary host addresses or other services on the proxy port.
func nftScript(table, hostPrefix, cidr string, proxyPort int) string {
	return fmt.Sprintf(`table inet %s
delete table inet %s
table inet %s {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "%s*" ip daddr %s tcp dport %d accept
    iifname "%s*" drop
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "%s*" drop
    oifname "%s*" drop
  }
}
`, table, table, table, hostPrefix, cidr, proxyPort, hostPrefix, hostPrefix, hostPrefix)
}

func (m *Manager) ensureNFTLocked() error {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return fmt.Errorf("%w: nft binary not found (install nftables; proxy mode cannot be enabled)", ErrUnavailable)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nft, "-f", "-")
	cmd.Stdin = strings.NewReader(nftScript(m.cfg.TableName(), m.cfg.hostPrefix(), m.cfg.CIDR, m.cfg.ProxyPort))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: apply nftables rules: %v: %s", ErrUnavailable, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (m *Manager) deleteNFTTable() error {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nft, "delete", "table", "inet", m.cfg.TableName())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := stderr.String()
		if strings.Contains(msg, "No such file or directory") || strings.Contains(msg, "does not exist") {
			return nil
		}
		return fmt.Errorf("netns: delete nft table: %v: %s", err, strings.TrimSpace(msg))
	}
	return nil
}

// NFTTableExists is a test helper reporting whether any Airlock per-worker
// nftables table exists.
func NFTTableExists() bool {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, nft, "list", "tables").Output()
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "table" && fields[1] == "inet" && strings.HasPrefix(fields[2], "airlock") {
			return true
		}
	}
	return false
}

// airlockLinkRe matches legacy (4-hex) and current (6-hex) per-worker veth
// prefixes so diagnostics and GC see interfaces created by any worker version.
var airlockLinkRe = regexp.MustCompile(`^(airlock-|al[0-9a-f]{4,6}-|sb-|sb[0-9a-f]{4,6}-)`)

// ListAirlockLinks returns interface names belonging to any Airlock worker
// (test/GC diagnostics).
func ListAirlockLinks() ([]string, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range links {
		n := l.Attrs().Name
		if airlockLinkRe.MatchString(n) {
			out = append(out, n)
		}
	}
	return out, nil
}
