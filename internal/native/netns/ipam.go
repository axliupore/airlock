// Package netns manages per-sandbox veth pairs, /30 IPAM and nftables rules
// for sandbox network isolation and egress proxy access.
package netns

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sync"
)

var ErrExhausted = errors.New("netns: IPAM exhausted")

// IPAM allocates /30 blocks from an IPv4 CIDR. For a block base B:
// host side = B+1, sandbox side = B+2, broadcast = B+3.
type IPAM struct {
	mu       sync.Mutex
	base     uint32
	numSlots int
	used     []bool
	usedN    int
}

// NewIPAM creates an IPAM for cidr (IPv4, prefix <= 30, e.g. 10.200.0.0/16).
func NewIPAM(cidr string) (*IPAM, error) {
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("netns: parse cidr %q: %w", cidr, err)
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("netns: only IPv4 CIDRs are supported: %q", cidr)
	}
	ones, bits := n.Mask.Size()
	if bits != 32 || ones > 30 {
		return nil, fmt.Errorf("netns: cidr %q prefix must be <= /30 IPv4", cidr)
	}
	base := ip4.Mask(n.Mask).To4()
	baseU := binaryIP(base)
	// number of /30 blocks: 2^(30-ones)
	slots := 1 << uint(30-ones)
	if slots <= 0 {
		return nil, fmt.Errorf("netns: invalid cidr %q", cidr)
	}
	return &IPAM{base: baseU, numSlots: slots, used: make([]bool, slots)}, nil
}

func binaryIP(ip net.IP) uint32 {
	ip4 := ip.To4()
	return uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3])
}

func uint32IP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
}

// Alloc reserves one /30 block and returns slot index, host IP (base+1) and
// sandbox IP (base+2).
func (a *IPAM) Alloc() (slot int, hostIP, sandboxIP net.IP, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := 0; i < a.numSlots; i++ {
		if !a.used[i] {
			a.used[i] = true
			a.usedN++
			block := a.base + uint32(i)*4
			return i, uint32IP(block + 1), uint32IP(block + 2), nil
		}
	}
	return -1, nil, nil, ErrExhausted
}

// Free releases a previously allocated slot.
func (a *IPAM) Free(slot int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if slot >= 0 && slot < a.numSlots && a.used[slot] {
		a.used[slot] = false
		a.usedN--
	}
}

// Used returns the number of allocated blocks.
func (a *IPAM) Used() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.usedN
}

// InterfaceNames deterministically derives host (airlock-xxxxxx, <=15 chars)
// and peer (sb-xxxxxx, <=9 chars) interface names from a sandbox id, avoiding
// collisions with taken names and extending the hash suffix if needed.
func InterfaceNames(id string, taken func(string) bool) (host, peer string, err error) {
	for attempt := 0; attempt < 256; attempt++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s#%d", id, attempt)))
		short := hex.EncodeToString(h[:3])
		candHost := "airlock-" + short
		candPeer := "sb-" + short
		if taken != nil && (taken(candHost) || taken(candPeer)) {
			continue
		}
		return candHost, candPeer, nil
	}
	return "", "", errors.New("netns: unable to derive unique interface names")
}
