//go:build !linux

package netns

import (
	"context"
	"errors"
	"net"
)

var ErrUnavailable = errors.New("netns: only supported on Linux")

type Config struct {
	CIDR      string
	ProxyPort int
}

type Attachment struct {
	SandboxID string
	HostIf    string
	PeerIf    string
	HostIP    net.IP
	SandboxIP net.IP
	Slot      int
	ProxyPort int
}

type Manager struct{}

func NewManager(cfg Config) (*Manager, error)       { return nil, ErrUnavailable }
func (m *Manager) Config() Config                   { return Config{} }
func (m *Manager) Lookup(string) *Attachment        { return nil }
func (m *Manager) LookupByIP(net.IP) (string, bool) { return "", false }
func (m *Manager) UsedIPAM() int                    { return 0 }
func (m *Manager) Attach(context.Context, string, int) (*Attachment, error) {
	return nil, ErrUnavailable
}
func (m *Manager) Detach(context.Context, string) error { return nil }
func (m *Manager) GC(context.Context) error             { return ErrUnavailable }
func NFTTableExists() bool                              { return false }
func ListAirlockLinks() ([]string, error)               { return nil, ErrUnavailable }
