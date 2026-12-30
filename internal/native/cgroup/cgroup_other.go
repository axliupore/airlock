//go:build !linux

// Package cgroup is a stub outside Linux. The real implementation lives in
// cgroup_linux.go and requires cgroup v2.
package cgroup

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("cgroup: only supported on Linux with cgroup v2")

type Resources struct {
	CPUMilli    int64
	MemoryBytes int64
	PidsLimit   int64
}

type Stats struct {
	CPUUsec       int64
	MemoryCurrent int64
	MemoryPeak    int64
	PidsCurrent   int64
	PidsPeak      int64
	OOMKills      int64
}

type Events struct {
	Max          int64
	OOM          int64
	OOMKill      int64
	OOMGroupKill int64
}

type Manager struct {
	Root       string
	WorkerName string
}

func NewManager(root, workerName string) (*Manager, error) { return nil, errUnsupported }
func (m *Manager) WorkerPath() string                      { return "" }
func (m *Manager) EnsureWorker() error                     { return errUnsupported }

type Session struct {
	Path     string
	InitPath string
	Res      Resources
}

type ExecGroup struct {
	Path        string
	Parent      string
	MemoryLimit int64
	PidsLimit   int64
}

func (m *Manager) CreateSession(string, Resources) (*Session, error) { return nil, errUnsupported }
func (s *Session) UpdateResources(Resources) error                   { return errUnsupported }
func (s *Session) AddInit(int) error                                 { return errUnsupported }
func (s *Session) ExecPath(string) string                            { return "" }
func (s *Session) CreateExec(string) (*ExecGroup, error)             { return nil, errUnsupported }
func (s *Session) Kill() error                                       { return errUnsupported }
func (s *Session) Stats() (Stats, error)                             { return Stats{}, errUnsupported }
func (s *Session) Events() (Events, error)                           { return Events{}, errUnsupported }
func (s *Session) Freeze(bool) error                                 { return errUnsupported }
func (s *Session) Destroy(context.Context) error                     { return errUnsupported }
func (s *Session) RemoveEmpty() error                                { return errUnsupported }
func (g *ExecGroup) AddProc(int) error                               { return errUnsupported }
func (g *ExecGroup) Kill() error                                     { return errUnsupported }
func (g *ExecGroup) Stats() (Stats, error)                           { return Stats{}, errUnsupported }
func (g *ExecGroup) Events() (Events, error)                         { return Events{}, errUnsupported }
func (g *ExecGroup) Remove() error                                   { return errUnsupported }
func (g *ExecGroup) KillAndRemove(context.Context) error             { return errUnsupported }
func WaitEmpty(context.Context, string) error                        { return errUnsupported }
