package worker

import (
	"errors"
	"fmt"
	"sync"
)

// UIDAllocator hands out a host uid/gid range of 65536 ids per sandbox.
// Sandbox root (container uid 0) maps to host base + slot*65536.
type UIDAllocator struct {
	Base  uint32
	Slots int

	mu   sync.Mutex
	used []bool
}

// NewUIDAllocator creates an allocator for [base, base+slots*65536).
func NewUIDAllocator(base uint32, slots int) (*UIDAllocator, error) {
	if slots <= 0 {
		return nil, errors.New("worker: uid slots must be positive")
	}
	maxSlots := int((uint64(^uint32(0)) + 1 - uint64(base)) / 65536)
	if slots > maxSlots {
		return nil, fmt.Errorf("worker: uid range exceeds 32-bit uid space (base=%d slots=%d max=%d)", base, slots, maxSlots)
	}
	return &UIDAllocator{Base: base, Slots: slots, used: make([]bool, slots)}, nil
}

// Alloc reserves one slot and returns the slot index and host uid/gid base.
func (a *UIDAllocator) Alloc() (slot int, hostUID, hostGID uint32, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, u := range a.used {
		if !u {
			a.used[i] = true
			base := a.Base + uint32(i)*65536
			return i, base, base, nil
		}
	}
	return -1, 0, 0, errors.New("worker: no free uid slots")
}

// Free releases a previously allocated slot.
func (a *UIDAllocator) Free(slot int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if slot >= 0 && slot < len(a.used) {
		a.used[slot] = false
	}
}

// InUse returns the number of allocated slots.
func (a *UIDAllocator) InUse() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, u := range a.used {
		if u {
			n++
		}
	}
	return n
}
