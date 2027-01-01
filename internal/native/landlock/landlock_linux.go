//go:build linux

package landlock

import (
	"errors"
	"fmt"

	landlock "github.com/landlock-lsm/go-landlock/landlock"
	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

// writeRights is the set of filesystem rights restricted by our policy.
// Reads and executes are deliberately not handled so they stay unrestricted.
// REFER is handled so cross-directory link/rename cannot be used to move a
// read-only file into a writable subtree (no rule grants REFER, so it stays
// denied). TRUNCATE is handled to close open(O_TRUNC)/ftruncate bypasses.
const writeRights = llsyscall.AccessFSWriteFile |
	llsyscall.AccessFSRemoveDir |
	llsyscall.AccessFSRemoveFile |
	llsyscall.AccessFSMakeChar |
	llsyscall.AccessFSMakeDir |
	llsyscall.AccessFSMakeReg |
	llsyscall.AccessFSMakeSock |
	llsyscall.AccessFSMakeFifo |
	llsyscall.AccessFSMakeBlock |
	llsyscall.AccessFSMakeSym |
	llsyscall.AccessFSTruncate |
	llsyscall.AccessFSRefer

// ProbeABI returns the kernel's Landlock ABI version.
func ProbeABI() (int, error) {
	return llsyscall.LandlockGetABIVersion()
}

// Apply installs the rule set on the current thread/process. The caller must
// have set no_new_privs first. Returns ErrUnsupported when Landlock is absent.
func Apply(p Policy) error {
	if !p.Enabled {
		return nil
	}
	abi, err := ProbeABI()
	if err != nil || abi < RequiredABI {
		if err == nil {
			err = fmt.Errorf("abi=%d", abi)
		}
		return fmt.Errorf("%w: Landlock ABI >= %d required (got %d: %v)", ErrUnsupported, RequiredABI, abi, err)
	}
	cfg, err := landlock.NewConfig(landlock.AccessFSSet(writeRights))
	if err != nil {
		return fmt.Errorf("landlock config: %w", err)
	}
	var rules []landlock.Rule
	if len(p.WritableDirs) > 0 {
		rules = append(rules, landlock.RWDirs(p.WritableDirs...).IgnoreIfMissing())
	}
	if len(p.WritableFiles) > 0 {
		rules = append(rules, landlock.RWFiles(p.WritableFiles...).IgnoreIfMissing())
	}
	// No BestEffort: silently dropping unsupported rights would weaken the
	// boundary. Fail closed instead.
	if err := cfg.RestrictPaths(rules...); err != nil {
		return fmt.Errorf("landlock restrict: %w", err)
	}
	return nil
}

// IsUnsupported reports whether err means Landlock is unavailable.
func IsUnsupported(err error) bool {
	return errors.Is(err, ErrUnsupported)
}
