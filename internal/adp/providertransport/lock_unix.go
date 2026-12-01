//go:build !windows

package providertransport

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// acquireStateLock takes the single-driver lock for one state root (D-471-11).
// It uses flock, which the kernel releases when the process dies, so a crashed
// driver never leaves a stale lock behind. A second driver is refused rather
// than queued: two drivers on one state root could each sweep the other's
// containers.
func acquireStateLock(stateDir string) (func(), error) {
	file, err := os.OpenFile(filepath.Join(stateDir, "driver.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, errors.New("the state-root lock cannot be opened")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, errors.New("another driver already holds this state root")
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}
