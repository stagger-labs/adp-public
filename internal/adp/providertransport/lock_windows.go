//go:build windows

package providertransport

import (
	"errors"
	"path/filepath"
	"syscall"
)

// acquireStateLock takes the single-driver lock for one state root (D-471-11).
// It opens the lock file with a share mode of zero, so a second open fails for
// as long as the first handle lives, and the kernel closes the handle when the
// process dies.
func acquireStateLock(stateDir string) (func(), error) {
	name, err := syscall.UTF16PtrFromString(filepath.Join(stateDir, "driver.lock"))
	if err != nil {
		return nil, errors.New("the state-root lock path is invalid")
	}
	handle, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, errors.New("another driver already holds this state root")
	}
	return func() { _ = syscall.CloseHandle(handle) }, nil
}
