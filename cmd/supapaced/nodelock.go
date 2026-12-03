package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// lockNodeConfig serialises the writers of the node file — `supapaced init`
// and `supapaced images upgrade`, each a read, then a write of the whole file
// by rename — so that neither writes over a change the other made after its
// read. It takes an exclusive lock on the node configuration directory, not
// waiting; a directory that does not exist yet (a first init) has nothing to
// lose. The daemon and every other command only read the file.
func lockNodeConfig() (unlock func(), err error) {
	f, err := os.Open(filepath.Dir(paths.NodeJSON()))
	if errors.Is(err, fs.ErrNotExist) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another supapaced init or images upgrade is changing %s: run again once it has finished", paths.NodeJSON())
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
