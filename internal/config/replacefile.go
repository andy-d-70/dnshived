// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Andreas Dunkl

package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ReplaceFile puts data at path so that a crash leaves the old or the new content, never a part of it, and the new
// content survives a power cut once it returns. An existing file keeps its permissions and owner, as far as this
// process may set them; a symbolic link stays and its target is replaced. A new file gets mode.
func ReplaceFile(path string, data []byte, mode os.FileMode) (err error) {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var owner *syscall.Stat_t
	switch st, err := os.Stat(path); {
	case err == nil:
		mode = st.Mode().Perm()
		owner, _ = st.Sys().(*syscall.Stat_t)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if owner != nil {
		// Only root may give a file away; the group still matters to whoever reads it.
		if cerr := tmp.Chown(int(owner.Uid), int(owner.Gid)); cerr != nil {
			if cerr = tmp.Chown(-1, int(owner.Gid)); cerr != nil {
				return fmt.Errorf("keep the group of %s: %w", path, cerr)
			}
		}
	}
	if err = tmp.Chmod(mode); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}
