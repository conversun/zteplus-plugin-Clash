package main

import "golang.org/x/sys/unix"

func spaceOK(dir string, size int) bool {
	var s unix.Statfs_t
	return unix.Statfs(dir, &s) == nil && s.Bavail*uint64(s.Bsize) > uint64(size)+(3<<20)
}
