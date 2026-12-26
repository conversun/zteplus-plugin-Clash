//go:build !linux

package main

func spaceOK(dir string, size int) bool { return true }
