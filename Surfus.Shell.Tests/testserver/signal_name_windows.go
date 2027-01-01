//go:build windows

package main

import "syscall"

func posixSignalName(sig syscall.Signal) string {
	return ""
}
