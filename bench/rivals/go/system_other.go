//go:build !linux

package main

import (
	"syscall"
	"time"
)

// waitUntil sleeps until due. Only Linux's numbers are published, and there waitUntil uses
// nanosleep.
func waitUntil(due time.Time) {
	time.Sleep(time.Until(due))
}

// cpuNs is the CPU time of every thread of the process, in nanoseconds.
func cpuNs() uint64 {
	var value syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &value); err != nil {
		panic(err)
	}
	return uint64(value.Utime.Nano() + value.Stime.Nano())
}

// peakKib is the peak resident set of the process in KiB. macOS counts ru_maxrss in bytes.
func peakKib() uint64 {
	var value syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &value); err != nil {
		panic(err)
	}
	return uint64(value.Maxrss) / 1024
}

// responderNs is 0: only Linux's numbers are published.
func responderNs(uint64) uint64 {
	return 0
}
