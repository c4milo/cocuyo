package main

import (
	"bytes"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// The timer waitUntil reads. Go's own timers wait in epoll, whose timeout counts whole
// milliseconds, so a lookup due in 200 µs would start up to 1 ms late. A raw nanosleep is exact,
// but it holds the only P of a client pinned to one core, and the goroutines that read replies
// then wait for the runtime to take the P back, up to 10 ms. A timerfd is exact, and Go's poller
// reads it, so the goroutine that waits gives up its P.
var (
	timerOnce sync.Once
	timer     *os.File
)

type itimerspec struct {
	interval syscall.Timespec
	value    syscall.Timespec
}

// waitUntil blocks the calling goroutine until due, through the poller.
func waitUntil(due time.Time) {
	wait := time.Until(due)
	if wait <= 0 {
		return
	}
	timerOnce.Do(openTimer)
	spec := itimerspec{value: syscall.NsecToTimespec(wait.Nanoseconds())}
	if _, _, errno := syscall.Syscall6(syscall.SYS_TIMERFD_SETTIME, timer.Fd(), 0, uintptr(unsafe.Pointer(&spec)), 0, 0, 0); errno != 0 {
		panic(errno)
	}
	var expirations [8]byte
	if _, err := timer.Read(expirations[:]); err != nil {
		panic(err)
	}
}

// openTimer makes the timerfd. os.NewFile adds a descriptor that does not block to Go's poller.
func openTimer() {
	const clockMonotonic, nonBlock, closeOnExec = 1, syscall.O_NONBLOCK, syscall.O_CLOEXEC
	fd, _, errno := syscall.RawSyscall(syscall.SYS_TIMERFD_CREATE, clockMonotonic, nonBlock|closeOnExec, 0)
	if errno != 0 {
		panic(errno)
	}
	timer = os.NewFile(fd, "timerfd")
}

// cpuNs is the CPU time of every thread of the process, in nanoseconds.
func cpuNs() uint64 {
	var value syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &value); err != nil {
		panic(err)
	}
	return uint64(value.Utime.Nano() + value.Stime.Nano())
}

// peakKib is the peak resident set of this program, in KiB: the VmHWM line of /proc/self/status.
// Linux's ru_maxrss keeps the peak the process had before its exec, which is the parent's.
func peakKib() uint64 {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		panic(err)
	}
	return vmHwmKib(status)
}

func vmHwmKib(status []byte) uint64 {
	_, rest, found := bytes.Cut(status, []byte("\nVmHWM:"))
	if !found {
		panic("/proc/self/status has no VmHWM line")
	}
	fields := bytes.Fields(rest)
	kib, err := strconv.ParseUint(string(fields[0]), 10, 64)
	if err != nil {
		panic(err)
	}
	return kib
}

// responderNs is the CPU time of process pid so far, in nanoseconds: the first field of
// /proc/<pid>/schedstat. It is 0 for pid 0.
func responderNs(pid uint64) uint64 {
	if pid == 0 {
		return 0
	}
	text, err := os.ReadFile("/proc/" + strconv.FormatUint(pid, 10) + "/schedstat")
	if err != nil {
		panic(err)
	}
	return schedstatNs(text)
}

// schedstatNs is the first field of a schedstat file.
func schedstatNs(text []byte) uint64 {
	field, _, found := bytes.Cut(text, []byte(" "))
	if !found {
		panic("a schedstat file has three fields")
	}
	value, err := strconv.ParseUint(string(field), 10, 64)
	if err != nil {
		panic(err)
	}
	return value
}
