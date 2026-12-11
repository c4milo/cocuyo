package main

import (
	"testing"
	"time"
)

func TestVmHwmIsReadFromItsOwnLine(t *testing.T) {
	status := []byte("Name:\tgo-client\nVmPeak:\t  901234 kB\nVmHWM:\t    4180 kB\nVmRSS:\t    4000 kB\n")
	if got := vmHwmKib(status); got != 4180 {
		t.Fatalf("VmHWM read as %d, not 4180", got)
	}
}

func TestWaitUntilWaitsUntilDue(t *testing.T) {
	for _, wait := range []time.Duration{0, 200 * time.Microsecond, 5 * time.Millisecond} {
		due := time.Now().Add(wait)
		waitUntil(due)
		if early := time.Until(due); early > 0 {
			t.Fatalf("a wait of %v returned %v before it was due", wait, early)
		}
	}
}

func TestSchedstatNsIsTheFirstField(t *testing.T) {
	if got := schedstatNs([]byte("123456789 4567 89\n")); got != 123456789 {
		t.Fatalf("schedstatNs read %d", got)
	}
	if got := responderNs(0); got != 0 {
		t.Fatalf("responderNs(0) is %d", got)
	}
}
