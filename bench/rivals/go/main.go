// Go's side of the rivals' comparison (bench/rivals/README.md): one net.Resolver with Go's own
// resolver, asked for the A record of distinct names, each when the schedule says it is due, with
// at most in_flight out at once.
//
//	go-client <port> <period_ns> <in_flight> <total> <warm_up>
//
// It prints one line of JSON, which bench/rivals/run.py reads.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type row struct {
	periodNs uint64
	inFlight int
	total    int
	prefix   string
}

type outcome struct {
	elapsedNs uint64
	failures  int
	latencies []uint64
}

func argument(index int) uint64 {
	value, err := strconv.ParseUint(os.Args[index], 10, 64)
	if err != nil {
		panic("every argument is a whole number")
	}
	return value
}

func main() {
	if len(os.Args) != 6 {
		panic("go-client <port> <period_ns> <in_flight> <total> <warm_up>")
	}
	port := argument(1)
	resolver := newResolver(fmt.Sprintf("127.0.0.1:%d", port))
	inFlight := int(argument(3))
	run(resolver, row{periodNs: 0, inFlight: inFlight, total: int(argument(5)), prefix: "w"})
	cpuBefore, _ := usage()
	measured := run(resolver, row{periodNs: argument(2), inFlight: inFlight, total: int(argument(4)), prefix: "h"})
	cpuAfter, rss := usage()
	report(measured, cpuAfter-cpuBefore, rss)
}

// newResolver is Go's own resolver, PreferGo, which dials the responder for every exchange in
// place of the servers resolv.conf names. Every other option is Go's default.
func newResolver(server string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, server)
		},
	}
}

// run runs one row: lookup index is due index periods after the row began, and its latency runs
// from then to its result.
func run(resolver *net.Resolver, r row) outcome {
	room := make(chan struct{}, r.inFlight)
	latencies := make([]uint64, r.total)
	answered := make([]bool, r.total)
	var lookups sync.WaitGroup
	begin := time.Now()
	for index := range r.total {
		room <- struct{}{}
		due := begin.Add(time.Duration(r.periodNs * uint64(index)))
		time.Sleep(time.Until(due))
		name := fmt.Sprintf("%s%d.example.", r.prefix, index)
		lookups.Go(func() {
			_, err := resolver.LookupNetIP(context.Background(), "ip4", name)
			latencies[index] = uint64(time.Since(due).Nanoseconds())
			answered[index] = err == nil
			<-room
		})
	}
	lookups.Wait()
	failures := 0
	for _, ok := range answered {
		if !ok {
			failures++
		}
	}
	return outcome{elapsedNs: uint64(time.Since(begin).Nanoseconds()), failures: failures, latencies: latencies}
}

// usage is the CPU time of every thread of the process, in nanoseconds, and its peak resident set
// in KiB.
func usage() (uint64, uint64) {
	var value syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &value); err != nil {
		panic(err)
	}
	ns := func(time syscall.Timeval) uint64 { return uint64(time.Nano()) }
	kib := uint64(value.Maxrss)
	if runtime.GOOS == "darwin" {
		kib /= 1024
	}
	return ns(value.Utime) + ns(value.Stime), kib
}

func atPermille(sorted []uint64, permille int) uint64 {
	return sorted[len(sorted)*permille/1000]
}

func report(measured outcome, cpuNs, rssKib uint64) {
	sorted := slices.Clone(measured.latencies)
	slices.Sort(sorted)
	fmt.Printf("{\"lookups\": %d, \"elapsed_ns\": %d, \"failures\": %d, \"p50_ns\": %d, \"p99_ns\": %d, "+
		"\"p999_ns\": %d, \"max_ns\": %d, \"cpu_ns\": %d, \"rss_kib\": %d, \"version\": \"%s\"}\n",
		len(sorted), measured.elapsedNs, measured.failures, atPermille(sorted, 500), atPermille(sorted, 990),
		atPermille(sorted, 999), sorted[len(sorted)-1], cpuNs, rssKib, runtime.Version())
}
