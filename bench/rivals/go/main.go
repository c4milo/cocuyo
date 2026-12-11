// Go's side of the rivals' comparison (bench/rivals/README.md): a net.Resolver with Go's own
// resolver, asked for the A record of distinct names, each when the schedule says it is due, with
// at most in_flight out at once. The warm-up and the measured row each build their own resolver,
// as the Zig clients build their own channel or engine for each.
//
//	go-client <port> <period_ns> <in_flight> <total> <warm_up> <responder_pid>
//
// On Linux it reads the CPU time of process responder_pid before and after the measured row; 0
// names no process. It prints one line of JSON, which bench/rivals/run.py reads.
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
	late      []uint64
}

func argument(index int) uint64 {
	value, err := strconv.ParseUint(os.Args[index], 10, 64)
	if err != nil {
		panic("every argument is a whole number")
	}
	return value
}

func main() {
	if len(os.Args) != 7 {
		panic("go-client <port> <period_ns> <in_flight> <total> <warm_up> <responder_pid>")
	}
	responder := argument(6)
	server := fmt.Sprintf("127.0.0.1:%d", argument(1))
	inFlight := int(argument(3))
	if warmUp := int(argument(5)); warmUp > 0 {
		run(newResolver(server), row{periodNs: 0, inFlight: inFlight, total: warmUp, prefix: "w"})
	}
	cpuBefore, responderBefore := cpuNs(), responderNs(responder)
	measured := run(newResolver(server), row{periodNs: argument(2), inFlight: inFlight, total: int(argument(4)), prefix: "h"})
	responderAfter, cpuAfter := responderNs(responder), cpuNs()
	report(measured, used{cpuNs: cpuAfter - cpuBefore, rssKib: peakKib(), responderNs: responderAfter - responderBefore})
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
// from then to its result. Its lateness is how long after then it started.
func run(resolver *net.Resolver, r row) outcome {
	room := make(chan struct{}, r.inFlight)
	latencies := make([]uint64, r.total)
	late := make([]uint64, r.total)
	answered := make([]bool, r.total)
	var lookups sync.WaitGroup
	begin := time.Now()
	for index := range r.total {
		room <- struct{}{}
		due := begin.Add(time.Duration(r.periodNs * uint64(index)))
		waitUntil(due)
		late[index] = uint64(max(time.Since(due), 0).Nanoseconds())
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
	return outcome{elapsedNs: uint64(time.Since(begin).Nanoseconds()), failures: failures, latencies: latencies, late: late}
}

func atPermille(sorted []uint64, permille int) uint64 {
	return sorted[len(sorted)*permille/1000]
}

// used is what the process and the responder used over the measured row.
type used struct {
	cpuNs, rssKib, responderNs uint64
}

func report(measured outcome, u used) {
	sorted := slices.Clone(measured.latencies)
	slices.Sort(sorted)
	late := slices.Clone(measured.late)
	slices.Sort(late)
	fmt.Printf("{\"lookups\": %d, \"elapsed_ns\": %d, \"failures\": %d, \"p50_ns\": %d, \"p99_ns\": %d, "+
		"\"p999_ns\": %d, \"max_ns\": %d, \"late_p99_ns\": %d, \"cpu_ns\": %d, \"rss_kib\": %d, \"responder_ns\": %d, "+
		"\"version\": \"%s\"}\n",
		len(sorted), measured.elapsedNs, measured.failures, atPermille(sorted, 500), atPermille(sorted, 990),
		atPermille(sorted, 999), sorted[len(sorted)-1], atPermille(late, 990), u.cpuNs, u.rssKib, u.responderNs, runtime.Version())
}
