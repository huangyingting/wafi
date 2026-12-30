// connhold: P5 of docs/benchmarks/evaluation.md. Opens N TLS connections to a proxy
// at a fixed rate, has each make one request (keep-alive), holds them all,
// then checks that a sample still answers. Prints one JSON line: how many
// opened, the TCP connect, TLS handshake and first-response latency
// percentiles (ms), and the share of the sample still served after the hold.
//
//	connhold -target host:443 -n 50000 -rate 2000 -hold 30s [-local ip] [-h2]
//
// The proxy's memory is sampled by conns.sh while the connections are held
// (it waits for the "held" line this tool prints to stderr).
//
// With -churn full|resume (P4, resume.sh) it instead opens connections back
// to back from -workers goroutines for -secs seconds, one request each
// (Connection: close): a full TLS 1.3 handshake every time, or resuming the
// session from the ticket of an earlier connection. It prints connections a
// second and the share that actually resumed.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
)

type conn struct {
	tls  *tls.Conn
	h2   *http2.ClientConn
	read *bufio.Reader
}

func pct(v []float64, p float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	i := int(p / 100 * float64(len(v)-1))
	return float64(int(v[i]*1000)) / 1000
}

func main() {
	target := flag.String("target", "10.0.0.70:443", "host:port")
	n := flag.Int("n", 10000, "connections")
	rate := flag.Int("rate", 2000, "connections opened a second")
	hold := flag.Duration("hold", 30*time.Second, "how long all of them are held")
	local := flag.String("local", "", "source address")
	useH2 := flag.Bool("h2", false, "HTTP/2 instead of HTTP/1.1")
	sample := flag.Int("sample", 200, "connections asked again after the hold")
	churn := flag.String("churn", "", "full or resume: connection churn instead")
	workers := flag.Int("workers", 128, "churn: connections at a time")
	secs := flag.Int("secs", 20, "churn: seconds")
	flag.Parse()
	if *churn != "" {
		churnRun(*target, *churn, *workers, time.Duration(*secs)*time.Second)
		return
	}

	var mu sync.Mutex
	var connect, handshake, first []float64
	var failedConnect, failedTLS, failedRequest atomic.Int64
	held := make([]*conn, 0, *n)
	dialer := net.Dialer{Timeout: 10 * time.Second}
	if *local != "" {
		dialer.LocalAddr = &net.TCPAddr{IP: net.ParseIP(*local)}
	}
	protos := []string{"http/1.1"}
	if *useH2 {
		protos = []string{"h2"}
	}
	request := func(c *conn) error {
		if c.h2 != nil {
			req, _ := http.NewRequest("GET", "https://bench.test/1k", nil)
			resp, err := c.h2.RoundTrip(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			_, err = io.Copy(io.Discard, resp.Body)
			return err
		}
		if _, err := fmt.Fprintf(c.tls, "GET /1k HTTP/1.1\r\nHost: bench.test\r\n\r\n"); err != nil {
			return err
		}
		resp, err := http.ReadResponse(c.read, nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}

	start := time.Now()
	var wg sync.WaitGroup
	tick := time.NewTicker(time.Second / time.Duration(*rate))
	for i := 0; i < *n; i++ {
		<-tick.C
		wg.Add(1)
		go func() {
			defer wg.Done()
			t0 := time.Now()
			raw, err := dialer.Dial("tcp", *target)
			if err != nil {
				failedConnect.Add(1)
				return
			}
			t1 := time.Now()
			c := tls.Client(raw, &tls.Config{ServerName: "bench.test", InsecureSkipVerify: true, NextProtos: protos})
			c.SetDeadline(time.Now().Add(15 * time.Second))
			if err := c.Handshake(); err != nil {
				failedTLS.Add(1)
				raw.Close()
				return
			}
			t2 := time.Now()
			hc := &conn{tls: c, read: bufio.NewReader(c)}
			if *useH2 {
				hc.h2, err = (&http2.Transport{}).NewClientConn(c)
				if err != nil {
					failedTLS.Add(1)
					c.Close()
					return
				}
			}
			if err := request(hc); err != nil {
				failedRequest.Add(1)
				c.Close()
				return
			}
			t3 := time.Now()
			c.SetDeadline(time.Time{})
			mu.Lock()
			connect = append(connect, t1.Sub(t0).Seconds()*1000)
			handshake = append(handshake, t2.Sub(t1).Seconds()*1000)
			first = append(first, t3.Sub(t2).Seconds()*1000)
			held = append(held, hc)
			mu.Unlock()
		}()
	}
	wg.Wait()
	tick.Stop()
	opened := len(held)
	openSecs := time.Since(start).Seconds()
	fmt.Fprintf(os.Stderr, "held %d\n", opened)
	time.Sleep(*hold)

	// A sample, spread over the connections, asked again.
	alive, asked := 0, 0
	if opened > 0 {
		step := opened / *sample
		if step == 0 {
			step = 1
		}
		for i := 0; i < opened; i += step {
			asked++
			hc := held[i]
			hc.tls.SetDeadline(time.Now().Add(10 * time.Second))
			if request(hc) == nil {
				alive++
			}
		}
	}
	out := map[string]any{
		"n": *n, "opened": opened, "open_seconds": float64(int(openSecs*10)) / 10,
		"failed_connect": failedConnect.Load(), "failed_tls": failedTLS.Load(), "failed_request": failedRequest.Load(),
		"connect_p50_ms": pct(connect, 50), "connect_p99_ms": pct(connect, 99),
		"handshake_p50_ms": pct(handshake, 50), "handshake_p99_ms": pct(handshake, 99),
		"first_response_p99_ms": pct(first, 99),
		"sample_asked":          asked, "sample_served": alive,
	}
	json.NewEncoder(os.Stdout).Encode(out)
	for _, hc := range held {
		hc.tls.Close()
	}
}

// churnRun opens connections back to back (see the file comment).
func churnRun(target, mode string, workers int, d time.Duration) {
	var done, resumed, failed atomic.Int64
	deadline := time.Now().Add(d)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			// Each worker keeps its own sessions, as each client does: TLS 1.3
			// tickets are for one use, and a shared cache hands one ticket to
			// several connections at once.
			var cache tls.ClientSessionCache
			if mode == "resume" {
				cache = tls.NewLRUClientSessionCache(8)
			}
			cfg := &tls.Config{ServerName: "bench.test", InsecureSkipVerify: true,
				NextProtos: []string{"http/1.1"}, ClientSessionCache: cache, MinVersion: tls.VersionTLS13}
			for time.Now().Before(deadline) {
				c, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", target, cfg)
				if err != nil {
					failed.Add(1)
					continue
				}
				c.SetDeadline(time.Now().Add(10 * time.Second))
				fmt.Fprintf(c, "GET /1k HTTP/1.1\r\nHost: bench.test\r\nConnection: close\r\n\r\n")
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				if err == nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					// Read on to the server's close: a session ticket can come
					// after the response, and is only taken in by a read.
					io.Copy(io.Discard, c)
					done.Add(1)
					if c.ConnectionState().DidResume {
						resumed.Add(1)
					}
				} else {
					failed.Add(1)
				}
				c.Close()
			}
		}(w)
	}
	wg.Wait()
	n := done.Load()
	share := 0.0
	if n > 0 {
		share = float64(resumed.Load()) / float64(n)
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{
		"mode": mode, "conns_per_s": int(float64(n) / d.Seconds()), "resumed_share": float64(int(share*1000)) / 1000,
		"failed": failed.Load(),
	})
}
