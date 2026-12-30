// The rig's slow upstream (backend.sh): /slow?ms=N answers after N ms
// (default 1000), to hold many requests open through a proxy; /upload
// answers once it has read the whole body (the upload runs: a proxy cannot
// finish early and drop the rest); /flaky?pct=N answers 503 to N% of
// requests (every request counted: a proxy that retries shows as more
// requests here than its clients sent, scripts/eval/resilience/backend.sh), and /count reports
// the requests seen since the last /count.
package main

import (
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

func main() {
	var seen, flakes atomic.Int64
	http.HandleFunc("/flaky", func(w http.ResponseWriter, r *http.Request) {
		pct := 50
		if v, err := strconv.Atoi(r.URL.Query().Get("pct")); err == nil {
			pct = v
		}
		seen.Add(1)
		// Deterministic: every request whose number falls in the first pct
		// of each hundred fails.
		if int(flakes.Add(1)%100) < pct {
			http.Error(w, "flaky\n", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
	})
	http.HandleFunc("/count", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strconv.FormatInt(seen.Swap(0), 10) + "\n"))
	})
	http.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		ms := 1000
		if v, err := strconv.Atoi(r.URL.Query().Get("ms")); err == nil {
			ms = v
		}
		time.Sleep(time.Duration(ms) * time.Millisecond)
		w.Write([]byte("ok\n"))
	})
	http.HandleFunc("/upload", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		w.Write([]byte(strconv.FormatInt(n, 10) + "\n"))
	})
	(&http.Server{Addr: "127.0.0.1:8081"}).ListenAndServe()
}
