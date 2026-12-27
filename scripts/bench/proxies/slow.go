// The rig's slow upstream (backend.sh): /slow?ms=N answers after N ms
// (default 1000), to hold many requests open through a proxy; /upload
// answers once it has read the whole body (the upload runs: a proxy cannot
// finish early and drop the rest).
package main

import (
	"io"
	"net/http"
	"strconv"
	"time"
)

func main() {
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
