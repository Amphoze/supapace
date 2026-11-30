package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// sinkBodyMax bounds one delivered document.
const sinkBodyMax = 64 << 10

// sinkCommand is `sp-probe sink --listen ADDR --log FILE`: an alert sink for
// the suite. Each POST whose body is one JSON document of at most 64 KiB is
// answered 204 and appended to FILE as one line; anything else is answered
// 400 and not recorded.
func sinkCommand(args []string, stdout io.Writer) verdict {
	fs := flag.NewFlagSet("sp-probe sink", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listenAddr := fs.String("listen", "", "")
	logFile := fs.String("log", "", "")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 0 || *listenAddr == "" || *logFile == "" {
		return errorVerdict("usage: sink --listen ADDR --log FILE")
	}
	log, err := os.OpenFile(*logFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return errorVerdict("%s", plain(err.Error()))
	}
	defer log.Close()
	l, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return errorVerdict("%s", plain(err.Error()))
	}
	fmt.Fprintln(stdout, "listening", l.Addr())
	srv := &http.Server{Handler: &sinkHandler{log: log}, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
	return errorVerdict("%s", plain(srv.Serve(l).Error()))
}

type sinkHandler struct {
	mu  sync.Mutex
	log io.Writer
}

func (h *sinkHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(io.LimitReader(r.Body, sinkBodyMax+1))
	var doc json.RawMessage
	if r.Method != http.MethodPost || err != nil || len(b) > sinkBodyMax || json.Unmarshal(b, &doc) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var line bytes.Buffer
	if json.Compact(&line, doc) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	line.WriteByte('\n')
	h.mu.Lock()
	_, err = h.log.Write(line.Bytes())
	h.mu.Unlock()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
