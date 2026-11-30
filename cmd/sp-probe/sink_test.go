package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSink_RecordsEachDocumentOnALine(t *testing.T) {
	var log bytes.Buffer
	srv := httptest.NewServer(&sinkHandler{log: &log})
	defer srv.Close()
	for _, c := range []struct {
		method, body string
		code         int
	}{
		{"POST", "{\n \"code\": \"pooler-ended\"\n}", 204},
		{"POST", "not json", 400},
		{"POST", "{} {}", 400},
		{"GET", "", 400},
		{"POST", `{"big":"` + strings.Repeat("x", 64<<10) + `"}`, 400},
		{"POST", `{"code":"test"}`, 204},
	} {
		r, _ := http.NewRequest(c.method, srv.URL, strings.NewReader(c.body))
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != c.code {
			t.Errorf("%s %.20q: %d, want %d", c.method, c.body, resp.StatusCode, c.code)
		}
	}
	if got, want := log.String(), "{\"code\":\"pooler-ended\"}\n{\"code\":\"test\"}\n"; got != want {
		t.Errorf("log %q, want %q", got, want)
	}
}
