package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const svcRef = "abcdefghij0123456789"

func TestParse_ServiceCommands(t *testing.T) {
	c, err := parse([]string{"service", "enable", svcRef, "storage", "--quota-mb", "2048", "--no-wait"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c.body)
	if c.method != "PUT" || c.path != "/v1/projects/"+svcRef+"/services/storage" || c.wait != "" ||
		string(b) != `{"enabled":true,"quota_mb":2048}` || c.before != storageNotice || c.ref != svcRef {
		t.Fatalf("enable: %+v %s", c, b)
	}
	c, err = parse([]string{"service", "enable", svcRef, "realtime", "--service-role", "--max-sockets", "10"})
	b, _ = json.Marshal(c.body)
	if err != nil || c.wait != "done" || string(b) != `{"enabled":true,"service_role":true,"max_sockets":10}` || c.before != "" {
		t.Fatalf("realtime: %+v %s %v", c, b, err)
	}
	c, err = parse([]string{"service", "disable", svcRef, "functions"})
	b, _ = json.Marshal(c.body)
	if err != nil || c.method != "PUT" || string(b) != `{"enabled":false}` {
		t.Fatalf("disable: %+v %s %v", c, b, err)
	}
	c, err = parse([]string{"service", "show", svcRef})
	if err != nil || c.method != "GET" || c.path != "/v1/projects/"+svcRef+"/services" {
		t.Fatalf("show: %+v %v", c, err)
	}
	var ue usageError
	for _, args := range [][]string{
		{"service", "enable", svcRef, "storage", "--mem-mb", "256"}, // another service's flag
		{"service", "enable", svcRef, "vectors"},
		{"service", "enable", svcRef},
		{"service", "disable", svcRef, "storage", "--quota-mb", "1"}, // no settings on a disable
		{"service", "show", svcRef, "storage"},
	} {
		if _, err := parse(args); !errors.As(err, &ue) {
			t.Errorf("%v: %v, want a usage error", args, err)
		}
	}
}

// A show of a project with Storage on says on stderr that its objects are in
// no backup; one without says nothing.
func TestServiceShow_StorageNotice(t *testing.T) {
	var w bytes.Buffer
	if svcShowNotes(&w, 200, []byte(`{"ref":"x","storage":{"quota_mb":1},"realtime":null,"functions":null}`)) != 0 ||
		!strings.Contains(w.String(), "in no backup") {
		t.Errorf("with storage: %q", w.String())
	}
	w.Reset()
	if svcShowNotes(&w, 200, []byte(`{"ref":"x","storage":null,"realtime":null,"functions":null}`)) != 0 || w.Len() != 0 {
		t.Errorf("without storage: %q", w.String())
	}
}

// Each setting is sent only when its flag is given, and then as given:
// --service-role=false is sent false and a figure of 0 is sent 0 (back to the
// default); a flag not given is absent, so the stored value stays.
func TestParse_ServiceEnableSendsOnlyTheFlagsGiven(t *testing.T) {
	for _, c := range []struct {
		args []string
		body string
	}{
		{[]string{"realtime"}, `{"enabled":true}`},
		{[]string{"realtime", "--max-sockets", "50"}, `{"enabled":true,"max_sockets":50}`},
		{[]string{"realtime", "--service-role"}, `{"enabled":true,"service_role":true}`},
		{[]string{"realtime", "--service-role=true"}, `{"enabled":true,"service_role":true}`},
		{[]string{"realtime", "--service-role=false"}, `{"enabled":true,"service_role":false}`},
		{[]string{"realtime", "--max-sockets", "0"}, `{"enabled":true,"max_sockets":0}`},
		{[]string{"storage", "--file-size-limit-mb", "0"}, `{"enabled":true,"file_size_limit_mb":0}`},
		{[]string{"storage", "--quota-mb", "0", "--file-size-limit-mb", "7"}, `{"enabled":true,"quota_mb":0,"file_size_limit_mb":7}`},
		{[]string{"functions", "--mem-mb", "0"}, `{"enabled":true,"mem_mb":0}`},
	} {
		got, err := parse(append([]string{"service", "enable", svcRef}, c.args...))
		b, _ := json.Marshal(got.body)
		if err != nil || string(b) != c.body {
			t.Errorf("%v: %s %v, want %s", c.args, b, err, c.body)
		}
	}
	var ue usageError
	for _, args := range [][]string{
		{"realtime", "--service-role=maybe"},
		{"storage", "--service-role=false"}, // another service's flag, false or not
	} {
		if _, err := parse(append([]string{"service", "enable", svcRef}, args...)); !errors.As(err, &ue) {
			t.Errorf("%v: %v, want a usage error", args, err)
		}
	}
}
