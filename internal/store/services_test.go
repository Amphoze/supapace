package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

// The settings operation never switches a service: a target whose services
// differ from the base's is refused and nothing is queued. Control: the same
// call with the services as they were is accepted.
func TestSubmitSettings_RefusesAServiceChange(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	before, err := s.ListOperations(ctx, r)
	must(t, err)
	on := ProjectSettings{Aud: []string{"x"}, Services: ServiceSettings{Realtime: &RealtimeSettings{}}}
	if _, err := s.SubmitSettings(ctx, r, ProjectSettings{}, on); !errors.Is(err, ErrConflict) {
		t.Fatalf("a service switched on by the settings: %v", err)
	}
	if after, err := s.ListOperations(ctx, r); err != nil || len(after) != len(before) {
		t.Fatalf("an operation was queued: %d before, %d after, %v", len(before), len(after), err)
	}
	if _, err := s.SubmitSettings(ctx, r, ProjectSettings{}, ProjectSettings{Aud: []string{"x"}}); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// A settings document without services encodes as before; the members are
// snake case and round-trip.
func TestServiceSettings_JSON(t *testing.T) {
	b, err := json.Marshal(ProjectSettings{Stopped: true})
	if err != nil || string(b) != `{"stopped":true}` {
		t.Fatalf("%s, %v", b, err)
	}
	in := ProjectSettings{Services: ServiceSettings{Storage: &StorageSettings{QuotaMB: 10, FileSizeLimitMB: 5},
		Realtime: &RealtimeSettings{ServiceRole: true, MaxSockets: 9}, Functions: &FunctionsSettings{MemMB: 256}}}
	b, err = json.Marshal(in)
	want := `{"services":{"storage":{"quota_mb":10,"file_size_limit_mb":5},"realtime":{"service_role":true,"max_sockets":9},"functions":{"mem_mb":256}}}`
	if err != nil || string(b) != want {
		t.Fatalf("%s, %v", b, err)
	}
	var out ProjectSettings
	if err := json.Unmarshal(b, &out); err != nil || !reflect.DeepEqual(in, out) {
		t.Fatalf("%+v, %v", out, err)
	}
}
