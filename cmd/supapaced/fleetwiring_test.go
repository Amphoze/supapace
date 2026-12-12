package main

import (
	"reflect"
	"testing"
)

// The daemon as wired on a real store: its fleet engine, its sealer, its
// records, and the backup runner's resolver of another node's location (a
// fetch from there fails as unresolved without it).
func TestWire_GivesTheFleetItsParts(t *testing.T) {
	p, cfg, st := realStore(t, false)
	d := wired(t, p, cfg, st, &launchAgent{c: &calls{}})
	if _, ok := d.fleet.(*fleetEngine); !ok {
		t.Errorf("the fleet is %T", d.fleet)
	}
	if s, ok := d.sealer.(*fleetSealer); !ok || s.f != d.fleet {
		t.Errorf("the sealer is %T, not the fleet engine's", d.sealer)
	}
	if d.records == nil {
		t.Error("no records")
	}
	if reflect.ValueOf(d.be.bk).Elem().FieldByName("foreign").IsNil() {
		t.Error("the backup runner resolves no other node's location")
	}
}
