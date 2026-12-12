package main

import (
	"errors"
	"strings"
	"testing"
)

// A node's 503 ledger_unreadable (its loss declaration could not be read) is
// read as the passing refusal it is, as its 409 is; any other status is not.
func TestNodeCode_ReadsA503LikeA409(t *testing.T) {
	body := `{"code":"ledger_unreadable","message":"try again"}`
	for status, want := range map[string]string{"409": "ledger_unreadable", "503": "ledger_unreadable", "500": ""} {
		if got := nodeCode(errors.New("node-b: POST /x: the node answered " + status + ": " + body)); got != want {
			t.Errorf("%s: code %q, want %q", status, got, want)
		}
	}
}

// A 503 ledger_unreadable names the node's own state, a 409 the ledger.
func TestMoveRPC_UnreadableHintByStatus(t *testing.T) {
	for status, want := range map[string]string{"503": "its own fleet state", "409": "make the ledger store reachable"} {
		got := hintFor(errors.New("the node answered " + status + `: {"code":"ledger_unreadable"}`))
		if !strings.Contains(got, want) {
			t.Errorf("%s: hint %q lacks %q", status, got, want)
		}
	}
}
