package main

import (
	"strings"
	"testing"
)

// --image, --outbound and --io become the restart's members; a bad value is
// a usage error and nothing is sent.
func TestCLI_RestartMembers(t *testing.T) {
	img := "sp.test/postgres@sha256:" + strings.Repeat("1", 64)
	f := newFake(t, reply{202, accepted})
	f.run(t, "project", "restart", bkRef, "--image", img, "--outbound", "on", "--io", "read_bps=128",
		"--io", "write_bps=1g", "--io", "read_iops=500", "--no-wait")
	want := `{"image":"` + img + `","outbound":true,"io":{"read_bps":134217728,"read_iops":500,"write_bps":1073741824}}`
	if got := f.requests(); len(got) != 1 || got[0].body != want {
		t.Fatalf("%+v\nwant %s", got, want)
	}
	f = newFake(t, reply{202, accepted})
	f.run(t, "project", "restart", bkRef, "--outbound", "off", "--no-wait")
	if got := f.requests(); len(got) != 1 || got[0].body != `{"outbound":false}` {
		t.Fatalf("%+v", got)
	}
	for _, args := range [][]string{
		{"--outbound", "yes"}, {"--image", ""}, {"--io", "read_bps"}, {"--io", "reads=1"}, {"--io", "read_bps=0"},
		{"--io", "read_bps=1.5"}, {"--io", "read_iops=x"}, {"--io", "read_iops=1", "--io", "read_iops=2"},
	} {
		f := newFake(t, reply{202, accepted})
		_, _, code := f.run(t, append([]string{"project", "restart", bkRef, "--no-wait"}, args...)...)
		if code != 2 || len(f.requests()) != 0 {
			t.Errorf("%v: exit %d, %d requests", args, code, len(f.requests()))
		}
	}
}
