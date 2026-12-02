package main

import (
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
)

// restartMembers are the restart's flags beyond --set: --image REF,
// --outbound on|off and --io KEY=VALUE (repeatable).
type restartMembers struct {
	Image    *string          `json:"image,omitempty"`
	Outbound *bool            `json:"outbound,omitempty"`
	Limits   map[string]int64 `json:"io,omitempty"`
}

// ioKeys are the --io keys: the bytes a second are given in MiB (with an
// optional g suffix), the operations as a count.
var ioKeys = map[string]bool{"read_bps": true, "write_bps": true, "read_iops": false, "write_iops": false}

func (m *restartMembers) flags(fs *flag.FlagSet) {
	fs.Func("image", "", func(s string) error {
		if s == "" {
			return errors.New("empty image")
		}
		m.Image = &s
		return nil
	})
	fs.Func("outbound", "", func(s string) error {
		on := s == "on"
		if !on && s != "off" {
			return errors.New("want on or off")
		}
		m.Outbound = &on
		return nil
	})
	fs.Func("io", "", func(s string) error {
		k, v, ok := strings.Cut(s, "=")
		bps, known := ioKeys[k]
		if !ok || !known {
			return fmt.Errorf("%q: want read_bps, write_bps, read_iops or write_iops=VALUE", s)
		}
		if _, dup := m.Limits[k]; dup {
			return fmt.Errorf("%s given twice", k)
		}
		var n int64
		if bps {
			mib, err := parseQuota(v)
			if err != nil || mib == 0 {
				return fmt.Errorf("%s=%q: want MiB a second, with an optional g suffix (128, 1g)", k, v)
			}
			n = int64(mib) << 20
		} else {
			c, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return fmt.Errorf("%s=%q: want operations a second", k, v)
			}
			n = c
		}
		if m.Limits == nil {
			m.Limits = map[string]int64{}
		}
		m.Limits[k] = n
		return nil
	})
}
