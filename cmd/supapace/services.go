package main

import (
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/url"
	"slices"
	"strconv"
)

// service show, enable and disable. stdout is the answer, as for every
// command; an enable or a show of a project with Storage on also tells the
// operator, on stderr, that its objects are in no backup.

const svcUsage = `Services (Storage, Realtime, Edge Functions; a node with a studio domain):
  service show REF         the project's services: null for one that is off,
                           else its settings in force
  service enable REF SERVICE [--no-wait]
                 [--quota-mb N] [--file-size-limit-mb N]
                 [--service-role[=false]] [--max-sockets N] [--mem-mb N]
      SERVICE              storage, realtime or functions
      --quota-mb N         storage: the project's objects, MiB (default 1024)
      --file-size-limit-mb N
                           storage: the largest upload, MiB (default 50, at
                           most 5120)
      --service-role       realtime: service_role tokens are served too
                           (--service-role=false: no longer)
      --max-sockets N      realtime: the project's sockets (default 200, at
                           most 2048)
      --mem-mb N           functions: the runtime's memory, MiB (default 512,
                           128 to 4096)
      Storage keeps objects on this node's disk; they are in no backup.
      An enable that fails leaves the service unrouted: op retry continues
      it, service disable undoes what it did. Enabling a service that is on
      changes only the settings named; the others keep their values (0 for
      a figure: back to its default). A first enable, or one after a
      disable, takes the defaults for those not named.
  service disable REF SERVICE [--no-wait]
                           the service's route, its part in the project's
                           database and on the node are removed (every step
                           runs, whatever the settings show); stored objects
                           stay until the project is purged

`

const storageNotice = "objects of this project are on this node's disk and in no backup"

// svcCall registers the flags of a service command on fs and returns the
// function that builds its call; nil for any other command.
func svcCall(verb string, fs *flag.FlagSet) func(pos []string, project string) (call, error) {
	if verb != "service show" && verb != "service enable" && verb != "service disable" {
		return nil
	}
	var noWait bool
	var serviceRole *bool // nil: not given; --service-role=false is given false
	var quota, fileSize, sockets, mem *int
	intFlag := func(name string, p **int) {
		fs.Func(name, "", func(s string) error {
			n, err := strconv.Atoi(s)
			if err != nil {
				return errors.New("want an integer")
			}
			*p = &n
			return nil
		})
	}
	if verb != "service show" {
		fs.BoolVar(&noWait, "no-wait", false, "")
	}
	if verb == "service enable" {
		intFlag("quota-mb", &quota)
		intFlag("file-size-limit-mb", &fileSize)
		fs.BoolFunc("service-role", "", func(s string) error {
			v, err := strconv.ParseBool(s)
			if err != nil {
				return errors.New("want true or false")
			}
			serviceRole = &v
			return nil
		})
		intFlag("max-sockets", &sockets)
		intFlag("mem-mb", &mem)
	}
	return func(pos []string, project string) (call, error) {
		if verb == "service show" {
			return call{method: "GET", path: project + "/services", ref: pos[0], notes: svcShowNotes}, nil
		}
		svc := pos[1]
		if svc == "mcp" && verb != "service show" {
			if noWait || quota != nil || fileSize != nil || serviceRole != nil || sockets != nil || mem != nil {
				return call{}, usagef("%s: mcp takes no flags", verb)
			}
			return mcpSwitchCall(verb, project, pos[0]), nil
		}
		if !slices.Contains([]string{"storage", "realtime", "functions"}, svc) {
			return call{}, usagef("%s: service %q: want storage, realtime, functions or mcp", verb, svc)
		}
		body := struct {
			Enabled         bool  `json:"enabled"`
			QuotaMB         *int  `json:"quota_mb,omitempty"`
			FileSizeLimitMB *int  `json:"file_size_limit_mb,omitempty"`
			ServiceRole     *bool `json:"service_role,omitempty"`
			MaxSockets      *int  `json:"max_sockets,omitempty"`
			MemMB           *int  `json:"mem_mb,omitempty"`
		}{Enabled: verb == "service enable", QuotaMB: quota, FileSizeLimitMB: fileSize, ServiceRole: serviceRole, MaxSockets: sockets, MemMB: mem}
		own := map[string]bool{"storage": quota != nil || fileSize != nil, "realtime": serviceRole != nil || sockets != nil, "functions": mem != nil}
		for s, given := range own {
			if given && s != svc {
				return call{}, usagef("%s: a flag of %s given for %s", verb, s, svc)
			}
		}
		c := call{method: "PUT", path: project + "/services/" + url.PathEscape(svc), body: body, ref: pos[0], wait: "done"}
		if noWait {
			c.wait = ""
		}
		if verb == "service enable" && svc == "storage" {
			c.before, c.inFleet = storageNotice, sayStorage
		}
		return c, nil
	}
}

// svcShowNotes tells, on stderr, that a project with Storage on has its
// objects in no backup.
func svcShowNotes(stderr io.Writer, status int, body []byte) int {
	if status != 200 {
		return 1
	}
	var s struct {
		Storage json.RawMessage `json:"storage"`
	}
	if json.Unmarshal(body, &s) == nil && len(s.Storage) > 0 && string(s.Storage) != "null" {
		say(stderr, "%s", storageNotice)
	}
	return 0
}
