package main

import (
	"flag"
	"net/url"
)

// connectionCall registers the flags of project connection on fs and returns
// the function that builds its call; nil for any other command.
func connectionCall(verb string, fs *flag.FlagSet) func(pos []string, project string) (call, error) {
	if verb != "project connection" {
		return nil
	}
	role := fs.String("role", "", "")
	mode := fs.String("mode", "", "")
	return func(pos []string, project string) (call, error) {
		if *role == "" {
			return call{}, usagef("project connection: --role is required")
		}
		q := url.Values{"role": {*role}}
		if *mode != "" {
			q.Set("mode", *mode)
		}
		return call{method: "GET", path: project + "/connection?" + q.Encode()}, nil
	}
}
