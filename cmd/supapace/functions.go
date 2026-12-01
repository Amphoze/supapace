package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/Amphoze/supapace/internal/svccfg"
)

// functions deploy|list|delete and functions env set|unset|list.

const fnUsage = `Functions (a project with functions enabled):
  functions deploy REF NAME --bundle FILE [--no-verify-jwt]
                           upload FILE as the next version of function
                           NAME; requests then run it, nothing restarts
      --bundle FILE        an eszip bundle built with the node's pinned
                           runtime image and --checksum sha256 (see the
                           functions guide); at most 20 MiB and 1/64 of
                           the runtime's memory (8 MiB at 512 MiB)
      --no-verify-jwt      serve requests without a key: the function's
                           own code then decides who may call it
  functions list REF       the newest version of each function
  functions delete REF NAME
  functions env set REF NAME=VALUE...
                           set variables every function of the project
                           reads; names beginning SUPABASE_, SP_ or SB_
                           are the platform's. Values are never shown again
  functions env unset REF NAME...
  functions env list REF   the generation and the names of the variables

`

// rawBody is a request body sent as it is, not as JSON.
type rawBody []byte

// fnCall registers the flags of a functions command on fs and returns the
// function that builds its call; nil for any other command.
func fnCall(verb string, fs *flag.FlagSet) func(pos []string, project string) (call, error) {
	if !strings.HasPrefix(verb, "functions ") {
		return nil
	}
	var bundle string
	var noVerify bool
	if verb == "functions deploy" {
		fs.StringVar(&bundle, "bundle", "", "")
		fs.BoolVar(&noVerify, "no-verify-jwt", false, "")
	}
	return func(pos []string, project string) (call, error) {
		ref := pos[0]
		var name string
		if len(pos) > 1 {
			name = url.PathEscape(pos[1])
		}
		switch verb {
		case "functions deploy":
			if bundle == "" {
				return call{}, usagef("functions deploy: --bundle is required")
			}
			b, err := readBundle(bundle)
			if err != nil {
				return call{}, err
			}
			q := "?verify_jwt=" + fmt.Sprint(!noVerify)
			return call{method: "PUT", path: project + "/functions/" + name + q, body: rawBody(b), ref: ref}, nil
		case "functions list":
			return call{method: "GET", path: project + "/functions", ref: ref}, nil
		case "functions delete":
			return call{method: "DELETE", path: project + "/functions/" + name, ref: ref}, nil
		case "functions env list":
			return call{method: "GET", path: project + "/functions-env", ref: ref}, nil
		case "functions env set":
			set := map[string]string{}
			for _, kv := range pos[1:] {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || k == "" {
					return call{}, usagef("functions env set: %q: want NAME=VALUE", k)
				}
				if _, dup := set[k]; dup {
					return call{}, usagef("functions env set: %s given twice", k)
				}
				set[k] = v
			}
			return call{method: "PUT", path: project + "/functions-env", body: map[string]any{"set": set}, ref: ref}, nil
		}
		return call{method: "PUT", path: project + "/functions-env", body: map[string]any{"unset": pos[1:]}, ref: ref}, nil // env unset
	}
}

// readBundle reads a bundle file of at most svccfg.BundleMaxBytes.
func readBundle(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, svccfg.BundleMaxBytes+1))
	switch {
	case err != nil:
		return nil, err
	case len(b) > svccfg.BundleMaxBytes:
		return nil, errors.New(path + ": over 20 MiB")
	case len(b) == 0:
		return nil, errors.New(path + ": empty")
	}
	return b, nil
}
