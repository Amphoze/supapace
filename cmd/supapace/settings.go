package main

import (
	"flag"
	"strconv"
	"strings"
)

// project settings, stop and start. settings without --set reads the
// document; with it, it sends the keys as a partial document, which the
// daemon merges onto the stored one: an empty value is null, so the member
// goes back to its default.

const settingsUsage = `  project settings REF [--set KEY=VALUE]... [--no-wait]
                           without --set: print the project's settings.
                           KEY is api.schemas, api.extra_search_path
                           (comma-separated schema names), api.max_rows,
                           pooler.pool_size, pooler.max_clients,
                           pooler.allow_list (comma-separated; refused:
                           network restrictions are not offered), rate.rps,
                           rate.burst (the gateway's requests a second and
                           burst, given together), aud (comma-separated
                           audiences one of which a token of the project's
                           issuer must carry; an empty audience list means
                           no check), default_role (one of the project's
                           user roles: the role of a token of the project's
                           issuer that carries no role claim. Unset, such a
                           token is refused. It needs aud: it is refused
                           (400) unless an audience list is set, in the same
                           command or already, and aud cannot be removed
                           while it is set - without the list every token
                           the issuer signs for any of its clients would be
                           served as that role. It never applies to the anon
                           or service_role key, nor to a token that names a
                           role; Realtime serves no token without a role.
                           Changing it restarts the REST service),
                           backup.hour (0 to 23, UTC: when the
                           project's scheduled backups start; by default
                           an hour taken from the ref). An empty VALUE
                           removes the key: it goes back to its default.
                           TLS is always enforced
  project stop REF [--no-wait]
                           refuse what comes to the project from outside:
                           the gateway answers project_stopped, the pooler
                           holds no tenant for it and its REST service is
                           stopped. A statement a pooled session had
                           running runs to its end. The cluster keeps running
                           - its scheduled jobs, its outbound calls where
                           opted in, its backups - and the dashboard
                           still serves the project's members. There is no
                           pause that also stops the cluster
  project start REF [--no-wait]    undo project stop
`

// settingsKeys are the keys of --set; a list value is split at commas.
var settingsKeys = map[string]bool{ // true: a list
	"api.schemas": true, "api.extra_search_path": true, "api.max_rows": false,
	"pooler.pool_size": false, "pooler.max_clients": false, "pooler.allow_list": true,
	"rate.rps": false, "rate.burst": false, "aud": true, "backup.hour": false, "default_role": false,
}

// settingsText are the keys whose value is sent as text, not as a number.
var settingsText = map[string]bool{"default_role": true}

// settingsCall registers the flags of a settings command on fs and returns
// the function that builds its call; nil for any other command.
func settingsCall(verb string, fs *flag.FlagSet) func(pos []string, project string) (call, error) {
	if verb != "project settings" && verb != "project stop" && verb != "project start" {
		return nil
	}
	var noWait bool
	var sets list
	fs.BoolVar(&noWait, "no-wait", false, "")
	if verb == "project settings" {
		fs.Var(&sets, "set", "")
	}
	return func(pos []string, project string) (call, error) {
		wait := "done"
		if noWait {
			wait = ""
		}
		if verb != "project settings" {
			return call{method: "POST", path: project + "/" + strings.TrimPrefix(verb, "project "), wait: wait}, nil
		}
		if len(sets) == 0 {
			return call{method: "GET", path: project + "/settings"}, nil
		}
		body := map[string]any{}
		for _, s := range sets {
			k, v, ok := strings.Cut(s, "=")
			isList, known := settingsKeys[k]
			if !ok || !known {
				return call{}, usagef("--set %q: want KEY=VALUE with a key of 'supapace project settings --help'", s)
			}
			obj, member, nested := strings.Cut(k, ".")
			dst := body
			if nested {
				m, _ := body[obj].(map[string]any)
				if m == nil {
					m = map[string]any{}
					body[obj] = m
				}
				dst = m
			} else {
				member = obj
			}
			if _, dup := dst[member]; dup {
				return call{}, usagef("--set %s given twice", k)
			}
			switch {
			case v == "":
				dst[member] = nil
			case isList:
				dst[member] = strings.Split(v, ",")
			case settingsText[k]:
				dst[member] = v
			default:
				n, err := strconv.Atoi(v)
				if err != nil {
					return call{}, usagef("--set %s=%q: want an integer", k, v)
				}
				dst[member] = n
			}
		}
		return call{method: "PATCH", path: project + "/settings", body: body, wait: wait}, nil
	}
}
