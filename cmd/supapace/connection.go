package main

import (
	"encoding/json"
	"flag"
	"io"
	"net/url"
	"strconv"
)

// connectionCall registers the flags of project connection, reset-password
// and pooler-unban on fs and returns the function that builds the call; nil
// for any other command.
func connectionCall(verb string, fs *flag.FlagSet) func(pos []string, project string) (call, error) {
	switch verb {
	case "project connection":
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
	case "project reset-password":
		login := fs.String("login", "", "")
		return func(pos []string, project string) (call, error) {
			if *login == "" {
				return call{}, usagef("project reset-password: --login is required (postgres or supabase_read_only_user)")
			}
			return call{method: "POST", path: project + "/password", body: map[string]string{"login": *login},
				look: "'supapace op list " + pos[0] + "'", notes: rekeyNotes}, nil
		}
	case "project pooler-unban":
		return func(pos []string, project string) (call, error) {
			return call{method: "POST", path: project + "/pooler-unban"}, nil
		}
	}
	return nil
}

// rekeyed is a submitted re-key as the admin API answers it.
type rekeyed struct {
	Ref         string `json:"ref"`
	Login       string `json:"login"`
	OperationID int64  `json:"operation_id"`
	Queued      bool   `json:"queued"`
	Kept        bool   `json:"kept"`
}

// sayRekey tells what a submitted re-key does, and when.
func sayRekey(w io.Writer, r rekeyed) {
	switch {
	case r.OperationID > 0:
		id := strconv.FormatInt(r.OperationID, 10)
		say(w, "database password change submitted (operation %s): new logins with the old password are refused within "+
			"seconds, unless the operation fails; the cut-off is complete about ten minutes later ('supapace op show %s' gives "+
			"the time, or the failure) or at a restart "+
			"before then; 'supapace project connection' issues the new password", id, id)
	case r.Kept:
		say(w, "the database password of %s was kept: the password the member holds stays valid until "+
			"'supapace project reset-password %s --login %s'", r.Login, r.Ref, r.Login)
	case r.Queued:
		say(w, "database password change queued behind the project's open operation: the old password of %s stays valid "+
			"until it runs. Nothing submits it by itself: once 'supapace op list %s' shows no open operation, run "+
			"'supapace project reset-password %s --login %s'", r.Login, r.Ref, r.Ref, r.Login)
	}
}

func rekeyNotes(w io.Writer, status int, body []byte) int {
	var r rekeyed
	if status/100 == 2 && json.Unmarshal(body, &r) == nil {
		sayRekey(w, r)
	}
	return exit(status)
}

// opNotes adds, to op show of a re-key waiting for its second termination,
// what is already cut and until when.
func opNotes(w io.Writer, status int, body []byte) int {
	var op struct {
		Kind, State, Step string
		Result            struct {
			SettleAfter string `json:"settle_after"`
			RekeyedAt   string `json:"rekeyed_at"`
		}
	}
	if status == 200 && json.Unmarshal(body, &op) == nil && op.Kind == "rekey-login" && op.State == "pending" &&
		op.Step == "L4" && op.Result.SettleAfter != "" {
		say(w, "waiting for the second termination until %s: new logins with the old password are refused; a session "+
			"begun with it before %s may last until then; a restart or a delete completes the cut-off now",
			op.Result.SettleAfter, op.Result.RekeyedAt)
	}
	return exit(status)
}
