// Command supapace is the operator's client for the node's admin API, which
// the daemon serves on its root-only Unix socket. It parses arguments, makes
// the HTTP call and, for a mutation, polls the operation every 500 ms until it
// ends (unless --no-wait). Nothing else.
//
// stdout holds exactly one JSON document: the body of the last API response
// received, byte for byte (an explicit help request prints the usage there
// instead). Progress and errors go to stderr. Exit status: 0 success; 1 an
// API error, an operation that ended failed, aborted or superseded (for `project abort`,
// aborted is the success), a check with "ok": false, or an unreachable
// daemon; 2 usage; 130 interrupted while waiting.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgconf"
)

func usageText() string {
	return `usage: supapace <command> [arguments]

Talks to the node daemon's admin API on ` + nodecfg.Paths{}.AdminSock() + ` (run as root).
stdout holds exactly one JSON document, the body of the last API response;
progress and errors go to stderr. Flags may come before or after REF or ID.
'supapace <command> --help' prints the usage of that command alone.

Projects:
  project create --name NAME --issuer-jwks FILE [--ref REF]
                 [--user-role ROLE]... [--disk-quota SIZE] [--no-wait]
                 [--upload-per-day SIZE] [--upload-objects-per-day N]
                 [--layout N]
      --name NAME          1 to 64 letters, digits, spaces, '.', '_' or '-',
                           starting with a letter or digit
      --issuer-jwks FILE   the issuer's public JSON Web Key Set: 1 to 16 RSA
                           signing keys (RS256, 2048 to 4096 bits), each
                           with a kid
      --ref REF            20 characters of a-z and 0-9; generated when omitted;
                           a ref is never reused
      --user-role ROLE     a role the issuer's tokens may claim (repeatable).
                           The roles given replace the default,
                           authenticated: add --user-role authenticated
                           to keep it. The platform does not create a
                           role: create it in the project's database and
                           grant it to authenticator, as PostgREST
                           requires (create role editor nologin;
                           grant editor to authenticator;)
      --disk-quota SIZE    MiB, or a number with suffix m, g or t
                           (default 8g, at least 1g, at most 16t)
      --upload-per-day SIZE
                           what the project's backups may copy to the
                           off-site store per day: whole MiB, or a number
                           with suffix m, g or t (default: twice the disk
                           quota; 0 is the default)
      --upload-objects-per-day N
                           the files they may copy per day (default: one per
                           512 KiB of the daily size, at least 7500)
      --layout N           2, what a create gives: a project with backups;
                           1: one without. Accepted on a development node
                           only, for tests. A create with backups is
                           refused while the repository filesystem has
                           less than 256 MiB free
      User tokens: there is no shared secret. The issuer signs each token
      with RS256 and a private key of the set; the header carries
      "alg":"RS256" and that key's "kid"; the claims carry "role"
      (authenticated, or one of the --user-role roles when any were given),
      "exp" (integer seconds, in the future) and optionally "sub" and
      "nbf"; at most 8 KiB. A client sends
      it as "Authorization: Bearer TOKEN" with the anon key as apikey.
      A token without "role" is refused unless the project names a
      default_role (project settings). 'project issuer set' replaces the
      key set when the issuer rotates its keys.
  project list [--state STATE]...
      --state STATE        only projects in STATE (repeatable): provisioning,
                           active, restarting, restoring, deleting, deleted,
                           purged, aborted, and on a node of a fleet
                           parked, moved, importing or fenced
  project show REF         the project's record, url and disk_used_bytes
                           (what its disk quota charges); its state is the
                           lifecycle state, not health (see project check)
  project keys REF         the project's url and credentials:
      url                  https://REF.DOMAIN, the gateway's address for it
      ca_cert              the CA that signed the gateway's certificate, or
                           null when the certificate is the operator's own
      anon_key             for client applications: the apikey header (or
                           query parameter) of every request; RLS applies
      service_role_key     for trusted servers only; it bypasses RLS
      postgres_password    the database role postgres, for schema changes;
                           no port is published; psql asks
                           for it: docker exec -it pg-REF
                           psql -h 127.0.0.1 -U postgres
  project check REF        check the project's database server and report
  project restart REF [--set KEY=VALUE]... [--image REF] [--outbound on|off]
                  [--io KEY=VALUE]... [--layout N] [--no-wait]
      --set KEY=VALUE      disk_quota_mb=MIB or one of these (repeatable):
` + wrap(strings.Join(pgconf.GUCAllowList, ", "), 27, 80) + `
      A disk_quota_mb below the project's disk usage plus 256 MiB (what a
      clean cluster start needs) is refused (quota_below_usage; project
      show has disk_used_bytes). A cluster that stopped at its quota needs
      its usage plus 1280 MiB (crash recovery replays up to 1 GiB of WAL).
      max_connections must hold the platform's two pooler roles in both
      modes at the project's pool size P: at least 50 + 2 x (2P + 3), 76
      at the default pool size 5 (refused naming the figure); a larger
      share must fit the node's connection ceiling (node_full).
      A restart whose stop/start step or health check fails is
      rolled back to the previous configuration (aborted, rolled_back).
      upload_per_day=SIZE and upload_objects_per_day=N set the daily
      off-site budget of --upload-per-day and --upload-objects-per-day of
      project create (0: the default).
      A project left restarting by a failed restart accepts a new restart
      with other settings, or a delete.
      --image NAME@sha256:DIGEST  the cluster's image: one the node's
                           image lock names (on a development node also a
                           local build labelled supapace.pg_version),
                           present on the node, of the same major version
                           as the project's current image
      --outbound on|off    the cluster reaches public IPv4 addresses over
                           TCP only; UDP, ICMP, other protocols and IPv6
                           are dropped (nothing of the node, no private
                           range, no other project); names resolve through
                           the node file's outbound_dns, none without it;
                           refused when the node's egress subnet has no
                           free address
      --io KEY=VALUE       read_bps, write_bps (MiB a second, 1 to 4096,
                           a g suffix for GiB), read_iops, write_iops
                           (100 to 100000); repeatable
      Each takes a restart: pooled and database sessions are cut while
      the cluster stops and starts.
      A restart of a project without backups (one of an older release)
      turns them on, for good: the project serves again, then its first
      full backup is taken before the operation is done. Refused, with
      nothing changed, while the repository filesystem has less room
      free than the project's data plus 256 MiB.
      --layout N           1 restarts a project without backups and keeps
                           it so, on any node (refused for a project with
                           backups: there is no way back); 2, what a
                           restart does without it, on a development node
                           only, for tests
  project backups REF      the project's backups: full backup sets, the
                           window a restore may target, the last push of
                           WAL and the last copy to the off-site store,
                           quota use, gaps, notices and restores. Figures
                           under push are as the project's last push job
                           reported them. Times are UTC. A project without
                           backups (layout 1) answers with empty lists
  project restore REF --to TARGET [--timeline N] [--from local|offsite]
                  [--accept-gap SEGMENT] [--no-wait]
      --to TARGET          latest (the end of the archive), a time in RFC
                           3339 with its offset (2026-11-18T10:43:32Z), or a
                           WAL position (0/16B3748); it must lie in the
                           window that project backups shows
      --timeline N         the timeline to follow (default: the newest
                           recorded one)
      --from local|offsite read the backup from the node's repository
                           (default) or from the off-site store; a backup
                           older than the project's seeding from the
                           off-site store is read from there only
      --accept-gap SEGMENT with --to latest: restore up to a spool-drop gap
                           of the archive, named by its first segment as
                           the refusal of a plain restore names it; what was
                           written after the gap, up to the next backup set,
                           is not in the restore
      The project's data is replaced; the project is unavailable while it
      is restoring. Changes made after the target are no longer in the
      project. To return to the state before the restore: project restore
      REF --to latest --timeline N, N being previous_timeline in the
      operation's result. A restore that fails after the project stopped
      serving leaves it restoring: retry it (op retry), restore again, or
      delete the project; one that fails earlier leaves the project as it
      was (see project show REF).
  project delete REF [--no-wait]
  project purge REF [--no-wait]    purge a deleted project now
  project abort REF [--no-wait]    abort a create that has not completed
  project rotate-key REF --service
                           replace the project's service_role key; it
                           cannot be undone. Once the command answers
                           without an error the gateway refuses the old
                           key; an answer not_in_force (exit 1) means the
                           daemon finishes the rotation in its next rounds.
                           The project's own server-side clients must take
                           the new key (project keys REF)
  project issuer set REF --jwks FILE
                           replace the key set of the project's issuer, for
                           when the issuer rotates its signing keys. FILE
                           is checked as --issuer-jwks of project create:
                           1 to 16 RSA signing keys (RS256, 2048 to 4096
                           bits), each with a kid; a key of the project's
                           own platform keys is refused. It replaces the
                           whole set: a token signed by a key that is not
                           in FILE is refused once the command answers
                           without an error, so keep a retired key in FILE
                           while its tokens should still work. An answer
                           not_in_force (exit 1) means the daemon finishes
                           in its next rounds
  project audit REF [--tail N]
                           the newest N records (1 to 1000, default 100) of
                           the SQL the dashboard ran for the project: when,
                           who (issuer and subject), with which role and
                           login, the kind and the SHA-256 of the text
  project connection REF --role ROLE [--mode MODE]
                           the pooled connection string of a platform login
                           with its password, on a node with a pooler: ROLE
                           is owner or developer (postgres) or read_only (a
                           node with a dashboard only); MODE is session
                           (port 5432, the default) or transaction (6543).
                           TLS with verify-full against the project's pooler
                           name; ca_cert is the CA that signed its
                           certificate, or null. Each issuance is recorded
  project reset-password REF --login LOGIN
                           a new password for the login postgres or
                           supabase_read_only_user, made and stored by the
                           platform (project connection issues it): new
                           logins with the old one are refused within
                           seconds; the login's sessions are ended then and
                           again about ten minutes later (op show gives the
                           time), pooled clients reconnect
  project pooler-unban REF clear every ban the pooler holds against the
                           project's clients (a ban also ends by itself 120 s
                           after the failed logins stop)
  project logs REF [--container C] [--tail N]
                           the newest N lines (1 to 1000, default 100) of
                           the project's own containers, oldest first; C is
                           cluster, rest or functions (its function
                           runtime; default: all three). Each line is
                           marked with the container it came from, and what
                           a project wrote is shown without control
                           characters. At most 1 MiB of text and 16 KiB a
                           line; the notes say what was left out and why.
                           stderr lists the lines as CONTAINER TIME | TEXT
                           (>/dev/null keeps only that listing). A shared
                           container's lines are under node logs only, even
                           those that name the project
` + settingsUsage + `
Dashboard members (a node with a studio domain):
  member add REF --subject SUB --role ROLE [--issuer ISS]
      --subject SUB        the principal's sub claim at its issuer: 1 to
                           255 characters of printable ASCII
      --role ROLE          owner, developer or read_only
      --issuer ISS         the principal's issuer (default: the dashboard
                           issuer of 'dashboard issuer set')
      A removal does not end a session: if the principal was removed
      within the session lifetime and kept its session cookie, the
      cookie is valid again once it is added back. 'supapace dashboard revoke
      ISSUER SUBJECT' ends every session of a principal.
      While the node's containment is not verified (see 'supapace node
      check'), member add and a role change that raises a role are
      refused (containment_failed); removals, lowered roles, revocations,
      the dashboard issuer and rotations are served.
  member set-role REF --subject SUB --role ROLE [--issuer ISS]
                  [--keep-service-key | --rotate-service-key]
                  [--keep-db-password]
      What a role change that ends an owner's or a read_only membership
      does is what a removal does: see 'supapace member remove --help'.
      Raising a role is refused while the node's containment is not
      verified; lowering one is served (see 'supapace member add --help').
  member remove REF --subject SUB [--issuer ISS]
                [--keep-service-key | --rotate-service-key] [--keep-db-password]
      The gateway refuses the member's requests from its next reading of
      the dashboard file, which the command writes before it answers.
      An answer not_in_force (exit 1) means the change is stored but the
      gateway still admits the member until the daemon writes the file;
      'supapace dashboard show' exits 0 once it does.
      An owner who stops being one (removed, or given another role):
      the project's service_role key is rotated, which cannot be undone;
      the project's own server-side clients must take the new key
      (project keys REF). --keep-service-key leaves the key valid, so
      that member add undoes the change; the answer's still_valid says
      what the former owner may still use. --rotate-service-key rotates
      it whatever the role; an owner who stays an owner keeps it.
      A read_only member who stops being one: the read-only role's
      database sessions are ended and its scheduled jobs deleted, the
      other read-only members' included (their sessions reconnect; their
      jobs must be scheduled again). The daemon runs this clean-up before
      the command answers (while the node's containment is not verified,
      only once it is) and once more shortly after; a session can outlive
      the first run. Nothing skips it.
      A removal or a lowered role changes the database password of the
      login the former role used (postgres for an owner or a developer, the
      read-only login for read_only): new logins with the old one are
      refused within seconds, and its sessions are ended then and again
      about ten minutes later. --keep-db-password changes nothing: the
      member's database password stays valid, and a read_only member keeps
      the means to schedule jobs.
      A developer's removal rotates nothing by default
      (--rotate-service-key does). A removal ends dashboard access only: a
      statement the member already started runs to its end, and what an
      owner or developer did in the database as postgres stays.
  member list REF          the project's members: issuer, subject, role and
                           when each was added (also listed on stderr)
  member clean-jobs REF    run the read-only role's clean-up now: its
                           sessions are ended and its scheduled jobs
                           deleted; no member changes. Refused while the
                           dashboard file is not in force

Dashboard (a node with a studio domain):
  dashboard issuer set --issuer ISS --client-id ID --authorize-url URL
                       --jwks FILE [--end-session-url URL]
                       [--session-hours N] [--flow implicit|code]
                       [--token-url URL] [--client-secret-file FILE]
                       [--token-ca FILE] [--shared-with-projects]
      --issuer ISS         the iss claim of the issuer's ID tokens, exactly
      --client-id ID       the dashboard's client id at the issuer
      --authorize-url URL  the issuer's authorization endpoint: https, no
                           fragment
      --jwks FILE          the issuer's public JSON Web Key Set. Its RSA
                           signing keys (RS256, 2048 to 4096 bits) are
                           used, at most 16; keys of other types or for
                           encryption are left out. A key of a project is
                           refused
      --end-session-url URL
                           where signing out sends the browser (https)
      --session-hours N    how long a session lasts: 1 to 8 (default 8)
      --flow FLOW          implicit (the default): the issuer posts the ID
                           token to the redirect address
                           (response_type=id_token, form_post). code: the
                           authorization-code flow with PKCE (S256); the
                           node daemon redeems the code at --token-url
      --token-url URL      with --flow code, required: the issuer's token
                           endpoint, https. The daemon calls it from the
                           host: no redirect is followed, 5 s at most
      --client-secret-file FILE
                           with --flow code: a file holding the client's
                           secret (1 to 255 printable characters, a final
                           newline ignored; a file others can read is
                           refused), sent as HTTP Basic. Without
                           it the client is public: PKCE alone. Stored
                           sealed with the node key; never printed
      --token-ca FILE      with --flow code: PEM certificates, the only
                           authorities trusted for --token-url (default:
                           the host's)
      --shared-with-projects
                           accept a key set of which a key is also the
                           issuer key of a project; without it such a set
                           is refused. With it you assert that the
                           dashboard and those projects use the same
                           sign-in provider, and accept that whoever
                           controls that key can sign anyone in to the
                           dashboard as any member. The answer names the
                           projects. It is asked again at every 'dashboard
                           issuer set' while a project holds the key. A
                           project's anon or service_role key is refused
                           with or without it
      The command replaces the whole registration: give every flag
      again, the secret file included, when you change one.
      The issuer must honour max_age and return auth_time in the ID
      token: without it nobody can sign in again on a host after logging
      out there.
  dashboard issuer show
  dashboard revoke ISSUER SUBJECT
                           end every session of the principal on every
                           project of this node; it can sign in again
                           where it is still a member
  dashboard show           the studio domain, the number of members and
                           revocations, and in_force: whether the gateway
                           applies the latest member, issuer and
                           revocation changes. It exits 0 only when
                           the gateway reads the file the store renders

` + svcUsage + mcpUsage + fnUsage + `Operations:
  op list [REF]
  op show ID
  op retry ID [--no-wait]          put a failed operation back in the queue

Node:
  node check
  node lift-clock-hold     after a clock jump (page clock-jump): the clock is
                           right again; expires and scheduled backups resume
  node logs --container C [--tail N]
                           the newest N lines (1 to 1000, default 100) of a
                           shared container of the node; C is one of
                           gateway, pooler, proxy or platform-db. Bounded and
                           listed as project logs is

Fleet (from the operator's machine to an object store and, from fleet node
add on, to each node through its channel; no daemon here):
  fleet store probe --endpoint https://NAME[:PORT] --bucket B
                    --write-keys FILE --read-keys FILE
                    [--region R] [--ca FILE] [--addr IP:PORT]...
                    [--rounds N]
                           checks that the bucket can hold a fleet's
                           ledger, with the ledger-write and the
                           ledger-read credentials (each FILE: the access
                           key, then the secret key, one per line): its
                           versioning, N (default 20) rounds of 16 concurrent
                           conditional creates of one key, a read at once
                           after a create, the oldest version kept, the
                           read credential's rights, that neither can
                           delete and that no lifecycle rule expires
                           versions. Prints the rows; exits 1, saying what
                           to change, when one fails. It writes small
                           objects under .probe/ that stay
  fleet root init --dir DIR --fleet NAME --endpoint https://NAME[:PORT]
                  --bucket B --write-keys FILE --read-keys FILE
                  [--region R] [--ca FILE] [--addr IP:PORT]... [--rounds N]
                           makes a fleet whose ledger is the bucket: the
                           store probe must pass; then DIR (0700) holds
                           the root's key (root.key: keep it offline, put
                           it back to enrol), the two ledger credentials
                           and fleet.json. Prints the root's public key,
                           which every node's fleet init is given
  fleet root enrol --dir DIR --request FILE --out FILE
                           signs a node's request (supapaced fleet init
                           prints it) as its enrolment, written to FILE;
                           refused for a node declared lost
  fleet node add --dir DIR --enrolment FILE --exec "COMMAND" [--rounds N]
                           publishes the enrolment once the node behind
                           COMMAND (its channel, run without a shell: an
                           ssh command forced to supapace fleet-rpc, or
                           docker exec ... supapace fleet-rpc) is the
                           enrolment's, the store probe passes, the node
                           reads the ledger and cannot write it, and no
                           node's write credentials can write another's
                           location, in both directions
  fleet node list --dir DIR
                           every enrolment of the ledger, each read and
                           judged: the node, its state, whether it is
                           declared lost, its location and addresses
  fleet project create --dir DIR --node NODE --name NAME --issuer-jwks FILE
                       [the other flags of project create, but --no-wait]
                           creates the project on NODE and, while the
                           create runs, publishes its claim as soon as
                           the node holds it; waits for the operation to
                           end. The node serves the project only once it
                           reads its own claim back as valid. Interrupted,
                           the create waits on the node until fleet ledger
                           sync publishes the claim
  fleet project list --dir DIR
                           every project of the ledger: its owner and
                           epoch, whether it is deleted or released,
                           whether it can be moved (no (storage): it uses
                           Storage), and what each node has free. A read
                           the ledger did not answer is unknown
  fleet ledger sync --dir DIR [--yes]
                           publishes what each node holds unpublished:
                           the tombstones of deleted projects, and, once
                           you type yes (--yes: without asking), the first
                           claims of a joining node's projects and of an
                           interrupted create. A move's tokens are left to
                           fleet move. Exits 1 when anything was left
                           behind
  fleet ledger check --dir DIR
                           lists every version in the ledger's bucket
                           that is not valid or lies beyond its key's
                           first, for the bucket's administrator to
                           remove; the version marked "object": true is
                           the one a key reads as: never remove it. It
                           removes nothing; exits 1 when anything is
                           listed or was not read. The store probe's own
                           objects under .probe/ are counted, not listed
  fleet move plan --dir DIR --ref REF --to NODE [--drop-members]
                  [--redeploy-functions]
                           checks whether the project can move from the
                           node that owns it to NODE, and prints what the
                           move carries; changes nothing. A move needs
                           DIR/nodes/SOURCE.transfer.keys (the access key,
                           then the secret key, one per line): a
                           credential that only reads the source's
                           location, with which NODE fetches the project
      --drop-members       move a project between nodes that trust other
                           dashboard issuers, without its members
      --redeploy-functions move a project whose functions you deploy
                           again on NODE afterwards
  fleet move start --dir DIR --ref REF --to NODE [--drop-members]
                   [--redeploy-functions]
                           plan's checks, then the move: the project is
                           offline from the source's stop in this command
                           until NODE's promotion serves it, for about the
                           time of a restore. Asks no confirmation (abort
                           or give-back takes it back). Prints the DNS
                           records to change
  fleet move resume --dir DIR --ref REF --to NODE
                           goes on with a move from wherever it stopped
  fleet move abort --dir DIR --ref REF --to NODE
                           before the source has released the project:
                           the source serves it again and NODE discards
                           its import
  fleet move give-back --dir DIR --ref REF --to NODE
                           after the release, before NODE serves the
                           project: NODE releases it back and the source
                           serves it again from its kept files
  fleet move confirm --dir DIR --ref REF --to NODE [--yes]
                           after you changed the DNS records and NODE
                           has a backup of its own off-site: once you
                           type yes (--yes: without asking), the source
                           removes the project's files
  fleet dns list --dir DIR [--wildcard NODE]
                           the records to keep in your DNS zone: one per
                           address of the owner of every project that is
                           not on the wildcard's node (the first enrolled,
                           or NODE). Exits 1 when an owner was not read
  fleet-rpc                the node's side of a channel: one request on
                           stdin, only a route the coordinator's commands
                           use (never a project's keys, connection
                           strings, members, delete or restore), sent to
                           the daemon; the answer on stdout

  --no-wait          print the mutation's answer at once instead of waiting
                     for its operation to end
  help, -h, --help   print this text

Exit status:
  0    success
  1    an API error; an operation that ended failed, aborted or superseded
       (for project abort, aborted is the success); a check with "ok":
       false; the daemon could not be reached; a dashboard change that is
       committed but not yet in force (not_in_force: the daemon retries,
       and 'supapace dashboard show' tells when it is)
  2    usage, or an argument that cannot be read
  130  interrupted while waiting (the operation continues on the node)
`
}

// commandUsage returns the lines of the usage text that describe verb, or ""
// for no such command.
func commandUsage(verb string) string {
	var b strings.Builder
	for _, l := range strings.SplitAfter(usageText(), "\n") {
		switch {
		case strings.HasPrefix(l, "  "+verb+" ") || l == "  "+verb+"\n":
			b.WriteString(l)
		case b.Len() > 0 && strings.HasPrefix(l, "   "):
			b.WriteString(l)
		case b.Len() > 0:
			return b.String()
		}
	}
	return b.String()
}

// wrap breaks s at spaces into lines of at most width bytes, each indented.
func wrap(s string, indent, width int) string {
	pad := strings.Repeat(" ", indent)
	var lines []string
	line := pad
	for _, w := range strings.Fields(s) {
		if len(line) > indent && len(line)+1+len(w) > width {
			lines, line = append(lines, line), pad
		}
		if len(line) > indent {
			line += " "
		}
		line += w
	}
	return strings.Join(append(lines, line), "\n")
}

const (
	maxFile        = 1 << 20  // an issuer key set file
	maxResponse    = 16 << 20 // a response body
	requestTimeout = 5 * time.Minute
)

type client struct {
	sock   string
	poll   time.Duration // between operation polls
	outage time.Duration // how long polling tolerates an unreachable daemon (it restarts by itself)
	polled func()        // tests only: runs after each poll answer, before it is looked at
}

func defaultClient() client {
	return client{sock: nodecfg.Paths{}.AdminSock(), poll: 500 * time.Millisecond, outage: 2 * time.Minute}
}

func main() {
	os.Exit(run(os.Args[1:], defaultClient(), os.Stdout, os.Stderr))
}

// call is one parsed command.
type call struct {
	method, path string
	body         any      // nil: no body
	wait         string   // final operation state that is success; "" = do not poll
	check        bool     // the body's "ok" decides the exit status
	ref          string   // the project the command is about, when known
	roles        []string // project create: the user roles asked for
	look         string   // where to look (quoted commands) after a request whose answer was lost; "": the operations
	before       string   // printed to stderr before the request
	inFleet      string   // printed to stderr before the request when the node says it is in a fleet
	// notes prints what the operator must know about the answer to stderr
	// and returns the exit status; nil: the status alone decides.
	notes func(stderr io.Writer, status int, body []byte) int
}

// usageError is a malformed command line: printed with the usage text.
type usageError struct{ error }

func usagef(format string, args ...any) error { return usageError{fmt.Errorf(format, args...)} }

var errHelp = errors.New("help requested")

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

var quotaRE = regexp.MustCompile(`^([0-9]{1,9})([mMgGtT]?)$`)

// wholeMiB is the refusal of a size that is not a whole number of MiB.
const wholeMiB = "want whole MiB: a number with an optional m, g or t suffix (512m, 16g; 0 for the default)"

// parseQuota reads a size with an optional m, g or t suffix as MiB.
func parseQuota(s string) (int, error) {
	m := quotaRE.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("want a number with an optional m, g or t suffix")
	}
	n, _ := strconv.Atoi(m[1])
	shift := map[string]int{"": 0, "m": 0, "g": 10, "t": 20}[strings.ToLower(m[2])]
	return n << shift, nil
}

func readJWKS(flag, path string) (json.RawMessage, error) {
	b, err := readFile(flag, path)
	if err == nil && !json.Valid(b) {
		err = fmt.Errorf("--%s: %s: not a JSON document", flag, path)
	}
	return b, err
}

// readFile reads a file of at most maxFile bytes; an error names the flag
// that gave the path.
func readFile(flag, path string) ([]byte, error) {
	b, err := readFileRaw(path)
	if err != nil {
		err = fmt.Errorf("--%s: %w", flag, err)
	}
	return b, err
}

func readFileRaw(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	switch {
	case err != nil:
		return nil, err
	case len(b) > maxFile:
		return nil, fmt.Errorf("%s: over %d bytes", path, maxFile)
	}
	return b, nil
}

// arity is the number of positional arguments of each command: min, max.
var arity = map[string][2]int{
	"project create": {0, 0}, "project list": {0, 0}, "project show": {1, 1}, "project keys": {1, 1},
	"project check": {1, 1}, "project restart": {1, 1}, "project delete": {1, 1}, "project purge": {1, 1},
	"project abort": {1, 1}, "project backups": {1, 1}, "project restore": {1, 1}, "op list": {0, 1},
	"op show": {1, 1}, "op retry": {1, 1}, "node check": {0, 0}, "node lift-clock-hold": {0, 0},
	"member add": {1, 1}, "member set-role": {1, 1}, "member remove": {1, 1}, "member list": {1, 1}, "member clean-jobs": {1, 1},
	"dashboard issuer set": {0, 0}, "dashboard issuer show": {0, 0}, "dashboard revoke": {2, 2}, "dashboard show": {0, 0},
	"project rotate-key": {1, 1}, "project audit": {1, 1}, "project issuer set": {1, 1},
	"project logs": {1, 1}, "node logs": {0, 0},
	"service show": {1, 1}, "service enable": {2, 2}, "service disable": {2, 2},
	"project settings": {1, 1}, "project stop": {1, 1}, "project start": {1, 1}, "project connection": {1, 1},
	"project reset-password": {1, 1}, "project pooler-unban": {1, 1},
	"functions deploy": {2, 2}, "functions list": {1, 1}, "functions delete": {2, 2},
	"mcp token issue": {1, 1}, "mcp token list": {1, 1}, "mcp token revoke": {2, 2},
	"functions env set": {2, 257}, "functions env unset": {2, 257}, "functions env list": {1, 1},
}

func isHelp(s string) bool { return s == "help" || s == "-h" || s == "-help" || s == "--help" }

// verbOf splits the command words from the arguments: two words, or three
// for "dashboard issuer".
func verbOf(args []string) (verb string, rest []string) {
	if len(args) < 2 {
		return "", nil
	}
	verb, rest = args[0]+" "+args[1], args[2:]
	if (verb == "dashboard issuer" || verb == "project issuer" || verb == "functions env" || verb == "mcp token") && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") && !isHelp(rest[0]) {
		verb, rest = verb+" "+rest[0], rest[1:]
	}
	return verb, rest
}

func parse(args []string) (c call, err error) {
	if len(args) > 0 && isHelp(args[0]) {
		return call{}, errHelp
	}
	if len(args) > 1 && isHelp(args[1]) && slices.Contains([]string{"project", "op", "node", "member", "dashboard", "service", "functions", "mcp"}, args[0]) {
		return call{}, errHelp
	}
	if len(args) < 2 {
		return call{}, usagef("missing command")
	}
	verb, rest := verbOf(args)
	ar, known := arity[verb]
	if !known {
		if len(rest) > 0 && isHelp(rest[0]) && commandUsage(verb) != "" {
			return call{}, errHelp // a group of commands: "dashboard issuer --help"
		}
		return call{}, usagef("unknown command %q", verb)
	}
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var noWait bool
	switch verb {
	case "project create", "project restart", "project delete", "project purge", "project abort", "project restore",
		"op retry":
		fs.BoolVar(&noWait, "no-wait", false, "")
	}
	var name, jwks, ref string
	var quota, uploadMB, uploadObj, layout, timeline *int
	var to, from, acceptGap string
	// intFlag reads an integer flag into *p.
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
	var roles, sets, states list
	var members restartMembers
	switch verb {
	case "project create":
		fs.StringVar(&name, "name", "", "")
		fs.StringVar(&jwks, "issuer-jwks", "", "")
		fs.Func("ref", "", func(s string) error {
			if s == "" {
				return errors.New("empty ref")
			}
			ref = s
			return nil
		})
		fs.Var(&roles, "user-role", "")
		fs.Func("disk-quota", "", func(s string) error {
			mb, err := parseQuota(s)
			quota = &mb
			return err
		})
		fs.Func("upload-per-day", "", func(s string) error {
			mb, err := parseQuota(s)
			if err != nil {
				return errors.New(wholeMiB)
			}
			uploadMB = &mb
			return nil
		})
		intFlag("upload-objects-per-day", &uploadObj)
		intFlag("layout", &layout)
	case "project restart":
		fs.Var(&sets, "set", "")
		intFlag("layout", &layout)
		members.flags(fs)
	case "project restore":
		fs.Func("to", "", func(s string) error {
			if s == "" {
				return errors.New("empty target")
			}
			to = s
			return nil
		})
		intFlag("timeline", &timeline)
		fs.StringVar(&from, "from", "", "")
		fs.StringVar(&acceptGap, "accept-gap", "", "")
	case "project list":
		fs.Var(&states, "state", "")
	}
	build := dashCall(verb, fs)
	if build == nil {
		build = logsCall(verb, fs)
	}
	if build == nil {
		build = connectionCall(verb, fs)
	}
	if build == nil {
		build = svcCall(verb, fs)
	}
	if build == nil {
		build = settingsCall(verb, fs)
	}
	if build == nil {
		build = fnCall(verb, fs)
	}
	if build == nil {
		build = mcpCall(verb, fs)
	}
	// Flags may come before, between and after positional arguments; "--"
	// ends them.
	var pos []string
	for {
		if err := fs.Parse(rest); errors.Is(err, flag.ErrHelp) {
			return call{}, errHelp
		} else if err != nil {
			return call{}, usagef("%s: %v", verb, err)
		}
		if fs.NArg() == 0 {
			break
		}
		if used := len(rest) - fs.NArg(); used > 0 && rest[used-1] == "--" {
			pos = append(pos, fs.Args()...)
			break
		}
		pos, rest = append(pos, fs.Arg(0)), fs.Args()[1:]
	}
	for _, p := range pos {
		if p == "" {
			return call{}, usagef("%s: empty argument", verb)
		}
	}
	if len(pos) < ar[0] || len(pos) > ar[1] {
		return call{}, usagef("%s: wrong number of arguments", verb)
	}
	defer func() {
		switch {
		case verb == "project create":
			c.ref = ref
		case strings.HasPrefix(verb, "project ") && len(pos) > 0:
			c.ref = pos[0]
		}
	}()
	wait := func(state string) string {
		if noWait {
			return ""
		}
		return state
	}
	var arg string
	if len(pos) > 0 {
		arg = url.PathEscape(pos[0])
	}
	project := "/v1/projects/" + arg
	if build != nil {
		return build(pos, project)
	}

	switch verb {
	case "project create":
		if name == "" || jwks == "" {
			return call{}, usagef("project create: --name and --issuer-jwks are required")
		}
		set, err := readJWKS("issuer-jwks", jwks)
		if err != nil {
			return call{}, err
		}
		body := struct {
			Name        string          `json:"name"`
			Ref         string          `json:"ref,omitempty"`
			IssuerJWKS  json.RawMessage `json:"issuer_jwks"`
			UserRoles   []string        `json:"user_roles,omitempty"`
			DiskQuotaMB *int            `json:"disk_quota_mb,omitempty"`
			UploadMB    *int            `json:"upload_mb_per_day,omitempty"`
			UploadObj   *int            `json:"upload_objects_per_day,omitempty"`
			Layout      *int            `json:"layout,omitempty"`
		}{Name: name, Ref: ref, IssuerJWKS: set, UserRoles: roles, DiskQuotaMB: quota, UploadMB: uploadMB,
			UploadObj: uploadObj, Layout: layout}
		return call{method: "POST", path: "/v1/projects", body: body, wait: wait("done"), roles: roles}, nil
	case "project list":
		if len(states) == 0 {
			return call{method: "GET", path: "/v1/projects"}, nil
		}
		return call{method: "GET", path: "/v1/projects?" + url.Values{"state": states}.Encode()}, nil
	case "project show":
		return call{method: "GET", path: project}, nil
	case "project keys":
		return call{method: "GET", path: project + "/keys"}, nil
	case "project check":
		return call{method: "POST", path: project + "/check", check: true}, nil
	case "project restart":
		body := struct {
			Set         map[string]string `json:"set,omitempty"`
			DiskQuotaMB *int              `json:"disk_quota_mb,omitempty"`
			UploadMB    *int              `json:"upload_mb_per_day,omitempty"`
			UploadObj   *int              `json:"upload_objects_per_day,omitempty"`
			Layout      *int              `json:"layout,omitempty"`
			restartMembers
		}{Layout: layout, restartMembers: members}
		// The settings that are members of their own, not database settings.
		ints := map[string]**int{"disk_quota_mb": &body.DiskQuotaMB, "upload_per_day": &body.UploadMB,
			"upload_objects_per_day": &body.UploadObj}
		for _, s := range sets {
			k, v, ok := strings.Cut(s, "=")
			if !ok || k == "" {
				return call{}, usagef("--set %q: want key=value", s)
			}
			if p, isInt := ints[k]; isInt {
				if *p != nil {
					return call{}, usagef("--set %s given twice", k)
				}
				if k == "upload_per_day" {
					n, err := parseQuota(v)
					if err != nil {
						return call{}, usagef("--set upload_per_day=%q: %s", v, wholeMiB)
					}
					*p = &n
					continue
				}
				n, err := strconv.Atoi(v)
				if err != nil {
					return call{}, usagef("--set %s=%q: want an integer", k, v)
				}
				*p = &n
				continue
			}
			if _, dup := body.Set[k]; dup {
				return call{}, usagef("--set %s given twice", k)
			}
			if body.Set == nil {
				body.Set = map[string]string{}
			}
			body.Set[k] = v
		}
		return call{method: "POST", path: project + "/restart", body: body, wait: wait("done")}, nil
	case "project backups":
		return call{method: "GET", path: project + "/backups"}, nil
	case "project restore":
		if to == "" {
			return call{}, usagef("project restore: --to is required")
		}
		body := struct {
			To        string `json:"to"`
			Timeline  *int   `json:"timeline,omitempty"`
			From      string `json:"from,omitempty"`
			AcceptGap string `json:"accept_gap,omitempty"`
		}{to, timeline, from, acceptGap}
		return call{method: "POST", path: project + "/restore", body: body, wait: wait("done")}, nil
	case "project delete":
		return call{method: "DELETE", path: project, wait: wait("done")}, nil
	case "project purge":
		return call{method: "POST", path: project + "/purge", wait: wait("done")}, nil
	case "project abort":
		return call{method: "POST", path: project + "/abort", wait: wait("aborted")}, nil
	case "op list":
		if len(pos) == 0 {
			return call{method: "GET", path: "/v1/operations"}, nil
		}
		return call{method: "GET", path: "/v1/operations?" + url.Values{"ref": {pos[0]}}.Encode()}, nil
	case "op show":
		return call{method: "GET", path: "/v1/operations/" + arg, notes: opNotes}, nil
	case "op retry":
		return call{method: "POST", path: "/v1/operations/" + arg + "/retry", wait: wait("done")}, nil
	case "node lift-clock-hold":
		return call{method: "POST", path: "/v1/node/clock-hold/lift"}, nil
	}
	return call{method: "GET", path: "/v1/node/check", check: true}, nil // node check
}

// operation is what the CLI reads from an operation object.
type operation struct {
	ID        int64  `json:"id"`
	Ref       string `json:"ref"`
	Kind      string `json:"kind"`
	State     string `json:"state"`
	Step      string `json:"step"`
	LastError string `json:"last_error"`
}

// after names the last completed step.
func after(step string) string {
	if step == "" {
		return "before its first step"
	}
	return "after step " + step
}

func run(args []string, c client, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "fleet" {
		return runFleet(args, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "fleet-rpc" {
		return fleetRPC(args[1:], c, stdin, stdout, stderr)
	}
	cl, err := parse(args)
	// The command named, when it is one: its usage stands for the whole text.
	var cmd string
	if v, _ := verbOf(args); v != "" {
		cmd = commandUsage(v)
	}
	var ue usageError
	switch {
	case errors.Is(err, errHelp) && cmd != "":
		io.WriteString(stdout, "usage:\n"+cmd)
		return 0
	case errors.Is(err, errHelp):
		io.WriteString(stdout, usageText())
		return 0
	case errors.As(err, &ue):
		fmt.Fprintf(stderr, "supapace: %v\n", err)
		if cmd != "" {
			fmt.Fprint(stderr, "usage:\n"+cmd)
		}
		fmt.Fprintln(stderr, "see 'supapace --help' for the usage of every command")
		return 2
	case err != nil:
		fmt.Fprintf(stderr, "supapace: %v\n", err)
		return 2
	}
	hc := &http.Client{Timeout: requestTimeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", c.sock)
		},
	}}
	// A mutation catches SIGINT and SIGTERM from its first request on: the
	// operator must learn what may already have happened.
	if cl.before != "" {
		say(stderr, "%s", cl.before)
	}
	if cl.inFleet != "" {
		if status, _, err := do(context.Background(), hc, "GET", "/v1/fleet/self", nil); err == nil && status == http.StatusOK {
			say(stderr, "%s", cl.inFleet)
		}
	}
	ctx := context.Background()
	if cl.method != "GET" && !cl.check {
		var stop context.CancelFunc
		ctx, stop = signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
	}
	status, body, err := do(ctx, hc, cl.method, cl.path, cl.body)
	if err != nil && ctx.Err() != nil {
		look := "'supapace op list'"
		if cl.ref != "" {
			look = "'supapace op list " + cl.ref + "'"
		}
		if cl.look != "" {
			look = cl.look
		}
		fmt.Fprintf(stderr, "supapace: interrupted before the answer; the request may already have been accepted; look with %s\n", look)
		return 130
	}
	if err != nil {
		fmt.Fprintf(stderr, "supapace: %v\n", reach(c.sock, err))
		var op *net.OpError
		if cl.look != "" && !(errors.As(err, &op) && op.Op == "dial") {
			fmt.Fprintf(stderr, "supapace: the request may already have been accepted; look with %s\n", cl.look)
		}
		return 1
	}
	if status != http.StatusAccepted || cl.wait == "" {
		stdout.Write(body)
		if cl.notes != nil {
			return cl.notes(stderr, status, body)
		}
		if status/100 != 2 {
			return 1
		}
		if cl.check {
			var r struct{ OK bool }
			if json.Unmarshal(body, &r) != nil || !r.OK {
				return 1
			}
		}
		cl.created(stderr, body)
		return 0
	}

	var m struct {
		OperationID int64 `json:"operation_id"`
	}
	if json.Unmarshal(body, &m) != nil || m.OperationID <= 0 {
		stdout.Write(body)
		fmt.Fprintln(stderr, "supapace: the response names no operation")
		return 1
	}
	id := m.OperationID
	follow := fmt.Sprintf("operation %d continues on the node; follow it with 'supapace op show %d'", id, id)
	path := "/v1/operations/" + strconv.FormatInt(id, 10)
	var seen, lastErr string
	var down time.Time // start of the current outage
	for {
		select {
		case <-ctx.Done():
			return interrupted(stdout, stderr, body, follow)
		case <-time.After(c.poll):
		}
		status, b, err := do(ctx, hc, "GET", path, nil)
		if c.polled != nil {
			c.polled()
		}
		if err != nil {
			if ctx.Err() != nil {
				return interrupted(stdout, stderr, body, follow)
			}
			if down.IsZero() {
				down = time.Now()
				fmt.Fprintf(stderr, "supapace: %v; still waiting\n", reach(c.sock, err))
			}
			if time.Since(down) > c.outage {
				stdout.Write(body)
				fmt.Fprintf(stderr, "supapace: daemon unreachable for %v; %s\n", c.outage, follow)
				return 1
			}
			continue
		}
		// The newest body first: an interrupt from here on prints it, and a
		// final one ends by its own rules.
		down, body = time.Time{}, b
		var op operation
		if status != http.StatusOK || json.Unmarshal(b, &op) != nil {
			stdout.Write(b)
			return 1
		}
		switch op.State {
		case "done", "failed", "aborted", "superseded":
			stdout.Write(b)
			if op.State == cl.wait {
				cl.created(stderr, b)
				noted(stderr, b)
				return 0
			}
			summary(stderr, op)
			return 1
		}
		if s := op.State + " " + op.Step; s != seen {
			seen = s
			fmt.Fprintf(stderr, "operation %d: %s, %s\n", id, op.State, after(op.Step))
		}
		if op.LastError != lastErr {
			lastErr = op.LastError
			if lastErr != "" {
				fmt.Fprintf(stderr, "operation %d: last error: %s\n", id, lastErr)
			}
		}
	}
}

// created tells the operator of a create that succeeded where to look next,
// and what user roles still need. body is the create's last answer.
func (cl call) created(w io.Writer, body []byte) {
	if cl.method != "POST" || cl.path != "/v1/projects" {
		return
	}
	var r struct {
		Ref         string
		OperationID int64 `json:"operation_id"`
	}
	if json.Unmarshal(body, &r) != nil || r.Ref == "" {
		return
	}
	if r.OperationID > 0 { // --no-wait: the create is queued, nothing is issued yet
		fmt.Fprintf(w, "supapace: project %s is being created; follow it with 'supapace op show %d'; once it is done, "+
			"its url, keys and CA: 'supapace project keys %s'\n", r.Ref, r.OperationID, r.Ref)
	} else {
		fmt.Fprintf(w, "supapace: project %s: its url, keys and CA: 'supapace project keys %s'\n", r.Ref, r.Ref)
	}
	if roles := slices.DeleteFunc(slices.Clone(cl.roles), func(s string) bool { return s == "authenticated" }); len(roles) > 0 {
		fmt.Fprintf(w, "supapace: tokens can use the role(s) %s once each exists in the project's database "+
			"and is granted to authenticator (see 'supapace project create --help')\n", strings.Join(roles, ", "))
	}
}

// noted says the notes of an operation's result, if it has any (a restore
// whose recovery ended at the end of the archive; a delete on a node of a
// fleet, whose tombstone the coordinator still has to publish).
func noted(w io.Writer, body []byte) {
	var op struct {
		Result struct {
			Note  string `json:"note"`
			Fleet string `json:"fleet"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &op) != nil {
		return
	}
	for _, n := range []string{op.Result.Note, op.Result.Fleet} {
		if n != "" {
			fmt.Fprintf(w, "supapace: %s\n", n)
		}
	}
}

// interrupted ends a wait on a signal: the last body received on stdout, and
// how to follow the operation.
func interrupted(stdout, stderr io.Writer, body []byte, follow string) int {
	stdout.Write(body)
	fmt.Fprintf(stderr, "supapace: interrupted; %s\n", follow)
	return 130
}

// summary tells the operator how an operation ended and the ways on.
func summary(w io.Writer, op operation) {
	why := op.LastError
	if why == "" {
		why = "no error recorded"
	}
	fmt.Fprintf(w, "supapace: operation %d %s %s: %s\n", op.ID, op.State, after(op.Step), why)
	if op.State == "superseded" {
		fmt.Fprintf(w, "supapace: a later operation of the project replaced it, and it is not retried; "+
			"see 'supapace op list %s'\n", op.Ref)
		return
	}
	if op.State != "failed" {
		return
	}
	if op.Kind == "restart" && strings.HasPrefix(op.LastError, "quota_below_usage: ") {
		fmt.Fprintf(w, "supapace: nothing was changed; restart with at least the smallest accepted value: "+
			"'supapace project restart %s --set disk_quota_mb=MIB'\n", op.Ref)
		return
	}
	fmt.Fprintf(w, "supapace: retry it with 'supapace op retry %d'\n", op.ID)
	// A restart that left its project restarting says so in last_error (the
	// worker's note); one that failed before the bump left the project active.
	switch {
	case op.Kind == "create":
		fmt.Fprintf(w, "supapace: or give the project up with 'supapace project abort %s'\n", op.Ref)
	case op.Kind == "restore":
		fmt.Fprintf(w, "supapace: or restore again with other options: 'supapace project restore %s --to TARGET'; "+
			"a project left restoring (see 'supapace project show %s') can also be removed: 'supapace project delete %s'\n",
			op.Ref, op.Ref, op.Ref)
	case op.Kind == "restart" && strings.Contains(op.LastError, "; the project stays restarting at generation "):
		fmt.Fprintf(w, "supapace: or replace it with other settings: 'supapace project restart %s --set KEY=VALUE', "+
			"or remove the project: 'supapace project delete %s'\n", op.Ref, op.Ref)
	}
}

// reach explains a failure to connect to the admin socket.
func reach(sock string, err error) error {
	var op *net.OpError
	var errno syscall.Errno
	if !errors.As(err, &op) || op.Op != "dial" || !errors.As(err, &errno) {
		return err
	}
	switch errno {
	case syscall.EACCES, syscall.EPERM:
		return fmt.Errorf("cannot reach %s: %v (run as root)", sock, errno)
	case syscall.ENOENT, syscall.ECONNREFUSED:
		return fmt.Errorf("cannot reach %s: %v (is supapaced running?)", sock, errno)
	}
	return fmt.Errorf("cannot reach %s: %v", sock, errno)
}

// do makes one call and returns the status and the raw body.
func do(ctx context.Context, hc *http.Client, method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if raw, ok := body.(rawBody); ok {
		req, err := http.NewRequestWithContext(ctx, method, "http://supapace"+path, bytes.NewReader(raw))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		return send(hc, req)
	}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://supapace"+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return send(hc, req)
}

// send makes the request and reads its answer, at most maxResponse bytes.
func send(hc *http.Client, req *http.Request) (int, []byte, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err == nil && len(b) > maxResponse {
		err = fmt.Errorf("response over %d bytes", maxResponse)
	}
	return resp.StatusCode, b, err
}
