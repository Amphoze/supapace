package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/Amphoze/supapace/internal/authcfg"
)

// service show, enable and disable. stdout is the answer, as for every
// command; an enable or a show of a project with Storage on also tells the
// operator, on stderr, that its objects are in no backup.

const svcUsage = `Services (Storage, Realtime, Edge Functions, Auth; a node with a studio domain):
  service show REF         the project's services: null for one that is off,
                           else its settings in force. For auth: every
                           setting in force, the secret settings that hold
                           a value (never a value), the mailer that sends
                           ("project", "node default" or "none"), whether
                           sign-up is open and e-mail confirmation required,
                           and applied: whether the server runs with exactly
                           these
  service enable REF SERVICE [--no-wait]
                 [--quota-mb N] [--file-size-limit-mb N]
                 [--service-role[=false]] [--max-sockets N] [--mem-mb N]
                 [--set KEY=VALUE]... [--secret KEY=FILE]...
                 [--clear-secret KEY]...
      SERVICE              storage, realtime, functions or auth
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
      --set KEY=VALUE      auth: a setting (docs/operations.md lists them);
                           a secret setting is refused here
      --secret KEY=FILE    auth: a secret setting (SMTP_PASS, a provider's
                           EXTERNAL_<P>_SECRET), read from FILE, one
                           trailing newline ignored; a file others can read
                           is refused. A secret not named keeps its value
      --clear-secret KEY   auth: the stored value of a secret setting is
                           removed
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
	var sets, secretFiles, clears list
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
		fs.Var(&sets, "set", "")
		fs.Var(&secretFiles, "secret", "")
		fs.Var(&clears, "clear-secret", "")
	}
	return func(pos []string, project string) (call, error) {
		if verb == "service show" {
			return call{method: "GET", path: project + "/services", ref: pos[0], notes: svcShowNotes}, nil
		}
		svc := pos[1]
		if svc == "mcp" && verb != "service show" {
			if noWait || quota != nil || fileSize != nil || serviceRole != nil || sockets != nil || mem != nil || len(sets)+len(secretFiles)+len(clears) > 0 {
				return call{}, usagef("%s: mcp takes no flags", verb)
			}
			return mcpSwitchCall(verb, project, pos[0]), nil
		}
		if !slices.Contains([]string{"storage", "realtime", "functions", "auth"}, svc) {
			return call{}, usagef("%s: service %q: want storage, realtime, functions, auth or mcp", verb, svc)
		}
		body := struct {
			Enabled         bool  `json:"enabled"`
			QuotaMB         *int  `json:"quota_mb,omitempty"`
			FileSizeLimitMB *int  `json:"file_size_limit_mb,omitempty"`
			ServiceRole     *bool `json:"service_role,omitempty"`
			MaxSockets      *int  `json:"max_sockets,omitempty"`
			MemMB           *int  `json:"mem_mb,omitempty"`
			// Auth: one object of settings, secret ones among them, and the
			// secret settings to clear.
			Settings     map[string]string `json:"settings,omitempty"`
			ClearSecrets []string          `json:"clear_secrets,omitempty"`
		}{Enabled: verb == "service enable", QuotaMB: quota, FileSizeLimitMB: fileSize, ServiceRole: serviceRole, MaxSockets: sockets, MemMB: mem}
		own := map[string]bool{"storage": quota != nil || fileSize != nil, "realtime": serviceRole != nil || sockets != nil, "functions": mem != nil,
			"auth": len(sets)+len(secretFiles)+len(clears) > 0}
		for s, given := range own {
			if given && s != svc {
				return call{}, usagef("%s: a flag of %s given for %s", verb, s, svc)
			}
		}
		if svc == "auth" && own["auth"] {
			var err error
			if body.Settings, err = authSettings(sets, secretFiles); err != nil {
				return call{}, err
			}
			for _, k := range clears {
				if !authcfg.IsSecret(k) {
					return call{}, usagef("service enable: --clear-secret %s: not a secret setting of Auth", shown(k))
				}
			}
			body.ClearSecrets = clears
		}
		c := call{method: "PUT", path: project + "/services/" + url.PathEscape(svc), body: body, ref: pos[0], wait: "done"}
		if noWait {
			c.wait = ""
		}
		if verb == "service enable" && svc == "storage" {
			c.before = storageNotice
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

// shown is a setting's name as an error may repeat it: only the shape of a
// name, so that a value put in its place by mistake is never printed.
func shown(key string) string {
	if _, ok := authcfg.Lookup(key); ok {
		return key
	}
	return "(a name that is no setting of Auth)"
}

// authSettings reads --set KEY=VALUE and --secret KEY=FILE into one object
// of Auth settings. A secret setting is taken only from a file that nobody
// but its owner can read — never from the command line, which other users of
// the machine can read — and a file's content only for a secret setting, so
// that it is never stored or shown as a plain one. Nothing of a secret is
// ever printed.
func authSettings(sets, secretFiles []string) (map[string]string, error) {
	out := map[string]string{}
	for _, kv := range sets {
		k, v, ok := strings.Cut(kv, "=")
		switch {
		case !ok || k == "":
			return nil, usagef("service enable: --set wants KEY=VALUE")
		case authcfg.IsSecret(k):
			return nil, usagef("service enable: %s is a secret: give it as --secret %s=FILE, never on the command line", k, k)
		}
		if _, dup := out[k]; dup {
			return nil, usagef("service enable: %s is given twice", shown(k))
		}
		out[k] = v
	}
	for _, kf := range secretFiles {
		k, file, ok := strings.Cut(kf, "=")
		switch {
		case !ok || k == "" || file == "":
			return nil, usagef("service enable: --secret wants KEY=FILE")
		case !authcfg.IsSecret(k):
			return nil, usagef("service enable: --secret %s: not a secret setting of Auth (the secret settings are SMTP_PASS and each provider's EXTERNAL_<PROVIDER>_SECRET)", shown(k))
		}
		if _, dup := out[k]; dup {
			return nil, usagef("service enable: %s is given twice", k)
		}
		v, err := secretFile("secret "+k, file)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// secretFile reads the one line of a secret's file: refused when anybody
// but its owner can read it, or when it holds nothing.
func secretFile(flag, file string) (string, error) {
	if fi, err := os.Stat(file); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s is readable by others (mode %04o): chmod 600 it, then run the command again", file, fi.Mode().Perm())
	}
	b, err := readFile(flag, file)
	if err != nil {
		return "", err
	}
	v := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if v == "" {
		return "", fmt.Errorf("%s: no secret in it", file)
	}
	return v, nil
}

const smtpUsage = `Node mailer (the SMTP account a project's Auth sends through while its own
settings name no SMTP host; at most 30 mails an hour for each such project):
  node smtp set --host HOST --port 465|587 --user USER --password-file FILE
                --from ADDRESS [--sender-name NAME]
                           sets or replaces it. The password is read from
                           FILE (one trailing newline ignored; a file others
                           can read is refused) and stored sealed with the
                           node key. Projects that send through it are
                           brought to it at the daemon's next round
  node smtp show           the mailer, never its password
  node smtp clear          removes it: a project without an SMTP host of its
                           own then sends no mail, its e-mail confirmation is
                           off and its sign-up closed unless its settings
                           say both DISABLE_SIGNUP=false and
                           MAILER_AUTOCONFIRM=true

`

// smtpCall builds the node mailer's commands; nil for any other command.
func smtpCall(verb string, fs *flag.FlagSet) func(pos []string, project string) (call, error) {
	if !strings.HasPrefix(verb, "node smtp ") {
		return nil
	}
	var host, user, passFile, from, sender string
	var port int
	if verb == "node smtp set" {
		fs.StringVar(&host, "host", "", "")
		fs.IntVar(&port, "port", 0, "")
		fs.StringVar(&user, "user", "", "")
		fs.StringVar(&passFile, "password-file", "", "")
		fs.StringVar(&from, "from", "", "")
		fs.StringVar(&sender, "sender-name", "", "")
	}
	return func([]string, string) (call, error) {
		switch verb {
		case "node smtp show":
			return call{method: "GET", path: "/v1/node/smtp"}, nil
		case "node smtp clear":
			return call{method: "DELETE", path: "/v1/node/smtp", look: "'supapace node smtp show'"}, nil
		}
		if host == "" || user == "" || passFile == "" || from == "" {
			return call{}, usagef("node smtp set: --host, --port, --user, --password-file and --from are required")
		}
		if port != 465 && port != 587 {
			return call{}, usagef("node smtp set: --port is 465 or 587")
		}
		pw, err := secretFile("password-file", passFile)
		if err != nil {
			return call{}, err
		}
		body := struct {
			Host       string `json:"host"`
			Port       int    `json:"port"`
			User       string `json:"user"`
			Password   string `json:"password"`
			From       string `json:"from"`
			SenderName string `json:"sender_name,omitempty"`
		}{host, port, user, pw, from, sender}
		return call{method: "PUT", path: "/v1/node/smtp", body: body, look: "'supapace node smtp show'"}, nil
	}
}
