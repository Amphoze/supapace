package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// dashboard issuer set with the code flow sends the flow, the token endpoint
// and the contents of the two files — the secret's one line without its line
// end — and prints the secret nowhere. Without --flow the request is what it
// always was.
func TestCLI_IssuerSet_CodeFlow(t *testing.T) {
	dir := t.TempDir()
	jf, sf, cf := filepath.Join(dir, "jwks.json"), filepath.Join(dir, "secret"), filepath.Join(dir, "ca.pem")
	const secret = "the-client-secret"
	for path, b := range map[string]string{jf: `{"keys":[{"kty":"RSA","kid":"a"}]}`, sf: secret + "\n", cf: "PEM\n"} {
		if err := os.WriteFile(path, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{"dashboard", "issuer", "set", "--issuer", "https://issuer.example.test", "--client-id", "studio",
		"--authorize-url", "https://issuer.example.test/authorize", "--jwks", jf}
	head := `{"issuer":"https://issuer.example.test","client_id":"studio","authorize_url":"https://issuer.example.test/authorize","jwks":{"keys":[{"kty":"RSA","kid":"a"}]}`
	tok := "https://issuer.example.test/token"
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, head + `}`},
		{[]string{"--flow", "implicit"}, head + `,"flow":"implicit"}`},
		{[]string{"--flow", "code", "--token-url", tok}, head + `,"flow":"code","token_url":"` + tok + `"}`},
		{[]string{"--flow", "code", "--token-url", tok, "--client-secret-file", sf, "--token-ca", cf},
			head + `,"flow":"code","token_url":"` + tok + `","client_secret":"` + secret + `","token_ca":"PEM\n"}`},
	} {
		f := newFake(t, reply{200, `{"kids":["a"]}` + "\n"})
		out, stderr, code := f.run(t, append(append([]string{}, base...), c.args...)...)
		if code != 0 {
			t.Fatalf("%q: exit %d, %s", c.args, code, stderr)
		}
		if r := f.requests(); len(r) != 1 || r[0] != (request{"PUT", "/v1/dashboard/issuer", c.want}) {
			t.Fatalf("%q: requests %+v, want %s", c.args, r, c.want)
		}
		if strings.Contains(out+stderr, secret) {
			t.Errorf("%q: the secret was printed: %q %q", c.args, out, stderr)
		}
	}
	empty, open := filepath.Join(dir, "empty"), filepath.Join(dir, "open")
	os.WriteFile(empty, []byte("\n"), 0o600)
	os.WriteFile(open, []byte(secret+"\n"), 0o644)
	os.Chmod(open, 0o644)
	// Nothing is sent: a member of the code flow without it, the code flow
	// without its endpoint, a flow that is neither, a file that is not there
	// or holds no secret.
	for _, args := range [][]string{
		{"--token-url", tok}, {"--flow", "implicit", "--token-url", tok}, {"--client-secret-file", sf}, {"--token-ca", cf},
		{"--flow", "code"}, {"--flow", "code", "--client-secret-file", sf}, {"--flow", "hybrid", "--token-url", tok}, {"--flow", ""},
		{"--flow", "code", "--token-url", tok, "--client-secret-file", filepath.Join(dir, "absent")},
		{"--flow", "code", "--token-url", tok, "--client-secret-file", empty},
		{"--flow", "code", "--token-url", tok, "--client-secret-file", open}, // readable by others
		{"--flow", "code", "--token-url", tok, "--token-ca", filepath.Join(dir, "absent")},
	} {
		f := newFake(t, reply{200, "{}\n"})
		out, stderr, code := f.run(t, append(append([]string{}, base...), args...)...)
		if code == 0 || out != "" || len(f.requests()) != 0 || strings.Contains(stderr, secret) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q, %d requests", args, code, out, stderr, len(f.requests()))
		}
	}
	u := commandUsage("dashboard issuer set")
	for _, s := range []string{"--flow implicit|code", "--token-url URL", "--client-secret-file FILE", "--token-ca FILE", "PKCE", "replaces the whole registration"} {
		if !strings.Contains(u, s) {
			t.Errorf("the usage of dashboard issuer set does not say %q", s)
		}
	}
}

// --shared-with-projects sends the operator's assertion; the answer's
// projects are named on stderr with what the assertion means; the help says
// what is asserted and that a platform key is refused either way.
func TestCLI_IssuerSet_SharedWithProjects(t *testing.T) {
	jf := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(jf, []byte(`{"keys":[{"kty":"RSA","kid":"a"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"dashboard", "issuer", "set", "--issuer", "i", "--client-id", "c", "--authorize-url", "https://a", "--jwks", jf}
	head := `{"issuer":"i","client_id":"c","authorize_url":"https://a","jwks":{"keys":[{"kty":"RSA","kid":"a"}]}`
	f := newFake(t, reply{200, `{"kids":["a"],"shared_with_projects":true,"shared_projects":["` + mref + `"]}` + "\n"})
	_, stderr, code := f.run(t, append(args, "--shared-with-projects")...)
	if r := f.requests(); code != 0 || len(r) != 1 || r[0].body != head+`,"shared_with_projects":true}` {
		t.Fatalf("exit %d, requests %+v", code, r)
	}
	for _, s := range []string{mref, "sign anyone in to the dashboard as any member", "--shared-with-projects again"} {
		if !strings.Contains(stderr, s) {
			t.Errorf("stderr does not say %q: %q", s, stderr)
		}
	}
	// Control: without the flag the member is not sent, and nothing is said of projects.
	f = newFake(t, reply{200, `{"kids":["a"],"shared_with_projects":false,"shared_projects":[]}` + "\n"})
	_, stderr, code = f.run(t, args...)
	if r := f.requests(); code != 0 || len(r) != 1 || r[0].body != head+`}` || strings.Contains(stderr, "any member") {
		t.Fatalf("plain: exit %d, requests %+v, stderr %q", code, r, stderr)
	}
	// The API's refusal reaches the operator as it is: stdout, exit 1.
	refusal := `{"code":"bad_request","message":"jwks: a key of this set is also an issuer key of project ` + mref + `. … --shared-with-projects …"}` + "\n"
	f = newFake(t, reply{400, refusal})
	if out, _, code := f.run(t, args...); code != 1 || out != refusal {
		t.Fatalf("refusal: exit %d, %q", code, out)
	}
	u := strings.Join(strings.Fields(commandUsage("dashboard issuer set")), " ")
	for _, s := range []string{"--shared-with-projects", "use the same sign-in provider", "can sign anyone in to the dashboard as any member",
		"asked again at every", "anon or service_role key is refused with or without it"} {
		if !strings.Contains(u, s) {
			t.Errorf("the usage does not say %q", s)
		}
	}
}
