package dashfile

import (
	"strings"
	"testing"
)

// The issuer's flow is one optional member, last in its object: absent for
// the implicit flow, whose file is byte for byte what it was; "code" for the
// code flow; nothing else, in no other place, and never twice.
func TestDashfile_IssuerFlow(t *testing.T) {
	f, err := Parse([]byte(good))
	if err != nil || f.Issuer.Flow != "" {
		t.Fatalf("the implicit file: flow %q, %v", f.Issuer.Flow, err)
	}
	f.Issuer.Flow = FlowCode
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	withFlow := strings.Replace(good, `"keys":[{"kid":"k1","kty":"RSA","n":"AQAB","e":"AQAB"}]}`, `"keys":[{"kid":"k1","kty":"RSA","n":"AQAB","e":"AQAB"}],"flow":"code"}`, 1)
	if string(b) != withFlow || withFlow == good {
		t.Fatalf("Marshal =\n%s\nwant\n%s", b, withFlow)
	}
	if back, err := Parse(b); err != nil || back.Issuer.Flow != FlowCode {
		t.Fatalf("the code flow's file: %+v, %v", back.Issuer, err)
	}
	for name, s := range map[string]string{
		"another flow":  strings.Replace(withFlow, `"flow":"code"`, `"flow":"implicit"`, 1),
		"an empty flow": strings.Replace(withFlow, `"flow":"code"`, `"flow":""`, 1),
		"not a string":  strings.Replace(withFlow, `"flow":"code"`, `"flow":1`, 1),
		"null":          strings.Replace(withFlow, `"flow":"code"`, `"flow":null`, 1),
		"twice":         strings.Replace(withFlow, `"flow":"code"`, `"flow":"code","flow":"code"`, 1),
		"another case":  strings.Replace(withFlow, `"flow":"code"`, `"Flow":"code"`, 1),
		"a token url":   strings.Replace(withFlow, `"flow":"code"`, `"flow":"code","token_url":"https://issuer.test/token"`, 1),
		"a secret":      strings.Replace(withFlow, `"flow":"code"`, `"flow":"code","client_secret":"x"`, 1),
		"on the file":   strings.Replace(good, `{"generation"`, `{"flow":"code","generation"`, 1),
	} {
		if s == withFlow || s == good {
			t.Fatalf("%s: the case changes nothing", name)
		}
		if name == "an empty flow" {
			// The one spelling of the implicit flow is the member's absence.
			if back, err := Parse([]byte(s)); err == nil {
				if out, _ := back.Marshal(); string(out) != good {
					t.Errorf("an empty flow marshals as %s", out)
				}
			}
			continue
		}
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	f.Issuer.Flow = "hybrid"
	if _, err := f.Marshal(); err == nil {
		t.Error("Marshal wrote a flow that is not the code flow's")
	}
}
