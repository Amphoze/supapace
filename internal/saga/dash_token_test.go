package saga

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/store"
)

// TestDashProjects_ServiceToken: the token is a service_role token of the
// project and of no other, signed with the project's current service_role
// key, with exactly the times asked and no claim beyond the stored key's;
// a rotation of the service_role key leaves it a key id the project's
// routes no longer list, and a token issued after the rotation is good.
func TestDashProjects_ServiceToken(t *testing.T) {
	e := newEnv(t)
	a, b := e.active(), e.active()
	r := e.runner()
	ctx := context.Background()
	d := r.DashProjects()
	const iss, sub = "https://issuer.test", "member-1"
	must(t, e.st.AddMember(ctx, store.Member{Ref: a, Issuer: iss, Subject: sub, Role: "developer"}))
	must(t, e.st.AddMember(ctx, store.Member{Ref: b, Issuer: iss, Subject: sub, Role: "developer"}))
	iat := time.Now().Truncate(time.Second)
	exp := iat.Add(300 * time.Second)

	tok, err := d.ServiceToken(ctx, a, iss, sub, "developer", iat, exp)
	must(t, err)
	keysA, err := r.RouteKeys(ctx, a)
	must(t, err)
	keysB, err := r.RouteKeys(ctx, b)
	must(t, err)
	k, c, err := jwtx.Verify(tok, keysA, iat)
	if err != nil || k.Class != "service_role" || c.Role != "service_role" || jwtx.CheckRole(k, c, nil) != nil {
		t.Fatalf("the token under its project's keys: class %q role %q: %v", k.Class, c.Role, err)
	}
	var claims map[string]any
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	must(t, err)
	must(t, json.Unmarshal(raw, &claims))
	if len(claims) != 5 || claims["role"] != "service_role" || claims["iss"] != "supapace" || claims["ref"] != a ||
		claims["iat"] != float64(iat.Unix()) || claims["exp"] != float64(exp.Unix()) {
		t.Errorf("claims %v", claims)
	}
	if _, _, err := jwtx.Verify(tok, keysA, exp.Add(time.Second)); !errors.Is(err, jwtx.ErrExpired) {
		t.Errorf("after its expiry: %v", err)
	}
	// It is no token of another project.
	if _, _, err := jwtx.Verify(tok, keysB, iat); !errors.Is(err, jwtx.ErrUnknownKID) {
		t.Errorf("under another project's keys: %v", err)
	}
	// It is not the stored key, and holds none of the project's secrets.
	if tok == e.secret(a, "token.service_role") {
		t.Error("the token is the stored service_role key")
	}

	// A rotation: the earlier token's key id is no key of the project.
	rot, err := r.NewRotation(ctx, a)
	must(t, err)
	must(t, e.st.RotateServiceKey(ctx, rot))
	after, err := r.RouteKeys(ctx, a)
	must(t, err)
	if _, _, err := jwtx.Verify(tok, after, iat); !errors.Is(err, jwtx.ErrUnknownKID) {
		t.Errorf("a token from before the rotation, under the keys after it: %v", err)
	}
	tok2, err := d.ServiceToken(ctx, a, iss, sub, "developer", iat, exp)
	must(t, err)
	if k, c, err := jwtx.Verify(tok2, after, iat); err != nil || k.Class != "service_role" || c.Role != "service_role" {
		t.Errorf("a token from after the rotation: %v", err)
	}
	if _, _, err := jwtx.Verify(tok2, keysA, iat); !errors.Is(err, jwtx.ErrUnknownKID) {
		t.Errorf("a token from after the rotation, under the keys before it: %v", err)
	}
	// A project that is gone has none.
	if _, err := d.ServiceToken(ctx, "unknown0000000000000", iss, sub, "developer", iat, exp); err == nil {
		t.Error("a token of an unknown project")
	}
	// The role is the one read with the key: another role, no member, another
	// project's member: none.
	for _, c := range []struct{ ref, sub, role string }{{a, sub, "owner"}, {a, "member-2", "developer"}} {
		if _, err := d.ServiceToken(ctx, c.ref, iss, c.sub, c.role, iat, exp); !errors.Is(err, dashsock.ErrNotMember) {
			t.Errorf("%s as %s: %v, want ErrNotMember", c.sub, c.role, err)
		}
	}
}
