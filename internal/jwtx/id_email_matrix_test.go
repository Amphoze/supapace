package jwtx

import "testing"

// Every JSON type of email against every JSON type of email_verified: only a
// string address yields an e-mail, and only while email_verified is absent,
// the boolean true or exactly the string "true"; the token is never refused
// for either claim.
func TestVerifyID_EmailMatrix(t *testing.T) {
	const absent = "\x00absent"
	emails := map[string]any{
		"absent": absent, "null": nil, "address": "Ana@Example.TEST", "not an address": "ana",
		"number": 1.5, "true": true, "false": false, "array": []any{"ana@example.test"}, "object": map[string]any{"email": "ana@example.test"},
		"empty": "",
	}
	verified := map[string]any{
		"absent": absent, "null": nil, "true": true, "false": false, "string false": "false", "string False": "False",
		"string true": "true", "string True": "True", "string TRUE": "TRUE", "string true padded": " true", "string 1": "1",
		"empty string": "", "zero": 0, "one": 1, "array": []any{false}, "array true": []any{true}, "object": map[string]any{},
	}
	for en, ev := range emails {
		for vn, vv := range verified {
			tok := idToken(t, func(m map[string]any) {
				if ev != absent {
					m["email"] = ev
				}
				if vv != absent {
					m["email_verified"] = vv
				}
			})
			got, err := VerifyID(tok, dashKeys(t), idWant, now)
			want := ""
			if en == "address" && (vn == "absent" || vn == "true" || vn == "string true") {
				want = "ana@example.test"
			}
			if err != nil || got.Email != want || got.Sub != "user-1" {
				t.Errorf("email %s, email_verified %s: %q %v; want %q", en, vn, got.Email, err, want)
			}
		}
	}
}
