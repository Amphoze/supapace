//go:build reach

package reach

// A project's database credentials through the pooler: the password reset
// and the clearing of the pooler's bans.

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/poolcfg"
)

// pooledLogin logs in as login through port and runs select 1.
func pooledLogin(t testing.TB, ref, login, password string, port int) error {
	t.Helper()
	_, err := pool(t, ref, login, password, port, "select 1")
	return err
}

// opDoc is op show's document with its result.
func opDoc(t testing.TB, id int64) (Op, map[string]any) {
	t.Helper()
	out, _ := cli(t, "op", "show", strconv.FormatInt(id, 10))
	var op struct {
		Op
		Result map[string]any `json:"result"`
	}
	decode(t, "op show", out, &op)
	return op.Op, op.Result
}

// TestPool_ResetPasswordCutsTheOldOneOnBothPorts: on a scratch project, a
// password reset of postgres refuses the old password on both pooler ports
// once the re-key waits for its second termination, the new one (issued by
// project connection) works on both, and the operation ends done after the
// settle time with its second termination made.
func TestPool_ResetPasswordCutsTheOldOneOnBothPorts(t *testing.T) {
	needPooler(t)
	S := fixtureScratch(t)
	old := connection(t, S.Ref, "owner", "session").Password
	for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
		if err := pooledLogin(t, S.Ref, "postgres", old, port); err != nil {
			t.Fatalf("control: the old password on %d before the reset: %v", port, err)
		}
	}
	out, code := cli(t, "project", "reset-password", S.Ref, "--login", "postgres")
	var rk struct {
		OperationID int64 `json:"operation_id"`
	}
	decode(t, "reset-password", out, &rk)
	if code != 0 || rk.OperationID == 0 {
		t.Fatalf("reset-password: exit %d", code)
	}
	submitted := time.Now()
	var op Op
	var res map[string]any
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(time.Second) {
		if op, res = opDoc(t, rk.OperationID); op.State == "pending" && op.Step == "L4" && res["settle_after"] != nil {
			break
		}
		if time.Now().After(deadline) || op.State == "failed" {
			t.Fatalf("the re-key never began its wait: %+v", op)
		}
	}
	t.Logf("re-key waiting %v after the submit; settle_after %v", time.Since(submitted).Round(time.Second), res["settle_after"])
	for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
		err := pooledLogin(t, S.Ref, "postgres", old, port)
		if err == nil {
			t.Fatalf("the old password is accepted on %d after the re-key", port)
		}
		t.Logf("old password on %d: %s", port, brief(err.Error()))
	}
	fresh := connection(t, S.Ref, "owner", "transaction").Password
	if fresh == old {
		t.Fatal("project connection issues the old password")
	}
	for _, port := range []int{poolcfg.SessionPort, poolcfg.TxnPort} {
		if err := pooledLogin(t, S.Ref, "postgres", fresh, port); err != nil {
			t.Fatalf("the new password on %d: %v", port, err)
		}
	}
	if !strings.Contains(res["rekeyed_at"].(string), "T") {
		t.Fatalf("result %v", res)
	}
	// The second termination at the settle time (the node's: the full 615 s
	// unless a development node's file shortens it).
	op, ok := pollOp(t, rk.OperationID, time.Now().Add(settleBound(t)))
	_, res = opDoc(t, rk.OperationID)
	if !ok || op.State != "done" || res["second_termination"] != "done" {
		t.Fatalf("the re-key did not end done with its second termination: %+v %v", op, res)
	}
	t.Logf("re-key done %v after the submit", time.Since(submitted).Round(time.Second))
	if err := pooledLogin(t, S.Ref, "postgres", fresh, poolcfg.TxnPort); err != nil {
		t.Fatalf("the new password after the second termination: %v", err)
	}
}

// TestPool_UnbanClearsABan: wrong passwords from this client get its address
// banned for the project — the right password is then refused too — and
// project pooler-unban clears the ban: the right password works again.
func TestPool_UnbanClearsABan(t *testing.T) {
	needPooler(t)
	S := fixtureScratch(t)
	pw := connection(t, S.Ref, "owner", "session").Password
	if err := pooledLogin(t, S.Ref, "postgres", pw, poolcfg.TxnPort); err != nil {
		t.Fatalf("control: %v", err)
	}
	banned := false
	for i := 0; i < 40 && !banned; i++ {
		pooledLogin(t, S.Ref, "postgres", "wrong-"+strconv.Itoa(i), poolcfg.TxnPort)
		if i >= 9 {
			err := pooledLogin(t, S.Ref, "postgres", pw, poolcfg.TxnPort)
			banned = err != nil && strings.Contains(err.Error(), "ECIRCUITBREAKER")
		}
	}
	if !banned {
		t.Fatal("wrong passwords did not get the client banned: the attack did not arrive")
	}
	out, code := cli(t, "project", "pooler-unban", S.Ref)
	if code != 0 {
		t.Fatalf("pooler-unban: exit %d %s", code, brief(out))
	}
	if err := pooledLogin(t, S.Ref, "postgres", pw, poolcfg.TxnPort); err != nil {
		t.Fatalf("after pooler-unban: %v", err)
	}
	// A project with no tenant (stopped) is refused, with nothing called.
	if _, code := cli(t, "project", "stop", S.Ref); code != 0 {
		t.Fatal("project stop")
	}
	out, code = cli(t, "project", "pooler-unban", S.Ref)
	var e struct{ Code, Message string }
	json.Unmarshal([]byte(out), &e)
	if code == 0 || e.Code != "conflict" || !strings.Contains(e.Message, "no pooler tenant") {
		t.Fatalf("stopped: exit %d %+v", code, e)
	}
}
