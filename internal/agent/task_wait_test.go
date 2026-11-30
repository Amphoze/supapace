package agent

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// One status read that runs out of its own time — the Docker daemon answered
// late — is not the end of the container: the wait asks again. Any other
// failure of the read, and the end of the caller's context, end the wait.
func TestWaitTask_AStatusReadOutOfItsOwnTimeIsAskedAgain(t *testing.T) {
	t.Cleanup(swap(&taskPoll, time.Millisecond))
	late := fmt.Errorf("docker inspect: %w: ", context.DeadlineExceeded)
	var answers []any // a status line or an error, one per read
	reads := 0
	t.Cleanup(swap(&dockerRun, func(_ context.Context, args ...string) (string, error) {
		if args[0] != "inspect" || args[len(args)-1] != "job-x" {
			t.Errorf("unexpected docker call %q", args)
		}
		a := answers[min(reads, len(answers)-1)]
		reads++
		if err, ok := a.(error); ok {
			return "", err
		}
		return a.(string), nil
	}))
	wait := func(ctx context.Context, a ...any) (int, error) {
		answers, reads = a, 0
		return waitTask(ctx, "job-x")
	}
	ctx := context.Background()

	if code, err := wait(ctx, "running 0", late, late, "running 0", "exited 7"); err != nil || code != 7 || reads != 5 {
		t.Fatalf("two late reads among five: code %d, %v, %d reads; want the exit code after all five", code, err, reads)
	}
	// Control: a read that fails for another reason ends the wait at once.
	gone := errors.New("docker inspect: exit status 1: Error: No such container: job-x")
	if _, err := wait(ctx, "running 0", gone, "exited 0"); !errors.Is(err, gone) || reads != 2 {
		t.Fatalf("a container that is gone: %v after %d reads", err, reads)
	}
	// A Docker daemon that never answers in time: the caller's own bound ends
	// the wait, with the caller's error.
	bounded, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := wait(bounded, late); !errors.Is(err, context.DeadlineExceeded) || reads < 2 || bounded.Err() == nil {
		t.Fatalf("every read late: %v after %d reads", err, reads)
	}
}
