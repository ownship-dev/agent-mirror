package router

import (
	"errors"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// A database has no deployment row, so a failure without its id is dropped by the gateway
// and the database waits in pending forever.
func TestADeployFailureNamesTheDatabaseOrReplicaItBelongsTo(t *testing.T) {
	for _, tc := range []struct {
		name              string
		cmd               *agentv1.Deploy
		wantSvc, wantRepl string
	}{
		{"database", &agentv1.Deploy{ServiceId: "svc-1"}, "svc-1", ""},
		{"replica", &agentv1.Deploy{DeploymentId: "dep-1", ReplicaId: "rep-1"}, "", "rep-1"},
		{"project", &agentv1.Deploy{DeploymentId: "dep-1"}, "", ""},
	} {
		var got *agentv1.Event
		emit := deployFailureEmit(tc.cmd, func(e *agentv1.Event) error { got = e; return nil })
		_ = emit(failure(tc.cmd.GetDeploymentId(), errors.New("no such bridge vmbr9")))
		f := got.GetError()
		if f.GetServiceId() != tc.wantSvc || f.GetReplicaId() != tc.wantRepl || f.GetMessage() != "no such bridge vmbr9" {
			t.Fatalf("%s: failure = %+v", tc.name, f)
		}
	}
}
