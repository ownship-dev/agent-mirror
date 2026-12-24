package executors

import (
	"context"
	"path/filepath"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestDeployThatFailsBeforeReplacingKeepsMonitoringTheOldApp(t *testing.T) {
	mon := NewAppMonitor(filepath.Join(t.TempDir(), "appmon.json"))
	mon.Register("p1", "http://127.0.0.1:9", nil)
	d := &Deployer{orch: &LocalDocker{}, appmon: mon}
	cmd := &agentv1.Deploy{DeploymentId: "d1", ProjectId: "p1", GuestKind: agentv1.GuestKind_GUEST_KIND_VM}
	if err := d.Deploy(context.Background(), cmd, func(*agentv1.Event) error { return nil }); err == nil {
		t.Fatal("a VM deploy on a host-build orchestrator must fail")
	}
	if st := mon.state["p1"]; st != nil && st.paused {
		t.Fatal("the old app stopped being monitored by a deploy that never replaced it")
	}
}
