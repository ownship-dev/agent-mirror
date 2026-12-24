package executors

import (
	"context"
	"fmt"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

const testCA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ownship-ca"

func TestHostShellArgv(t *testing.T) {
	t.Setenv("OWNSHIP_HOST_SHELL_USER", "")
	if argv, err := hostShellArgv(); err != nil || argv[0] != "sh" {
		t.Fatalf("root shell = %v %v", argv, err)
	}
	t.Setenv("OWNSHIP_HOST_SHELL_USER", "ops")
	if argv, _ := hostShellArgv(); strings.Join(argv, " ") != "su -l ops" {
		t.Fatalf("user shell = %v", argv)
	}
	t.Setenv("OWNSHIP_HOST_SHELL_USER", "ops; rm -rf /")
	if _, err := hostShellArgv(); err == nil {
		t.Fatal("a bad user name was accepted")
	}
	t.Setenv("OWNSHIP_DISABLE_HOST_TERMINAL", "1")
	if _, err := hostShellArgv(); err == nil {
		t.Fatal("the owner's off switch was ignored")
	}
}

func TestTunnelArgvChecksItsInputs(t *testing.T) {
	argv, err := sshdArgv("s-1", &agentv1.TerminalTunnel{User: "root", CaPublicKey: testCA + "\n"}, "")
	if err != nil || argv[0] != "sh" || argv[4] != testCA || argv[5] != "s-1" {
		t.Fatalf("argv = %q %v", argv, err)
	}
	for _, key := range []string{"", "ssh-rsa AAAA", testCA + "\ncommand=\"x\"", "ssh-ed25519 $(id)"} {
		if _, err := sshdArgv("s-1", &agentv1.TerminalTunnel{CaPublicKey: key}, ""); err == nil {
			t.Fatalf("accepted key %q", key)
		}
	}
	if _, err := sshdArgv("../x", &agentv1.TerminalTunnel{CaPublicKey: testCA}, ""); err == nil {
		t.Fatal("accepted a path as session id")
	}
	if !strings.Contains(sshdScript, "AuthorizedKeysFile=none") || !strings.Contains(sshdScript, "PasswordAuthentication=no") {
		t.Fatal("sshd would accept something other than the CA")
	}
}

func TestHostTunnelDropsToTheShellUser(t *testing.T) {
	t.Setenv("OWNSHIP_HOST_SHELL_USER", "ops")
	m := &TerminalManager{}
	argv, err := m.argv(context.Background(), &agentv1.TerminalInput{SessionId: "s-1", Target: agentv1.TerminalTarget_TERMINAL_TARGET_HOST, Tunnel: &agentv1.TerminalTunnel{User: "root", CaPublicKey: testCA}})
	if err != nil || argv[len(argv)-1] != "ops" {
		t.Fatalf("host tunnel argv = %q %v", argv, err)
	}
	for _, want := range []string{"ForceCommand=", "su -l $3", "AllowTcpForwarding=no", "PermitTunnel=no", "AllowAgentForwarding=no", "AllowStreamLocalForwarding=no"} {
		if !strings.Contains(sshdScript, want) {
			t.Fatalf("sshd script lacks %q", want)
		}
	}
	t.Setenv("OWNSHIP_HOST_SHELL_USER", "")
	argv, _ = m.argv(context.Background(), &agentv1.TerminalInput{SessionId: "s-1", Target: agentv1.TerminalTarget_TERMINAL_TARGET_HOST, Tunnel: &agentv1.TerminalTunnel{User: "root", CaPublicKey: testCA}})
	if argv[len(argv)-1] != "" {
		t.Fatalf("root host tunnel forced a user: %q", argv)
	}
}

type argvOrch struct {
	Orchestrator
	got string
}

func (o *argvOrch) LxcExecArgs(_ context.Context, wl string, inner []string, tty bool) ([]string, error) {
	o.got = fmt.Sprintf("lxc %s tty=%v %s", wl, tty, inner[0])
	return append([]string{"pct", "exec", "101", "--"}, inner...), nil
}
func (o *argvOrch) ExecArgs(_ context.Context, wl string, inner []string, tty bool) ([]string, error) {
	o.got = fmt.Sprintf("app %s tty=%v", wl, tty)
	return inner, nil
}

func TestTerminalTargetsResolve(t *testing.T) {
	t.Setenv("OWNSHIP_HOST_SHELL_USER", "")
	o := &argvOrch{}
	m := NewTerminalManager(o)
	tunnel := &agentv1.TerminalTunnel{User: "root", CaPublicKey: testCA}
	cases := []struct {
		in   *agentv1.TerminalInput
		want string
	}{
		{&agentv1.TerminalInput{SessionId: "a", ProjectId: "p"}, "app p tty=true"},
		{&agentv1.TerminalInput{SessionId: "a", ProjectId: "p", Target: agentv1.TerminalTarget_TERMINAL_TARGET_LXC}, "lxc p tty=true sh"},
		{&agentv1.TerminalInput{SessionId: "a", ProjectId: "p", Tunnel: tunnel}, "lxc p tty=false sh"},
	}
	for _, c := range cases {
		o.got = ""
		if _, err := m.argv(context.Background(), c.in); err != nil || o.got != c.want {
			t.Fatalf("%v: got %q %v", c.in, o.got, err)
		}
	}
	o.got = ""
	argv, err := m.argv(context.Background(), &agentv1.TerminalInput{SessionId: "a", Target: agentv1.TerminalTarget_TERMINAL_TARGET_HOST, Tunnel: tunnel})
	if err != nil || o.got != "" || argv[0] != "sh" || argv[5] != "a" {
		t.Fatalf("host tunnel went through a guest: %q %v", o.got, err)
	}
	if argv, _ := m.argv(context.Background(), &agentv1.TerminalInput{SessionId: "a", Target: agentv1.TerminalTarget_TERMINAL_TARGET_HOST}); o.got != "" || argv[0] != "sh" {
		t.Fatal("host shell went through a guest")
	}
}
