package executors

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeEngineBin(t *testing.T, image string) *Engine {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "docker")
	script := "#!/bin/sh\n[ \"$1\" = inspect ] && echo '" + image + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Engine{Kind: KindDocker, Bin: bin}
}

func TestARestoreTestRunsNetworklessAndOutsideTheGCPrefix(t *testing.T) {
	cmd, err := scratchCmd(context.Background(), fakeEngineBin(t, "postgres:16-alpine"), "ownship-w1", []string{"POSTGRES_PASSWORD=verify"}, "echo ok")
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Join(cmd.Args, " ")
	if !strings.Contains(args, "run --rm -i --network none --name backup-verify-") ||
		!strings.Contains(args, "-e POSTGRES_PASSWORD=verify --entrypoint sh postgres:16-alpine -c echo ok") {
		t.Fatalf("argv: %s", args)
	}
	for i, a := range cmd.Args {
		if a == "--name" && strings.HasPrefix(cmd.Args[i+1], "ownship-") {
			t.Fatal("a scratch container named ownship- would be destroyed by the reconcile GC")
		}
	}
	if _, err := scratchCmd(context.Background(), fakeEngineBin(t, "-v /:/host evil"), "ownship-w1", nil, "x"); err == nil {
		t.Fatal("an image name that isn't a reference must be refused")
	}
}

func TestEveryDumpableEngineHasARestoreTest(t *testing.T) {
	for name, e := range engineBackups {
		if e.dumpScript != "" && e.verifyScript == "" {
			t.Errorf("%s can be backed up but has no restore test", name)
		}
	}
}
