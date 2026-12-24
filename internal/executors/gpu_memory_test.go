package executors

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestGPUMemoryFromNvidiaSmi(t *testing.T) {
	smi := func(_ context.Context, args ...string) (string, error) {
		if strings.Contains(strings.Join(args, " "), "query-gpu") {
			return "0, 00000000:01:00.0, 24564, 1200\n1, 00000000:02:00.0, 8192, 8000\n", nil
		}
		return "00000000:02:00.0, 4242, 7000, python3\n", nil
	}
	gpus := []*agentv1.Gpu{{Kind: "nvidia"}, {Kind: "nvidia"}}
	gpuMemory(context.Background(), gpus, t.TempDir(), smi)
	if gpus[0].GetMemoryTotalMb() != 24564 || gpus[0].GetMemoryUsedMb() != 1200 || gpus[0].GetIndex() != 0 {
		t.Fatalf("gpu0 = %v", gpus[0])
	}
	if gpus[1].GetIndex() != 1 || len(gpus[1].GetProcesses()) != 1 || gpus[1].GetProcesses()[0].GetPid() != 4242 || gpus[1].GetProcesses()[0].GetMemoryMb() != 7000 {
		t.Fatalf("gpu1 = %v", gpus[1])
	}
	if len(gpus[0].GetProcesses()) != 0 {
		t.Fatal("a process landed on the wrong GPU")
	}
}

func TestGPUMemoryFromAmdSysfs(t *testing.T) {
	root := t.TempDir()
	dev := filepath.Join(root, "sys/class/drm/renderD129/device")
	if err := os.MkdirAll(dev, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dev, "mem_info_vram_total"), []byte("17163091968\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dev, "mem_info_vram_used"), []byte("1073741824\n"), 0o644)
	gpus := []*agentv1.Gpu{{Kind: "dri", Name: "Render node renderD129"}, {Kind: "dri", Name: "Render node renderD130"}}
	gpuMemory(context.Background(), gpus, root, func(context.Context, ...string) (string, error) { return "", os.ErrNotExist })
	if gpus[0].GetMemoryTotalMb() != 16368 || gpus[0].GetMemoryUsedMb() != 1024 || gpus[0].GetIndex() != 1 {
		t.Fatalf("amd = %v", gpus[0])
	}
	if gpus[1].GetMemoryTotalMb() != 0 {
		t.Fatal("Intel without sysfs memory must read as unknown")
	}
}
