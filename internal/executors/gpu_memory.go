package executors

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type smiFunc func(ctx context.Context, args ...string) (string, error)

func runNvidiaSmi(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "nvidia-smi", args...).Output()
	return string(out), err
}

// gpuMemory fills memory, index and processes in place: nvidia-smi for NVIDIA, sysfs for AMD.
// Intel exposes no VRAM figure, so it stays 0, which Inference reads as unknown.
func gpuMemory(ctx context.Context, gpus []*agentv1.Gpu, root string, smi smiFunc) {
	var nvidia []*agentv1.Gpu
	for _, g := range gpus {
		switch g.GetKind() {
		case "nvidia":
			nvidia = append(nvidia, g)
		case "dri":
			n := strings.TrimPrefix(filepath.Base(strings.TrimPrefix(g.GetName(), "Render node ")), "renderD")
			idx, err := strconv.Atoi(n)
			if err != nil {
				continue
			}
			g.Index = uint32(max(idx-128, 0))
			dev := filepath.Join(root, "sys/class/drm", "renderD"+n, "device")
			g.MemoryTotalMb = sysfsMb(filepath.Join(dev, "mem_info_vram_total"))
			g.MemoryUsedMb = sysfsMb(filepath.Join(dev, "mem_info_vram_used"))
		}
	}
	if len(nvidia) > 0 {
		nvidiaMemory(ctx, nvidia, smi)
	}
}

func sysfsMb(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0
	}
	return n >> 20
}

func nvidiaMemory(ctx context.Context, gpus []*agentv1.Gpu, smi smiFunc) {
	out, err := smi(ctx, "--query-gpu=index,pci.bus_id,memory.total,memory.used", "--format=csv,noheader,nounits")
	if err != nil {
		return
	}
	byBus := map[string]*agentv1.Gpu{}
	for i, row := range csvRows(out, 4) {
		if i >= len(gpus) {
			break
		}
		g := gpus[i]
		g.Index = uint32(parseU(row[0]))
		g.MemoryTotalMb, g.MemoryUsedMb = parseU(row[2]), parseU(row[3])
		byBus[strings.ToLower(row[1])] = g
	}
	apps, err := smi(ctx, "--query-compute-apps=gpu_bus_id,pid,used_memory,process_name", "--format=csv,noheader,nounits")
	if err != nil {
		return
	}
	for _, row := range csvRows(apps, 4) {
		if g, ok := byBus[strings.ToLower(row[0])]; ok {
			g.Processes = append(g.Processes, &agentv1.GpuProcess{Pid: uint32(parseU(row[1])), MemoryMb: parseU(row[2]), Name: filepath.Base(row[3])})
		}
	}
}

func csvRows(out string, fields int) [][]string {
	var rows [][]string
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(line, ",")
		if len(parts) < fields {
			continue
		}
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		rows = append(rows, parts)
	}
	return rows
}

func parseU(s string) uint64 {
	n, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	return n
}
