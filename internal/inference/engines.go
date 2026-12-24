// Package inference runs models as workloads and puts an OpenAI-compatible router in front of them.
package inference

import (
	"fmt"
	"slices"
	"strconv"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// EngineSpec is one inference server. Images are pinned per GPU kind; anything else is refused.
type EngineSpec struct {
	images    map[string]string
	Port      uint32
	Health    string
	ModelsDir string
	args      func(run *agentv1.ModelRun, util float64, adapters map[string]string) []string
	env       func(modelsDir string) []*agentv1.EnvEntry
}

// Image is the pinned image for a GPU kind, or "" when the engine cannot use it.
func (e EngineSpec) Image(gpu string) string {
	if img, ok := e.images[gpu]; ok {
		return img
	}
	return e.images[""]
}

func (e EngineSpec) Args(run *agentv1.ModelRun, util float64, adapters map[string]string) []string {
	if e.args == nil {
		return nil
	}
	return e.args(run, util, adapters)
}

// AllowedImage reports whether img is one this agent runs for the engine.
func AllowedImage(engine, img string) bool {
	e, ok := Engines[engine]
	if !ok || img == "" {
		return false
	}
	for _, v := range e.images {
		if v == img {
			return true
		}
	}
	return false
}

func itoa(n uint32) string { return strconv.FormatUint(uint64(n), 10) }

func sortedNames(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

var Engines = map[string]EngineSpec{
	"vllm": {
		images:    map[string]string{"nvidia": "vllm/vllm-openai:v0.11.0"},
		Port:      8000,
		Health:    "/health",
		ModelsDir: "/models",
		args: func(run *agentv1.ModelRun, util float64, adapters map[string]string) []string {
			a := []string{"--model", run.GetModel().GetRepo(), "--served-model-name", run.GetServedName(),
				"--max-model-len", itoa(run.GetContext()), "--host", "0.0.0.0", "--port", "8000"}
			if util > 0 {
				a = append(a, "--gpu-memory-utilization", fmt.Sprintf("%.2f", util))
			}
			if len(adapters) > 0 {
				a = append(a, "--enable-lora", "--max-lora-rank", "64", "--lora-modules")
				for _, n := range sortedNames(adapters) {
					a = append(a, n+"="+adapters[n])
				}
			}
			return a
		},
		env: func(dir string) []*agentv1.EnvEntry {
			return []*agentv1.EnvEntry{{Key: "HF_HOME", Value: dir + "/hf"}}
		},
	},
	"llamacpp": {
		images: map[string]string{
			"nvidia": "ghcr.io/ggml-org/llama.cpp:server-cuda-b6700",
			"kfd":    "ghcr.io/ggml-org/llama.cpp:server-rocm-b6700",
			"dri":    "ghcr.io/ggml-org/llama.cpp:server-vulkan-b6700",
			"":       "ghcr.io/ggml-org/llama.cpp:server-b6700",
		},
		Port:      8080,
		Health:    "/health",
		ModelsDir: "/models",
		args: func(run *agentv1.ModelRun, _ float64, adapters map[string]string) []string {
			m := run.GetModel()
			var a []string
			if m.GetKind() == "url" {
				a = []string{"-mu", m.GetUrl()}
			} else {
				a = []string{"-hfr", m.GetRepo(), "-hff", m.GetFile()}
			}
			a = append(a, "-c", itoa(run.GetContext()), "--alias", run.GetServedName(), "-ngl", "999",
				"--host", "0.0.0.0", "--port", "8080", "--metrics")
			for _, n := range sortedNames(adapters) {
				a = append(a, "--lora", adapters[n])
			}
			return a
		},
		env: func(dir string) []*agentv1.EnvEntry {
			return []*agentv1.EnvEntry{{Key: "LLAMA_CACHE", Value: dir}}
		},
	},
	"ollama": {
		images: map[string]string{
			"kfd": "ollama/ollama:0.12.6-rocm",
			"":    "ollama/ollama:0.12.6",
		},
		Port:      11434,
		Health:    "/api/tags",
		ModelsDir: "/models",
		env: func(dir string) []*agentv1.EnvEntry {
			return []*agentv1.EnvEntry{{Key: "OLLAMA_MODELS", Value: dir}, {Key: "OLLAMA_HOST", Value: "0.0.0.0:11434"}}
		},
	},
	"comfyui": {
		images:    map[string]string{"nvidia": "yanwk/comfyui-boot:cu128-slim"},
		Port:      8188,
		Health:    "/system_stats",
		ModelsDir: "/root/ComfyUI/models",
	},
}
