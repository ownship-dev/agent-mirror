package inference

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/ownship/agent/internal/executors"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

type fakeOrch struct {
	mu      sync.Mutex
	runs    []executors.RunSpec
	destroy []string
	execs   []string
}

func (f *fakeOrch) Run(_ context.Context, s executors.RunSpec) (executors.Target, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, s)
	return executors.Target{URL: "http://10.0.0.9:" + itoa(s.Port)}, nil
}

func (f *fakeOrch) Destroy(_ context.Context, id string, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.destroy = append(f.destroy, id)
	return nil
}

func (f *fakeOrch) AppExecCmd(ctx context.Context, _ string, script string) (*exec.Cmd, error) {
	f.mu.Lock()
	f.execs = append(f.execs, script)
	f.mu.Unlock()
	return exec.CommandContext(ctx, "true"), nil
}

type fakeServices struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *fakeServices) Service(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.m[id]
	return u, ok
}
func (s *fakeServices) SetService(id, u string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id] = u
}
func (s *fakeServices) DropService(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
}

func gpus(free uint64) func(context.Context) []*agentv1.Gpu {
	return func(context.Context) []*agentv1.Gpu {
		return []*agentv1.Gpu{{Kind: "nvidia", Index: 0, Usable: true, MemoryTotalMb: 24000, MemoryUsedMb: 24000 - free}}
	}
}

func newTestRunner(t *testing.T, free uint64) (*Runner, *fakeOrch, *fakeServices) {
	o := &fakeOrch{}
	s := &fakeServices{m: map[string]string{}}
	r := NewRunner(o, s, gpus(free), t.TempDir())
	r.healthy = func(context.Context, string, string) bool { return true }
	return r, o, s
}

func vllmRun() *agentv1.ModelRun {
	return &agentv1.ModelRun{
		RequestId: "r1", WorkloadId: "11111111-1111-4111-8111-111111111111", Engine: "vllm",
		Image: Engines["vllm"].Image("nvidia"), ServedName: "qwen",
		Model:    &agentv1.ModelSource{Kind: "hf", Repo: "Qwen/Qwen2.5-7B-Instruct"},
		MemoryMb: 8000, Context: 8192,
		Adapters: []*agentv1.ModelAdapter{
			{Name: "a", Source: &agentv1.ModelSource{Kind: "hf", Repo: "org/a"}},
			{Name: "b", Source: &agentv1.ModelSource{Kind: "hf", Repo: "org/b"}},
		},
	}
}

func TestRunRefusesAnImageNotPinned(t *testing.T) {
	r, o, _ := newTestRunner(t, 20000)
	run := vllmRun()
	run.Image = "evil/vllm:latest"
	if err := r.Run(context.Background(), run); err == nil || !strings.Contains(err.Error(), "not an image this agent runs") {
		t.Fatalf("err = %v", err)
	}
	if len(o.runs) != 0 {
		t.Fatal("ran anyway")
	}
}

func TestRunRefusesWhatDoesNotFit(t *testing.T) {
	r, o, _ := newTestRunner(t, 6000)
	err := r.Run(context.Background(), vllmRun())
	if err == nil || !strings.Contains(err.Error(), "needs 8000 MB of GPU memory, 6000 MB free") {
		t.Fatalf("err = %v", err)
	}
	if len(o.runs) != 0 {
		t.Fatal("ran anyway")
	}
}

func TestVllmArgsCarryTheAdapters(t *testing.T) {
	r, o, s := newTestRunner(t, 20000)
	if err := r.Run(context.Background(), vllmRun()); err != nil {
		t.Fatal(err)
	}
	args := strings.Join(o.runs[0].Args, " ")
	for _, want := range []string{"--model Qwen/Qwen2.5-7B-Instruct", "--served-model-name qwen", "--max-model-len 8192", "--enable-lora", "--lora-modules a=org/a b=org/b", "--gpu-memory-utilization 0.33"} {
		if !strings.Contains(args, want) {
			t.Errorf("args %q lack %q", args, want)
		}
	}
	if !o.runs[0].Resources.GetGpu() {
		t.Error("no GPU passed")
	}
	if _, ok := s.Service(vllmRun().WorkloadId); !ok {
		t.Error("service not registered for the endpoint")
	}
	if st := r.States(); len(st) != 1 || st[0].GetState() != "ready" {
		t.Errorf("states = %v", st)
	}
}

func TestAdoptKeepsTheRunningContainer(t *testing.T) {
	r, o, s := newTestRunner(t, 20000)
	s.SetService("22222222-2222-4222-8222-222222222222", "http://10.0.0.5:11434")
	run := &agentv1.ModelRun{WorkloadId: "22222222-2222-4222-8222-222222222222", Engine: "ollama", Adopt: true, ServedName: "llama3-1-8b",
		Model: &agentv1.ModelSource{Kind: "ollama", Repo: "llama3.1:8b"}}
	if err := r.Run(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	if len(o.runs) != 0 {
		t.Fatal("adopting must not recreate the container")
	}
	if m, ok := r.Model(run.WorkloadId); !ok || m.EngineModel != "llama3.1:8b" || m.Served != "llama3-1-8b" {
		t.Errorf("an adopted Ollama must ask for its own tag: %+v", m)
	}
	if u, _, ok := r.Upstream(run.WorkloadId); !ok || u.String() != "http://10.0.0.5:11434" {
		t.Errorf("upstream = %v %v", u, ok)
	}
}

func TestStopDestroysAndForgets(t *testing.T) {
	r, o, s := newTestRunner(t, 20000)
	run := vllmRun()
	if err := r.Run(context.Background(), run); err != nil {
		t.Fatal(err)
	}
	if err := r.Stop(context.Background(), &agentv1.ModelStop{WorkloadId: run.WorkloadId}); err != nil {
		t.Fatal(err)
	}
	if len(o.destroy) != 1 {
		t.Fatal("not destroyed")
	}
	if _, ok := s.Service(run.WorkloadId); ok {
		t.Error("service kept")
	}
	if len(r.States()) != 0 {
		t.Error("state kept")
	}
}

func TestSafeURLRefusesWhatIsNotAllowed(t *testing.T) {
	for _, bad := range []string{"http://huggingface.co/x.gguf", "https://evil.example/x.gguf", "https://huggingface.co/a b", "https://huggingface.co/x';rm -rf /'"} {
		if _, err := safeURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := safeURL("https://huggingface.co/org/repo/resolve/main/model.Q4_K_M.gguf"); err != nil {
		t.Error(err)
	}
}

func TestFetchScriptChecksTheHash(t *testing.T) {
	s, err := fetchScript(&agentv1.ModelSource{Kind: "url", Url: "https://huggingface.co/o/r/resolve/main/a.safetensors", Sha256: strings.Repeat("a", 64)}, "/models/adapters/a")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"sha256sum", strings.Repeat("a", 64), "rm -f", "--proto =https"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q: %s", want, s)
		}
	}
	if _, err := fetchScript(&agentv1.ModelSource{Kind: "url", Url: "https://huggingface.co/x", Sha256: "zz"}, "/models/x"); err == nil {
		t.Error("a malformed hash was accepted")
	}
}

func TestLlamaCppRefusesAdaptersOutsideTheVolume(t *testing.T) {
	r, _, _ := newTestRunner(t, 20000)
	run := &agentv1.ModelRun{
		WorkloadId: "33333333-3333-4333-8333-333333333333", Engine: "llamacpp", Image: Engines["llamacpp"].Image("dri"),
		ServedName: "m", MemoryMb: 4000, Context: 4096,
		Model:    &agentv1.ModelSource{Kind: "hf", Repo: "org/m-GGUF", File: "m.Q4_K_M.gguf"},
		Adapters: []*agentv1.ModelAdapter{{Name: "../x", Source: &agentv1.ModelSource{Kind: "url", Url: "https://huggingface.co/o/r/resolve/main/a.gguf"}}},
	}
	if err := r.Run(context.Background(), run); err == nil || !strings.Contains(err.Error(), "adapter name") {
		t.Fatalf("err = %v", err)
	}
}

func TestLlamaCppArgs(t *testing.T) {
	run := &agentv1.ModelRun{ServedName: "m", Context: 4096, Model: &agentv1.ModelSource{Kind: "hf", Repo: "org/m-GGUF", File: "m.Q4_K_M.gguf"}}
	args := strings.Join(Engines["llamacpp"].Args(run, 0, map[string]string{"a": "/models/adapters/a.gguf"}), " ")
	for _, want := range []string{"-hfr org/m-GGUF", "-hff m.Q4_K_M.gguf", "-c 4096", "--alias m", "--lora /models/adapters/a.gguf", "--port 8080"} {
		if !strings.Contains(args, want) {
			t.Errorf("args %q lack %q", args, want)
		}
	}
}
