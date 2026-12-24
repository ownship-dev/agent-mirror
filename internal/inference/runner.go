package inference

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ownship/agent/internal/executors"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Orch is the slice of the machine's orchestrator a model needs, so Docker and Proxmox both run it.
type Orch interface {
	Run(ctx context.Context, spec executors.RunSpec) (executors.Target, error)
	Destroy(ctx context.Context, workloadID string, keepVolumes bool) error
	AppExecCmd(ctx context.Context, workloadID, script string) (*exec.Cmd, error)
}

// Services is the Deployer's workload URL map, which endpoints read for their target.
type Services interface {
	Service(workloadID string) (string, bool)
	SetService(workloadID, url string)
	DropService(workloadID string)
}

// Model is what the router needs to forward to one running model.
type Model struct {
	URL      *url.URL
	Engine   string
	Served   string
	Adapters []string
	// EngineModel is the name the engine knows (an Ollama tag); Checkpoint is ComfyUI's file.
	EngineModel string
	Checkpoint  string
}

type modelRun struct {
	Engine   string   `json:"engine"`
	Served   string   `json:"served"`
	Adapters []string `json:"adapters,omitempty"`
	Upstream string   `json:"upstream,omitempty"`
	Ckpt     string   `json:"ckpt,omitempty"`
	State    string   `json:"state"`
	Error    string   `json:"error,omitempty"`
	Progress uint32   `json:"progress,omitempty"`
	OOM      bool     `json:"oom,omitempty"`
}

type Runner struct {
	orch    Orch
	svc     Services
	gpus    func(context.Context) []*agentv1.Gpu
	path    string
	healthy func(ctx context.Context, base, path string) bool
	wait    time.Duration

	mu    sync.Mutex
	runs  map[string]*modelRun
	locks map[string]*sync.Mutex
}

func NewRunner(orch Orch, svc Services, gpus func(context.Context) []*agentv1.Gpu, stateDir string) *Runner {
	r := &Runner{orch: orch, svc: svc, gpus: gpus, path: filepath.Join(stateDir, "inference-runs.json"),
		healthy: httpHealthy, wait: 2 * time.Hour, runs: map[string]*modelRun{}, locks: map[string]*sync.Mutex{}}
	if b, err := os.ReadFile(r.path); err == nil {
		_ = json.Unmarshal(b, &r.runs)
	}
	return r
}

func httpHealthy(ctx context.Context, base, p string) bool {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c, http.MethodGet, strings.TrimRight(base, "/")+p, nil)
	if err != nil {
		return false
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	_ = res.Body.Close()
	return res.StatusCode < 300
}

func (r *Runner) lock(id string) func() {
	r.mu.Lock()
	l, ok := r.locks[id]
	if !ok {
		l = &sync.Mutex{}
		r.locks[id] = l
	}
	r.mu.Unlock()
	l.Lock()
	return l.Unlock
}

func (r *Runner) set(id string, f func(m *modelRun)) {
	r.mu.Lock()
	m, ok := r.runs[id]
	if !ok {
		m = &modelRun{}
		r.runs[id] = m
	}
	f(m)
	r.saveLocked()
}

func (r *Runner) remove(id string) {
	r.mu.Lock()
	delete(r.runs, id)
	r.saveLocked()
}

// saveLocked writes the runs and releases r.mu.
func (r *Runner) saveLocked() {
	b, _ := json.Marshal(r.runs)
	r.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err == nil {
		tmp := r.path + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, r.path)
		}
	}
}

// Run starts the model, waits until it answers and records it; the caller reports the result.
func (r *Runner) Run(ctx context.Context, run *agentv1.ModelRun) (err error) {
	id := run.GetWorkloadId()
	if id == "" {
		return errors.New("a model run needs its workload id")
	}
	defer r.lock(id)()
	eng, ok := Engines[run.GetEngine()]
	if !ok {
		return fmt.Errorf("%q is not an engine this agent runs", run.GetEngine())
	}
	if err := validate(run); err != nil {
		return err
	}
	names := adapterNames(run)
	if run.GetAdopt() {
		u, ok := r.svc.Service(id)
		if !ok {
			return errors.New("the imported Ollama is not running on this machine")
		}
		if !r.healthy(ctx, u, eng.Health) {
			return errors.New("the imported Ollama does not answer")
		}
		r.set(id, func(m *modelRun) {
			*m = modelRun{Engine: run.GetEngine(), Served: run.GetServedName(), Upstream: upstreamName(run), State: "ready"}
		})
		return nil
	}
	if !AllowedImage(run.GetEngine(), run.GetImage()) {
		return fmt.Errorf("%s is not an image this agent runs for %s", run.GetImage(), run.GetEngine())
	}
	gpu := r.gpu(ctx, run.GetGpuIndex())
	r.mu.Lock()
	prev, running := r.runs[id]
	replacing := running && prev.State == "ready"
	r.mu.Unlock()
	if gpu != nil && gpu.GetMemoryTotalMb() > 0 && !replacing {
		free := gpu.GetMemoryTotalMb() - min(gpu.GetMemoryUsedMb(), gpu.GetMemoryTotalMb())
		if run.GetMemoryMb() > free {
			return fmt.Errorf("needs %d MB of GPU memory, %d MB free", run.GetMemoryMb(), free)
		}
	}
	defer func() {
		if err != nil {
			msg := err.Error()
			r.set(id, func(m *modelRun) {
				m.State, m.Error, m.OOM = "failed", msg, strings.Contains(strings.ToLower(msg), "out of memory")
			})
		}
	}()
	r.set(id, func(m *modelRun) {
		*m = modelRun{Engine: run.GetEngine(), Served: run.GetServedName(), Adapters: names, Upstream: upstreamName(run), Ckpt: checkpoint(run), State: "starting"}
	})

	adapters := map[string]string{}
	staged := map[string]string{}
	for _, a := range run.GetAdapters() {
		switch run.GetEngine() {
		case "vllm":
			adapters[a.GetName()] = a.GetSource().GetRepo()
		case "llamacpp":
			staged[a.GetName()] = eng.ModelsDir + "/adapters/" + a.GetName() + ".gguf"
		case "comfyui":
			staged[a.GetName()] = eng.ModelsDir + "/loras/" + a.GetName() + ".safetensors"
		}
	}
	spec := r.spec(run, eng, gpu, adapters)
	target, err := r.orch.Run(ctx, spec)
	if err != nil {
		return err
	}
	r.svc.SetService(id, target.URL)
	if err := r.waitHealthy(ctx, target.URL, eng.Health); err != nil {
		return err
	}
	if err := r.afterStart(ctx, run, eng, staged); err != nil {
		return err
	}
	// llama.cpp loads LoRA files only at start, so it restarts once they are on the volume.
	if run.GetEngine() == "llamacpp" && len(staged) > 0 {
		if target, err = r.orch.Run(ctx, r.spec(run, eng, gpu, staged)); err != nil {
			return err
		}
		r.svc.SetService(id, target.URL)
		if err := r.waitHealthy(ctx, target.URL, eng.Health); err != nil {
			return err
		}
	}
	r.set(id, func(m *modelRun) { m.State, m.Error, m.Progress = "ready", "", 100 })
	return nil
}

func (r *Runner) gpu(ctx context.Context, index uint32) *agentv1.Gpu {
	if r.gpus == nil {
		return nil
	}
	for _, g := range r.gpus(ctx) {
		if g.GetIndex() == index && g.GetKind() != "" {
			return g
		}
	}
	return nil
}

func (r *Runner) spec(run *agentv1.ModelRun, eng EngineSpec, gpu *agentv1.Gpu, adapters map[string]string) executors.RunSpec {
	util := 0.0
	if gpu != nil && gpu.GetMemoryTotalMb() > 0 && run.GetMemoryMb() > 0 {
		util = min(float64(run.GetMemoryMb())/float64(gpu.GetMemoryTotalMb()), 0.95)
	}
	var env []*agentv1.EnvEntry
	if eng.env != nil {
		env = eng.env(eng.ModelsDir)
	}
	if t := run.GetHfToken(); t != "" {
		env = append(env, &agentv1.EnvEntry{Key: "HF_TOKEN", Value: t, Secret: true})
	}
	sizeGb := uint32(max(20, run.GetMemoryMb()/1024*2+10))
	return executors.RunSpec{
		WorkloadID: run.GetWorkloadId(),
		Image:      run.GetImage(),
		Resources:  &agentv1.Resources{Gpu: gpu != nil},
		Port:       eng.Port,
		Env:        env,
		Volumes:    []*agentv1.VolumeMount{{Name: "models", MountPath: eng.ModelsDir, SizeGb: sizeGb}},
		Args:       eng.Args(run, util, adapters),
		AllowRoot:  true,
		Hostname:   "model-" + strings.SplitN(run.GetWorkloadId(), "-", 2)[0],
		LogLine:    func(agentv1.LogStream, string) {},
	}
}

func (r *Runner) waitHealthy(ctx context.Context, base, p string) error {
	deadline := time.Now().Add(r.wait)
	for {
		if r.healthy(ctx, base, p) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("the model server did not come up in time")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
}

// afterStart fetches what the engine does not download itself: Ollama tags, ComfyUI files, LoRA files.
func (r *Runner) afterStart(ctx context.Context, run *agentv1.ModelRun, eng EngineSpec, staged map[string]string) error {
	id := run.GetWorkloadId()
	var scripts []string
	switch run.GetEngine() {
	case "ollama":
		scripts = append(scripts, "ollama pull "+shq(run.GetModel().GetRepo()))
	case "comfyui":
		s, err := fetchScript(run.GetModel(), eng.ModelsDir+"/checkpoints/"+checkpoint(run))
		if err != nil {
			return err
		}
		scripts = append(scripts, s)
	}
	for _, a := range run.GetAdapters() {
		if dest, ok := staged[a.GetName()]; ok {
			s, err := fetchScript(a.GetSource(), dest)
			if err != nil {
				return fmt.Errorf("adapter %s: %w", a.GetName(), err)
			}
			scripts = append(scripts, s)
		}
	}
	if len(scripts) == 0 {
		return nil
	}
	r.set(id, func(m *modelRun) { m.State = "downloading" })
	for _, s := range scripts {
		cmd, err := r.orch.AppExecCmd(ctx, id, s)
		if err != nil {
			return err
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("download failed: %s", lastLine(string(out), err))
		}
	}
	r.set(id, func(m *modelRun) { m.State = "starting" })
	return nil
}

func upstreamName(run *agentv1.ModelRun) string {
	if run.GetEngine() == "ollama" {
		return run.GetModel().GetRepo()
	}
	return run.GetServedName()
}

func checkpoint(run *agentv1.ModelRun) string {
	if run.GetEngine() != "comfyui" {
		return ""
	}
	if f := run.GetModel().GetFile(); f != "" {
		return path.Base(f)
	}
	if u, err := sourceURL(run.GetModel()); err == nil {
		return path.Base(u.Path)
	}
	return ""
}

func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	return err.Error()
}

func validate(run *agentv1.ModelRun) error {
	served := run.GetServedName()
	if served == "" || len(served) > 200 || strings.ContainsAny(served, " \t\r\n") {
		return errors.New("bad served model name")
	}
	m := run.GetModel()
	switch run.GetEngine() {
	case "vllm":
		if m.GetKind() != "hf" || !validRepo(m.GetRepo()) {
			return errors.New("vLLM loads models from a Hugging Face repo")
		}
	case "llamacpp":
		if m.GetKind() == "url" {
			if _, err := safeURL(m.GetUrl()); err != nil {
				return err
			}
		} else if m.GetKind() != "hf" || !validRepo(m.GetRepo()) || !validFile(m.GetFile()) {
			return errors.New("llama.cpp needs a GGUF file in a Hugging Face repo, or its URL")
		}
	case "ollama":
		if !run.GetAdopt() && !ollamaTag.MatchString(m.GetRepo()) {
			return errors.New("not an Ollama model tag")
		}
		if len(run.GetAdapters()) > 0 {
			return errors.New("Ollama takes no adapters")
		}
	case "comfyui":
		if _, err := sourceURL(m); err != nil {
			return err
		}
	}
	for _, a := range run.GetAdapters() {
		if !validName(a.GetName()) {
			return fmt.Errorf("bad adapter name %q", a.GetName())
		}
		if run.GetEngine() == "vllm" {
			if a.GetSource().GetKind() != "hf" || !validRepo(a.GetSource().GetRepo()) {
				return fmt.Errorf("adapter %s: vLLM loads adapters from Hugging Face repos", a.GetName())
			}
		} else if _, err := sourceURL(a.GetSource()); err != nil {
			return fmt.Errorf("adapter %s: %w", a.GetName(), err)
		}
	}
	return nil
}

func adapterNames(run *agentv1.ModelRun) []string {
	var out []string
	for _, a := range run.GetAdapters() {
		out = append(out, a.GetName())
	}
	slices.Sort(out)
	return out
}

func (r *Runner) Stop(ctx context.Context, stop *agentv1.ModelStop) error {
	id := stop.GetWorkloadId()
	if id == "" {
		return errors.New("a model stop needs its workload id")
	}
	defer r.lock(id)()
	if err := r.orch.Destroy(ctx, id, stop.GetKeepFiles()); err != nil {
		return err
	}
	r.svc.DropService(id)
	r.remove(id)
	return nil
}

// States is every model this agent runs, for the minute report.
func (r *Runner) States() []*agentv1.ModelState {
	r.mu.Lock()
	defer r.mu.Unlock()
	ids := make([]string, 0, len(r.runs))
	for id := range r.runs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]*agentv1.ModelState, 0, len(ids))
	for _, id := range ids {
		m := r.runs[id]
		out = append(out, &agentv1.ModelState{WorkloadId: id, State: m.State, ProgressPercent: m.Progress, Error: m.Error, OutOfMemory: m.OOM})
	}
	return out
}

// Model is the running model behind a workload, for the router.
func (r *Runner) Model(workloadID string) (Model, bool) {
	r.mu.Lock()
	m, ok := r.runs[workloadID]
	var cp modelRun
	if ok {
		cp = *m
	}
	r.mu.Unlock()
	if !ok || cp.State != "ready" {
		return Model{}, false
	}
	raw, ok := r.svc.Service(workloadID)
	if !ok {
		return Model{}, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Model{}, false
	}
	return Model{URL: u, Engine: cp.Engine, Served: cp.Served, Adapters: cp.Adapters, EngineModel: cp.Upstream, Checkpoint: cp.Ckpt}, true
}

func (r *Runner) Upstream(workloadID string) (*url.URL, string, bool) {
	m, ok := r.Model(workloadID)
	return m.URL, m.Engine, ok
}
