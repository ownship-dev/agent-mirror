package executors

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ownship/agent/internal/access"
	"github.com/ownship/agent/internal/backup"
	"github.com/ownship/agent/internal/balancer"
	"github.com/ownship/agent/internal/cloudflare"
	"github.com/ownship/agent/internal/endpoint"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"github.com/ownship/agent/internal/lanproxy"
	"github.com/ownship/agent/internal/registry"
	"github.com/ownship/agent/internal/telemetry"
	"github.com/ownship/agent/internal/tsingress"
)

// Deployer builds the repo and hands the image to an Orchestrator to run.
type Deployer struct {
	accessReports *access.Reporter
	orch          Orchestrator
	cf            *cloudflare.Router
	rtl           *RuntimeLogs
	services      *serviceState
	workspacesDir string
	waker         *Waker
	appmon        *AppMonitor
	backups       *backup.Manager
	// Private ingress; nil disables it.
	lan *lanproxy.Proxy
	ts  *tsingress.Ingress
	// Where a relayed backup buddy's S3 calls go; empty disables relayed targets.
	controlPlaneURL string
	// Spreads a project's traffic over its replicas.
	bal *balancer.Manager
	// Every route to a workload goes through here.
	endpoints *endpoint.Manager
}

func (d *Deployer) SetControlPlaneURL(u string) {
	d.controlPlaneURL = u
}

// ServiceURL is the workload's address as of its last deploy.
func (d *Deployer) ServiceURL(workloadID string) (string, bool) {
	return d.services.get(workloadID)
}

func NewDeployer(orch Orchestrator, rtl *RuntimeLogs, waker *Waker, lan *lanproxy.Proxy, ts *tsingress.Ingress, workspacesDir, serviceStatePath string) *Deployer {
	d := &Deployer{
		orch:          orch,
		cf:            cloudflare.NewRouter(),
		rtl:           rtl,
		services:      loadServiceState(serviceStatePath),
		workspacesDir: workspacesDir,
		waker:         waker,
		lan:           lan,
		ts:            ts,
		appmon:        NewAppMonitor(filepath.Join(filepath.Dir(serviceStatePath), "appmon.json")),
	}
	d.bal = balancer.New(filepath.Join(filepath.Dir(serviceStatePath), "balancers.json"), hostReachableIP(), d.services.get)
	d.endpoints = newEndpoints(d.cf, lan, ts, waker, d.bal, endpoint.OpenStore(filepath.Join(filepath.Dir(serviceStatePath), "endpoints.json")))
	d.accessReports = access.NewReporter()
	d.endpoints.SetGuards(access.OpenGuards(filepath.Join(filepath.Dir(serviceStatePath), "access-guards.json"),
		os.Getenv("OWNSHIP_ACCESS_BIND"), os.Getenv("OWNSHIP_ACCESS_TRUSTED_PROXY"), d.accessReports))
	waker.SetOnWake(d.appmon.Resume)
	if gs, ok := orch.(interface {
		GuestStopped(ctx context.Context, workloadID string) bool
	}); ok {
		d.appmon.SetGuestStopped(gs.GuestStopped)
	}
	return d
}

// GPUs reports this machine's GPUs. On Proxmox the NVIDIA runtime that matters is inside
// each LXC, so it's reported as needing setup there.
func (d *Deployer) GPUs(ctx context.Context) []*agentv1.Gpu {
	g := detectGPUs(ctx, "/")
	if !g.any() {
		return nil
	}
	node, _ := os.Hostname()
	if d.orch.HostBuilds() {
		out := gpuInventory(g, node, NewDockerEngine().HasNvidia(ctx))
		gpuMemory(ctx, out, "/", runNvidiaSmi)
		return out
	}
	out := gpuInventory(g, node, false)
	gpuMemory(ctx, out, "/", runNvidiaSmi)
	version := d.PveVersion(ctx)
	for _, gpu := range out {
		switch {
		case !supportsGPUPassthrough(version):
			gpu.Usable = false
			gpu.Hint = gpuPassthroughRefusal(version).Error()
		case gpu.Kind == "nvidia":
			gpu.Hint = "each LXC needs nvidia-container-toolkit and driver libraries matching the host"
		}
	}
	return out
}

// Service, SetService and DropService let Inference register a model's URL for its endpoint.
func (d *Deployer) Service(workloadID string) (string, bool) { return d.services.get(workloadID) }
func (d *Deployer) SetService(workloadID, url string)        { d.services.set(workloadID, url) }
func (d *Deployer) DropService(workloadID string)            { d.services.remove(workloadID) }

// SetInference lets model endpoints put the Inference router in front of their engine.
func (d *Deployer) SetInference(i endpoint.Inference) { d.endpoints.SetInference(i) }

// SetEdge lets endpoints be reached through Ownship's own edge.
func (d *Deployer) SetEdge(e endpoint.Edge) { d.endpoints.SetEdge(e) }

// Orchestrator is the machine's orchestrator, for apps that run workloads of their own.
func (d *Deployer) Orchestrator() Orchestrator { return d.orch }

// PveVersion is "" on a Docker host.
func (d *Deployer) PveVersion(ctx context.Context) string {
	if cd, ok := d.orch.(ClusterDiscovery); ok {
		return cd.PveVersion(ctx)
	}
	return ""
}

type engineReporter interface {
	Engines(ctx context.Context) []*agentv1.EngineInfo
}

func (d *Deployer) Engines(ctx context.Context) []*agentv1.EngineInfo {
	if r, ok := d.orch.(engineReporter); ok {
		return r.Engines(ctx)
	}
	return nil
}

// LanCAPEM is "" when LAN ingress is unavailable.
func (d *Deployer) LanCAPEM() string {
	if d.lan == nil {
		return ""
	}
	return d.lan.CAPEM()
}

// workloadID gives previews and managed services their own container or LXC.
func workloadID(projectID, previewID, serviceID string) string {
	if serviceID != "" {
		return serviceID
	}
	if previewID != "" {
		return previewID
	}
	return projectID
}

func (d *Deployer) Deploy(ctx context.Context, cmd *agentv1.Deploy, emit Emit) error {
	id := cmd.GetDeploymentId()
	wl := workloadID(cmd.GetProjectId(), cmd.GetPreviewId(), cmd.GetServiceId())
	replica := cmd.GetReplicaId()
	if replica != "" {
		wl = replica
	}
	var seq atomic.Uint64
	logLine := func(stream agentv1.LogStream, text string) {
		_ = emit(logChunk(id, seq.Add(1), stream, text))
	}
	// Refuse before a host build, which would only be thrown away.
	if normalizeGuestKind(cmd.GetGuestKind()) == GuestVM && d.orch.HostBuilds() {
		return errVMNeedsProxmox
	}

	if err := d.prepareGuest(ctx, cmd, wl, logLine, emit); err != nil {
		return err
	}

	if err := d.authenticateRegistry(ctx, cmd, logLine); err != nil {
		return err
	}
	if auth := cmd.GetRegistryAuth(); auth != nil && d.orch.HostBuilds() {
		defer dockerLogoutHost(ctx, d.hostEngine(cmd), auth.GetHost())
	}
	var image, composeDir string
	repoBuild := true
	if cmd.GetCompose() != nil {
		// The checkout must outlive Run, since compose builds from it. Proxmox clones inside the LXC.
		if d.orch.HostBuilds() && cmd.GetRepo().GetCloneUrl() != "" {
			dir, cleanup, err := d.checkout(ctx, cmd, wl, logLine, emit)
			if err != nil {
				return err
			}
			defer cleanup()
			composeDir = dir
		}
	} else {
		var err error
		image, repoBuild, err = d.resolveImage(ctx, cmd, wl, id, logLine, emit)
		if err != nil {
			return err
		}
	}

	if err := emitLifecycle(emit, id, agentv1.Phase_PHASE_STARTING, "starting workload"); err != nil {
		return err
	}
	d.rtl.Stop(wl)
	// The old workload is replaced from here; Register below starts a fresh watch. A failed build
	// before this point leaves the running app monitored.
	d.appmon.Pause(wl)

	env := d.resolveLinks(ctx, cmd, wl, logLine)
	spec := d.buildRunSpec(cmd, wl, image, env, repoBuild, logLine)
	if c := cmd.GetCompose(); c != nil {
		spec.Compose = &ComposeRun{Path: c.GetPath(), Inline: c.GetInline(), PrimaryService: c.GetPrimaryService(), HostDir: composeDir}
	}
	var target Target
	err := traced(ctx, "deploy.run", func(c context.Context) error {
		var runErr error
		target, runErr = d.orch.Run(c, spec)
		return runErr
	})
	if err != nil {
		// Run has already torn down the old workload, so a failure here is rollback-eligible.
		var coded *CodedError
		if errors.As(err, &coded) {
			return err
		}
		return &CodedError{Code: CodeRunFailed, Err: err}
	}
	// Remembered so a later RouteUpdate can find it.
	d.services.set(wl, target.URL)

	if err := d.restoreVolumes(ctx, cmd, wl, logLine); err != nil {
		d.abortEngineSwitch(ctx, wl, logLine)
		return err
	}
	// Hooks run once per deploy, on the primary; a replica only has to come up healthy.
	if replica == "" {
		if err := d.runPreDeployHook(ctx, cmd, wl, id, logLine, emit); err != nil {
			d.abortEngineSwitch(ctx, wl, logLine)
			return err
		}
	}
	if err := d.runHealthGate(ctx, cmd, wl, id, target, logLine, emit); err != nil {
		d.abortEngineSwitch(ctx, wl, logLine)
		return err
	}
	d.finalizeEngineSwitch(ctx, wl, logLine)
	if replica != "" {
		return d.replicaDeployed(cmd, wl, image, target, emit)
	}

	url, lanCA, err := d.configureRouting(ctx, cmd, wl, id, target, logLine, emit)
	if err != nil {
		return err
	}

	d.runPostDeployHook(ctx, cmd, wl, id, logLine, emit)
	if cmd.GetServiceId() == "" && cmd.GetPreviewId() == "" {
		d.appmon.Register(wl, target.URL, cmd.GetHealth())
	}

	if err := emitLifecycle(emit, id, agentv1.Phase_PHASE_LIVE, "workload running"); err != nil {
		return err
	}
	d.rtl.Start(wl)

	return emit(&agentv1.Event{
		Payload: &agentv1.Event_Deployed{
			Deployed: &agentv1.Deployed{
				DeploymentId: id,
				Url:          url,
				ServiceId:    cmd.GetServiceId(),
				LanCaPem:     lanCA,
				Actual: &agentv1.ActualState{
					ContainerId: target.ContainerID,
					LxcId:       target.LxcID,
					Ip:          hostFromURL(target.URL),
					ImageDigest: image,
				},
				GuestKind: target.GuestKind,
			},
		},
	})
}

// replicaDeployed joins a healthy replica to its project's balancer here and tells the control
// plane where that balancer listens, so the primary machine can forward to it.
func (d *Deployer) replicaDeployed(cmd *agentv1.Deploy, wl, image string, target Target, emit Emit) error {
	balancerURL, err := d.bal.AddLocal(cmd.GetProjectId(), wl, false)
	if err != nil {
		return &CodedError{Code: CodeRunFailed, Err: fmt.Errorf("balancer: %w", err)}
	}
	return emit(&agentv1.Event{
		Payload: &agentv1.Event_Deployed{
			Deployed: &agentv1.Deployed{
				ReplicaId:   wl,
				BalancerUrl: balancerURL,
				Actual: &agentv1.ActualState{
					ContainerId: target.ContainerID,
					LxcId:       target.LxcID,
					Ip:          hostFromURL(target.URL),
					ImageDigest: image,
				},
				GuestKind: target.GuestKind,
			},
		},
	})
}

// BalancerUpdate replaces a project's pool here and, under a Cloudflare Load Balancer, routes the
// project's hostnames through this machine's own tunnel to it.
func (d *Deployer) BalancerUpdate(ctx context.Context, cmd *agentv1.BalancerUpdate, emit Emit) error {
	if cmd.GetRemove() {
		d.bal.Remove(cmd.GetProjectId())
		return nil
	}
	cfg := balancer.Config{
		ProjectID:  cmd.GetProjectId(),
		Strategy:   cmd.GetStrategy(),
		Mode:       cmd.GetMode(),
		Locals:     cmd.GetLocalWorkloads(),
		PoolKey:    cmd.GetPoolKey(),
		HealthPath: cmd.GetHealthPath(),
		Ingress:    cmd.GetIngress(),
	}
	for _, p := range cmd.GetPeers() {
		cfg.Peers = append(cfg.Peers, balancer.Peer{URL: p.GetUrl(), Weight: int(p.GetWeight())})
	}
	url, err := d.bal.Apply(cfg)
	if err != nil {
		return err
	}
	cf := cmd.GetCloudflare()
	hostnames := endpoint.RoutableHostnames(cf)
	if len(hostnames) == 0 || cf.GetApiToken() == "" {
		return nil
	}
	targets := make([]cloudflare.Target, 0, len(hostnames))
	for _, h := range hostnames {
		targets = append(targets, endpoint.TargetFor(cf, h))
	}
	return d.cf.RouteAll(ctx, targets, url)
}

// engineSwitcher finalizes an engine switch after the health gate, or aborts it on failure.
type engineSwitcher interface {
	FinalizeSwitch(ctx context.Context, workloadID string) error
	AbortSwitch(ctx context.Context, workloadID string) error
}

// abortEngineSwitch restores the old engine's copy; the auto-rollback then retries the move.
func (d *Deployer) abortEngineSwitch(ctx context.Context, wl string, logLine LogFunc) {
	if s, ok := d.orch.(engineSwitcher); ok {
		if err := s.AbortSwitch(ctx, wl); err != nil {
			logLine(agentv1.LogStream_LOG_STREAM_SYSTEM_WARN, "could not restore the previous engine's copy: "+err.Error())
		}
	}
}

// finalizeEngineSwitch runs only after the health gate; a cleanup failure is only logged.
func (d *Deployer) finalizeEngineSwitch(ctx context.Context, wl string, logLine LogFunc) {
	if s, ok := d.orch.(engineSwitcher); ok {
		if err := s.FinalizeSwitch(ctx, wl); err != nil {
			logLine(agentv1.LogStream_LOG_STREAM_SYSTEM_WARN, "could not remove the previous engine's copy: "+err.Error())
		}
	}
}

type engineResolver interface {
	EngineFor(k EngineKind) (*Engine, bool)
}

// hostEngine is the engine for host builds and registry logins. Run refuses one the host
// lacks, so the Docker fallback never runs a workload.
func (d *Deployer) hostEngine(cmd *agentv1.Deploy) *Engine {
	if r, ok := d.orch.(engineResolver); ok {
		if e, ok := r.EngineFor(cmd.GetContainerEngine()); ok {
			return e
		}
	}
	return NewDockerEngine()
}

// authenticateRegistry logs in up front, so both private base images and the app image pull.
func (d *Deployer) authenticateRegistry(ctx context.Context, cmd *agentv1.Deploy, logLine LogFunc) error {
	auth := cmd.GetRegistryAuth()
	if auth == nil || !d.orch.HostBuilds() {
		return nil
	}
	if err := dockerLoginHost(ctx, d.hostEngine(cmd), auth); err != nil {
		return err
	}
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM_OK, "authenticated to registry "+auth.GetHost())
	return nil
}

// resolveImage picks the image to run, building it on host-building orchestrators. Each build
// gets its own tag so rollbacks can re-run it.
func (d *Deployer) resolveImage(ctx context.Context, cmd *agentv1.Deploy, wl, id string, logLine LogFunc, emit Emit) (string, bool, error) {
	image := cmd.GetImageRef()
	repoBuild := image == ""
	if !repoBuild {
		logLine(agentv1.LogStream_LOG_STREAM_SYSTEM, "using image "+image)
		return image, repoBuild, nil
	}
	image = fmt.Sprintf("ownship/%s:%s", wl, shortID(id))
	if d.orch.HostBuilds() {
		if err := d.build(ctx, cmd, wl, image, logLine, emit); err != nil {
			return "", repoBuild, err
		}
	}
	return image, repoBuild, nil
}

// guestPreparer readies what a first deploy's guest boots from before the deploy reports
// Starting, so a long image download or template import shows as its own phase.
type guestPreparer interface {
	PrepareGuest(ctx context.Context, spec RunSpec, announce func() error) error
}

func (d *Deployer) prepareGuest(ctx context.Context, cmd *agentv1.Deploy, wl string, logLine LogFunc, emit Emit) error {
	p, ok := d.orch.(guestPreparer)
	if !ok {
		return nil
	}
	spec := d.buildRunSpec(cmd, wl, "", nil, false, logLine)
	return traced(ctx, "deploy.prepare", func(c context.Context) error {
		return p.PrepareGuest(c, spec, func() error {
			return emitLifecycle(emit, cmd.GetDeploymentId(), agentv1.Phase_PHASE_PROVISIONING, "preparing the VM template")
		})
	})
}

// resolveLinks injects each private link's address as env. A target not yet deployed is
// skipped and resolves on the next deploy.
func (d *Deployer) resolveLinks(ctx context.Context, cmd *agentv1.Deploy, wl string, logLine LogFunc) []*agentv1.EnvEntry {
	env := cmd.GetEnv()
	for _, link := range cmd.GetLinks() {
		addr, err := d.linkAddr(ctx, wl, cmd.GetContainerEngine(), link)
		if err != nil {
			logLine(agentv1.LogStream_LOG_STREAM_SYSTEM_WARN, "link "+link.GetEnvKey()+" skipped: "+err.Error())
			continue
		}
		env = append(env, &agentv1.EnvEntry{Key: link.GetEnvKey(), Value: addr})
	}
	return env
}

// linkAddr takes the private network for a target on another machine.
func (d *Deployer) linkAddr(ctx context.Context, wl string, engine EngineKind, link *agentv1.ProjectLink) (string, error) {
	if imp := link.GetRemote(); imp != nil {
		rl, ok := d.orch.(RemoteLinker)
		if !ok {
			return "", fmt.Errorf("this machine can't reach other machines")
		}
		return rl.RemoteLinkAddr(ctx, wl, engine, imp)
	}
	return d.orch.LinkAddr(ctx, wl, link.GetTargetWorkloadId(), engine, link.GetTargetPort())
}

func (d *Deployer) buildRunSpec(cmd *agentv1.Deploy, wl, image string, env []*agentv1.EnvEntry, repoBuild bool, logLine LogFunc) RunSpec {
	spec := RunSpec{
		WorkloadID:   wl,
		Image:        image,
		Resources:    cmd.GetResources(),
		Port:         cmd.GetRuntime().GetPort(),
		Env:          env,
		Volumes:      cmd.GetVolumes(),
		Args:         cmd.GetArgs(),
		TargetNode:   cmd.GetTargetNode(),
		LogLine:      logLine,
		BaseTemplate: cmd.GetBaseTemplate(),
		TemplateVmid: cmd.GetTemplateVmid(),
		BaseOS:       cmd.GetBaseOs(),
		RegistryAuth: cmd.GetRegistryAuth(),
		// Registry images re-pull so a moved tag lands; local build tags exist only here.
		PullImage:        !repoBuild && !strings.HasPrefix(image, "ownship/"),
		Hostname:         cmd.GetRuntime().GetHostname(),
		Network:          cmd.GetNetwork(),
		AllowRoot:        cmd.GetAllowRoot(),
		IsManagedService: cmd.GetServiceId() != "",
		LxcPassword:      cmd.GetLxcPassword(),
		Engine:           normalizeKind(cmd.GetContainerEngine()),
		GuestKind:        normalizeGuestKind(cmd.GetGuestKind()),
		VmImage:          cmd.GetVmImage(),
		VmImageSource:    cmd.GetVmImageSource(),
		RhelSubscription: cmd.GetRhelSubscription(),
	}
	// On Proxmox, Run clones and builds inside the LXC.
	if repoBuild && !d.orch.HostBuilds() {
		spec.Repo = cmd.GetRepo()
		spec.Build = cmd.GetBuild()
		spec.Cache = cmd.GetCache().GetEnabled()
	}
	return spec
}

// restoreVolumes restores migrated volume data before the health gate.
func (d *Deployer) restoreVolumes(ctx context.Context, cmd *agentv1.Deploy, wl string, logLine LogFunc) error {
	if len(cmd.GetRestore()) == 0 {
		return nil
	}
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM, "restoring volume data from backups")
	if err := d.orch.Stop(ctx, wl); err != nil {
		return fmt.Errorf("stop for restore: %w", err)
	}
	if err := d.restoreVolumesFromHints(ctx, wl, cmd.GetRestore(), logLine); err != nil {
		return err
	}
	if err := d.orch.Start(ctx, wl); err != nil {
		return fmt.Errorf("start after restore: %w", err)
	}
	return nil
}

// runPreDeployHook runs before the health gate; a failure aborts the deploy, so auto-rollback
// applies and no traffic reaches it.
func (d *Deployer) runPreDeployHook(ctx context.Context, cmd *agentv1.Deploy, wl, id string, logLine LogFunc, emit Emit) error {
	hook := cmd.GetHooks().GetPreDeploy()
	if hook == "" {
		return nil
	}
	if err := emitLifecycle(emit, id, agentv1.Phase_PHASE_PRE_DEPLOY_HOOK, "running pre-deploy hook"); err != nil {
		return err
	}
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM, "pre-deploy hook: "+hook)
	if err := d.runHook(ctx, wl, hook, cmd.GetHooks().GetTimeoutSeconds(), logLine); err != nil {
		d.stopWorkload(wl, logLine, "pre-deploy hook failed — stopped workload")
		return &CodedError{Code: CodePreDeployHookFailed, Err: fmt.Errorf("pre-deploy hook: %w", err)}
	}
	return nil
}

// runHealthGate blocks routing until the app answers; an unhealthy workload is stopped.
func (d *Deployer) runHealthGate(ctx context.Context, cmd *agentv1.Deploy, wl, id string, target Target, logLine LogFunc, emit Emit) error {
	hc := cmd.GetHealth()
	if !hc.GetEnabled() {
		return nil
	}
	if err := emitLifecycle(emit, id, agentv1.Phase_PHASE_HEALTHCHECK, "waiting for health check"); err != nil {
		return err
	}
	if err := traced(ctx, "deploy.healthcheck", func(c context.Context) error {
		return waitHealthy(c, target.URL, hc, logLine)
	}); err != nil {
		d.stopWorkload(wl, logLine, "stopped unhealthy workload")
		return err
	}
	return nil
}

// configureRouting applies the deploy's endpoint after the health gate; the waker keeps the route stable.
func (d *Deployer) configureRouting(ctx context.Context, cmd *agentv1.Deploy, wl, id string, target Target, logLine LogFunc, emit Emit) (string, string, error) {
	phase := func(msg string) error { return emitLifecycle(emit, id, agentv1.Phase_PHASE_ROUTING, msg) }
	var res endpoint.Result
	err := traced(ctx, "deploy.routing", func(c context.Context) error {
		var err error
		res, err = d.endpoints.Apply(c, wl, endpoint.FromDeploy(cmd), target.URL, cmd.GetHealth(), endpoint.Log(logLine), phase)
		return err
	})
	if err != nil {
		return "", "", err
	}
	return res.URL, res.LanCA, nil
}

// runPostDeployHook runs after routing; a failure only warns, as the deploy is already live.
func (d *Deployer) runPostDeployHook(ctx context.Context, cmd *agentv1.Deploy, wl, id string, logLine LogFunc, emit Emit) {
	hook := cmd.GetHooks().GetPostDeploy()
	if hook == "" {
		return
	}
	_ = emitLifecycle(emit, id, agentv1.Phase_PHASE_POST_DEPLOY_HOOK, "running post-deploy hook")
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM, "post-deploy hook: "+hook)
	if err := d.runHook(ctx, wl, hook, cmd.GetHooks().GetTimeoutSeconds(), logLine); err != nil {
		logLine(agentv1.LogStream_LOG_STREAM_SYSTEM_WARN, "post-deploy hook failed (deploy stays live): "+err.Error())
	}
}

// stopWorkload uses a fresh context, since the deploy's may already be done.
func (d *Deployer) stopWorkload(wl string, logLine LogFunc, note string) {
	stopCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = d.orch.Stop(stopCtx, wl)
	logLine(agentv1.LogStream_LOG_STREAM_SYSTEM, note)
}

// hostFromURL uses SplitHostPort, which handles IPv6 literals.
func hostFromURL(raw string) string {
	s := strings.TrimPrefix(raw, "http://")
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		return strings.Trim(s, "[]") // no port at all
	}
	return host
}

// RouteUpdate changes custom domains on a running workload without a redeploy.
func (d *Deployer) RouteUpdate(ctx context.Context, cmd *agentv1.RouteUpdate, emit Emit) error {
	if lan := cmd.GetLan(); lan != nil {
		return d.lanRouteUpdate(cmd, lan)
	}
	cf := cmd.GetCloudflare()
	for _, h := range cmd.GetRemove() {
		if err := d.cf.Unroute(ctx, endpoint.TargetFor(cf, h)); err != nil {
			return fmt.Errorf("unroute %s: %w", h, err)
		}
	}
	if len(cmd.GetAdd()) == 0 {
		return nil
	}
	service, err := d.routeService(cmd.GetProjectId())
	if err != nil {
		return err
	}
	for _, h := range cmd.GetAdd() {
		if err := d.cf.Route(ctx, endpoint.TargetFor(cf, h), service); err != nil {
			return fmt.Errorf("route %s: %w", h, err)
		}
	}
	return nil
}

// routeService is where a project's routes point: the front its endpoint last routed through
// (guard, waker, balancer), else its balancer or the app. A protected one never gets the app itself.
func (d *Deployer) routeService(projectID string) (string, error) {
	if d.endpoints != nil {
		target, known, guarded := d.endpoints.RouteTarget(projectID)
		if known {
			return target, nil
		}
		if guarded {
			return "", fmt.Errorf("project %s is protected by Access; the domain attaches on its next deploy", projectID)
		}
	}
	if u := d.bal.URL(projectID); u != "" {
		return u, nil
	}
	if u, ok := d.services.get(projectID); ok {
		return u, nil
	}
	return "", fmt.Errorf("project %s is not running; the domain attaches on its next deploy", projectID)
}

func (d *Deployer) lanRouteUpdate(cmd *agentv1.RouteUpdate, lan *agentv1.LanTarget) error {
	if d.lan == nil {
		return errors.New("LAN ingress is unavailable on this agent")
	}
	if err := d.lan.Remove(cmd.GetRemove()); err != nil {
		return err
	}
	if len(cmd.GetAdd()) == 0 {
		return nil
	}
	service, err := d.routeService(cmd.GetProjectId())
	if err != nil {
		return err
	}
	_, err = d.lan.Add(cmd.GetProjectId(), cmd.GetAdd(), service, int(lan.GetHttpsPort()), lan.GetCaDomain())
	return err
}

// NetworkUpdate is Proxmox-only; local Docker rejects it.
func (d *Deployer) NetworkUpdate(ctx context.Context, cmd *agentv1.NetworkUpdate, emit Emit) error {
	return d.orch.NetworkUpdate(ctx, cmd.GetWorkloadId(), cmd.GetNetwork())
}

// checkout syncs the repo into a cached workspace (incremental) or a throwaway dir (hermetic).
func (d *Deployer) checkout(ctx context.Context, cmd *agentv1.Deploy, wl string, logLine LogFunc, emit Emit) (string, func(), error) {
	workDir, cleanup := "", func() {}
	if cmd.GetCache().GetEnabled() && d.workspacesDir != "" {
		workDir = filepath.Join(d.workspacesDir, wl)
		if err := os.MkdirAll(d.workspacesDir, 0o700); err != nil {
			return "", cleanup, fmt.Errorf("create workspaces dir: %w", err)
		}
	} else {
		tmp, err := os.MkdirTemp("", "ownship-"+wl+"-")
		if err != nil {
			return "", cleanup, fmt.Errorf("create workdir: %w", err)
		}
		workDir, cleanup = tmp, func() { _ = os.RemoveAll(tmp) }
	}
	if err := emitLifecycle(emit, cmd.GetDeploymentId(), agentv1.Phase_PHASE_CLONING, "syncing repository"); err != nil {
		cleanup()
		return "", func() {}, err
	}
	if err := traced(ctx, "deploy.clone", func(c context.Context) error {
		return gitSync(c, localGit{}, cmd.GetRepo(), workDir, true, logLine)
	}); err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("git sync: %w", err)
	}
	return workDir, cleanup, nil
}

func (d *Deployer) build(ctx context.Context, cmd *agentv1.Deploy, wl, image string, logLine LogFunc, emit Emit) error {
	id := cmd.GetDeploymentId()
	workDir, cleanup, err := d.checkout(ctx, cmd, wl, logLine, emit)
	if err != nil {
		return err
	}
	defer cleanup()

	if err := emitLifecycle(emit, id, agentv1.Phase_PHASE_BUILDING, "building image"); err != nil {
		return err
	}
	if err := traced(ctx, "deploy.build", func(c context.Context) error {
		return buildImage(c, d.hostEngine(cmd), workDir, image, cmd.GetBuild(), logLine)
	}); err != nil {
		return fmt.Errorf("build: %w", err)
	}
	return nil
}

func (d *Deployer) Destroy(ctx context.Context, cmd *agentv1.Destroy, emit Emit) error {
	wl := workloadID(cmd.GetProjectId(), cmd.GetPreviewId(), cmd.GetServiceId())
	d.rtl.Stop(wl)
	d.waker.Unregister(wl)
	d.appmon.Remove(wl)
	d.services.remove(wl)
	d.bal.RemoveLocal(wl)
	d.bal.Remove(wl)
	// Its routes (tunnel, edge, login) leave with it; a failure is logged and the record forgotten anyway.
	if err := d.endpoints.Remove(ctx, wl, nil); err != nil {
		log.Printf("destroy %s: endpoint routes: %v", wl, err)
	}
	d.endpoints.Forget(wl)
	if d.lan != nil {
		_ = d.lan.Drop(wl)
	}
	if d.ts != nil {
		_ = d.ts.Drop(ctx, wl)
	}
	// The workspace is only a cache.
	if d.workspacesDir != "" {
		_ = os.RemoveAll(filepath.Join(d.workspacesDir, wl))
	}
	return d.orch.Destroy(ctx, wl, cmd.GetKeepVolumes())
}

func (d *Deployer) List(ctx context.Context) (Inventory, error) {
	return d.orch.List(ctx)
}

// Adopt is a no-op on Docker, whose inventory is the container names themselves. Anything
// adopted is reported at once, so a workload marked missing comes back without a minute's wait.
func (d *Deployer) Adopt(ctx context.Context, cmd *agentv1.Adopt, emit Emit) error {
	a, ok := d.orch.(Adopter)
	if !ok {
		return nil
	}
	pairs := make(map[string]string, len(cmd.GetWorkloads()))
	for _, w := range cmd.GetWorkloads() {
		if w.GetWorkloadId() != "" && w.GetLxcId() != "" {
			pairs[w.GetWorkloadId()] = w.GetLxcId()
		}
	}
	adopted, err := a.Adopt(ctx, pairs)
	if len(adopted) > 0 {
		_ = emit(StateEvent(d.List(ctx)))
	}
	return err
}

// StateEvent reports existing workloads; a failed listing is never marked complete.
func StateEvent(inv Inventory, err error) *agentv1.Event {
	if err != nil {
		inv.Complete = false
	}
	projects := make([]*agentv1.ProjectState, 0, len(inv.IDs))
	for _, id := range inv.IDs {
		projects = append(projects, &agentv1.ProjectState{ProjectId: id})
	}
	return &agentv1.Event{Payload: &agentv1.Event_State{
		State: &agentv1.State{Projects: projects, Complete: inv.Complete},
	}}
}

// Cluster discovery is Proxmox-only; on Docker these return empty inventory.
func (d *Deployer) Nodes(ctx context.Context) []*agentv1.NodeInfo {
	if cd, ok := d.orch.(ClusterDiscovery); ok {
		return cd.Nodes(ctx)
	}
	return nil
}

func (d *Deployer) Templates(ctx context.Context) []string {
	if cd, ok := d.orch.(ClusterDiscovery); ok {
		return cd.Templates(ctx)
	}
	return nil
}

func (d *Deployer) Bridges(ctx context.Context) []string {
	if cd, ok := d.orch.(ClusterDiscovery); ok {
		return cd.Bridges(ctx)
	}
	return nil
}

// UninstallCleanup removes what the orchestrator keeps beyond its workloads.
func (d *Deployer) UninstallCleanup(ctx context.Context) error {
	if p, ok := d.orch.(*ProxmoxLXC); ok {
		return p.UninstallCleanup(ctx)
	}
	return nil
}

// VMs is empty on a Docker host, which never runs VMs.
func (d *Deployer) VMs(ctx context.Context) VMReport {
	if p, ok := d.orch.(*ProxmoxLXC); ok {
		return p.VMReport(ctx)
	}
	return VMReport{}
}

var errNoVMImages = errors.New("VM images need a Proxmox host")

// FetchVMImage downloads the image, then builds its ready template before reporting done, so
// the first deploy only clones. A failed build leaves the image usable; deploys fall back.
func (d *Deployer) FetchVMImage(ctx context.Context, cmd *agentv1.FetchVmImage, status FetchStatus) error {
	if p, ok := d.orch.(*ProxmoxLXC); ok {
		var size int64
		fetched := false
		held := func(state string, done, total int64, err error) {
			if state == "done" {
				fetched, size = true, total
				return
			}
			status(state, done, total, err)
		}
		var err error
		if cmd.GetSource() != nil {
			err = p.FetchCatalogImage(ctx, cmd.GetImageId(), cmd.GetSource(), held)
		} else {
			err = p.FetchLinkImage(ctx, cmd, held)
		}
		if err != nil || !fetched {
			return err
		}
		status("preparing", size, size, nil)
		perr := p.PrepareReadyVM(ctx, cmd.GetImageId(), func(agentv1.LogStream, string) {})
		status("done", size, size, nil)
		if perr != nil {
			return fmt.Errorf("image fetched, but its ready template was not built: %w", perr)
		}
		return nil
	}
	status("failed", 0, 0, errNoVMImages)
	return errNoVMImages
}

func (d *Deployer) RemoveVMImage(ctx context.Context, id string) error {
	if p, ok := d.orch.(*ProxmoxLXC); ok {
		return p.RemoveVMImage(ctx, id)
	}
	return errNoVMImages
}

func (d *Deployer) SweepVMImages() bool {
	if p, ok := d.orch.(*ProxmoxLXC); ok {
		return p.SweepVMImages()
	}
	return false
}

func (d *Deployer) InvalidateCaches() {
	if cd, ok := d.orch.(ClusterDiscovery); ok {
		cd.InvalidateCaches()
	}
}

func (d *Deployer) Sleep(ctx context.Context, cmd *agentv1.Sleep, emit Emit) error {
	d.rtl.Stop(cmd.GetProjectId())
	if err := d.orch.Stop(ctx, cmd.GetProjectId()); err != nil {
		return err
	}
	// With wake-on-request the waker now answers its traffic; it was already the route target.
	d.waker.MarkAsleep(cmd.GetProjectId())
	d.appmon.Pause(cmd.GetProjectId())
	return emit(sleepState(cmd.GetProjectId(), true))
}

func (d *Deployer) Wake(ctx context.Context, cmd *agentv1.Wake, emit Emit) error {
	if err := d.orch.Start(ctx, cmd.GetProjectId()); err != nil {
		return err
	}
	d.waker.MarkAwake(cmd.GetProjectId())
	d.appmon.Resume(cmd.GetProjectId())
	d.rtl.Start(cmd.GetProjectId())
	return emit(sleepState(cmd.GetProjectId(), false))
}

// SetRootPassword resets a guest's root password the owner may have changed inside it.
func (d *Deployer) SetRootPassword(ctx context.Context, cmd *agentv1.SetRootPassword) error {
	s, ok := d.orch.(rootPasswordSetter)
	if !ok {
		return errors.New("only Proxmox guests have a root password")
	}
	return s.SetRootPassword(ctx, cmd.GetProjectId(), cmd.GetPassword())
}

// runHook runs a user command in the workload, like cron, streaming into the deploy log.
func (d *Deployer) runHook(ctx context.Context, wl, command string, timeoutSeconds uint32, logLine LogFunc) error {
	timeout := time.Duration(timeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	hookCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv, err := d.orch.ExecArgs(hookCtx, wl, []string{"sh", "-c", command}, false)
	if err != nil {
		return err
	}
	if code := runStreamingCode(hookCtx, argv[0], argv[1:], logLine); code != 0 {
		return fmt.Errorf("exit code %d", code)
	}
	return nil
}

// RunCommand runs a one-off or cron command, streaming output and reporting the exit code.
func (d *Deployer) RunCommand(ctx context.Context, cmd *agentv1.RunCommand, emit Emit) error {
	timeout := time.Duration(cmd.GetTimeoutSeconds()) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	argv, err := d.orch.ExecArgs(runCtx, cmd.GetProjectId(), []string{"sh", "-c", cmd.GetCommand()}, false)
	if err != nil {
		return err
	}
	var seq atomic.Uint64
	onLine := func(stream agentv1.LogStream, text string) {
		_ = emit(&agentv1.Event{
			Payload: &agentv1.Event_RuntimeLog{
				RuntimeLog: &agentv1.RuntimeLogChunk{
					ProjectId: cmd.GetProjectId(),
					RunId:     cmd.GetRunId(),
					Seq:       seq.Add(1),
					Stream:    stream,
					Data:      text,
					Ts:        time.Now().UnixMilli(),
				},
			},
		})
	}
	code := runStreamingCode(runCtx, argv[0], argv[1:], onLine)
	return emit(&agentv1.Event{
		Payload: &agentv1.Event_CommandResult{
			CommandResult: &agentv1.CommandResult{RunId: cmd.GetRunId(), ExitCode: int32(code)},
		},
	})
}

func (d *Deployer) DiskUsage(ctx context.Context, emit Emit) error {
	report, err := d.orch.DiskUsage(ctx)
	if err != nil {
		return err
	}
	return emit(&agentv1.Event{Payload: &agentv1.Event_DiskUsage{DiskUsage: report}})
}

func (d *Deployer) Prune(ctx context.Context, emit Emit) error {
	if err := d.orch.Prune(ctx); err != nil {
		return err
	}
	// Report now so the dashboard shows the reclaimed space.
	return d.DiskUsage(ctx, emit)
}

// CheckImageUpdate queries the registry from the agent, keeping the control plane clear of
// rate limits.
func (d *Deployer) CheckImageUpdate(ctx context.Context, cmd *agentv1.CheckImageUpdate, emit Emit) error {
	current, err := d.orch.ImageDigest(ctx, cmd.GetProjectId(), cmd.GetImage())
	if err != nil {
		return err
	}
	latest, err := registry.LatestDigest(ctx, cmd.GetImage(),
		cmd.GetAuth().GetUsername(), cmd.GetAuth().GetPassword())
	if err != nil {
		return err
	}
	return emit(&agentv1.Event{
		Payload: &agentv1.Event_ImageUpdate{
			ImageUpdate: &agentv1.ImageUpdateStatus{
				ProjectId:     cmd.GetProjectId(),
				CurrentDigest: current,
				LatestDigest:  latest,
			},
		},
	})
}

// MonitorApps probes deployed apps until the session ends, reporting through this session's emit.
func (d *Deployer) MonitorApps(ctx context.Context, emit Emit) {
	d.appmon.SetEmit(emit)
	d.appmon.Run(ctx)
}

func (d *Deployer) Sample(ctx context.Context) []*agentv1.ProjectMetrics {
	stats, err := d.orch.StatsAll(ctx)
	if err != nil {
		return nil
	}
	ts := time.Now().UnixMilli()
	out := make([]*agentv1.ProjectMetrics, 0, len(stats))
	for wl, s := range stats {
		out = append(out, &agentv1.ProjectMetrics{
			ProjectId:     wl,
			Ts:            ts,
			CpuPct:        s.CPUPct,
			MemBytes:      s.MemBytes,
			MemLimitBytes: s.MemLimitBytes,
			NetRxBytes:    s.NetRxBytes,
			NetTxBytes:    s.NetTxBytes,
			RestartCount:  s.RestartCount,
		})
	}
	return out
}

func sleepState(projectID string, sleeping bool) *agentv1.Event {
	return &agentv1.Event{
		Payload: &agentv1.Event_SleepState{
			SleepState: &agentv1.SleepStateChanged{ProjectId: projectID, Sleeping: sleeping},
		},
	}
}

// traced wraps a deploy phase in a span, so a slow deploy shows where the time went.
func traced(ctx context.Context, name string, fn func(context.Context) error) error {
	var err error
	c, end := telemetry.Span(ctx, name)
	defer end(&err)
	err = fn(c)
	return err
}

// RunAccessReports sends what the Access guards decided, for as long as this connection lasts.
func (d *Deployer) RunAccessReports(ctx context.Context, emit func(*agentv1.Event) error) {
	d.accessReports.Run(ctx, func(r *agentv1.AccessReport) {
		_ = emit(&agentv1.Event{Payload: &agentv1.Event_AccessReport{AccessReport: r}})
	})
}
