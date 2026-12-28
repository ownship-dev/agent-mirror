// Package client owns the outbound stream: connect, heartbeat, reconnect.
package client

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/websocket"
	"google.golang.org/protobuf/proto"

	"github.com/ownship/agent/internal/backup"
	"github.com/ownship/agent/internal/config"
	"github.com/ownship/agent/internal/edge"
	"github.com/ownship/agent/internal/endpoint"
	"github.com/ownship/agent/internal/executors"
	"github.com/ownship/agent/internal/fleet"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
	"github.com/ownship/agent/internal/hardware"
	"github.com/ownship/agent/internal/inference"
	"github.com/ownship/agent/internal/mesh"
	"github.com/ownship/agent/internal/router"
	"github.com/ownship/agent/internal/terraform"
	"github.com/ownship/agent/internal/uninstall"
)

const (
	heartbeatInterval = 20 * time.Second
	metricsInterval   = 30 * time.Second
	// A workload is marked missing after two absent reports; a watched removal skips the wait.
	stateInterval = time.Minute
	// Lets a burst of removals settle into one report.
	stateDebounce = 2 * time.Second
	// The control plane needs a second absent report before it marks a workload missing.
	stateConfirmDelay = 10 * time.Second
	hardwareInterval  = 5 * time.Minute
	// RAPL power needs two reads, so it appears from the second report.
	hardwareFirstDelay = 30 * time.Second
	minBackoff         = 1 * time.Second
	maxBackoff         = 30 * time.Second
	healthyThreshold   = 30 * time.Second
	// Commands are small; the cap stops a bad gateway exhausting memory.
	maxFrameBytes = 16 << 20
	// Outbound frames buffered before producers block.
	outboundQueueDepth = 512
)

type Client struct {
	cfg    config.Config
	token  string
	exec   executors.Executor
	rtl    *executors.RuntimeLogs
	term   *executors.TerminalManager
	waker  *executors.Waker
	relay  *executors.Relay
	router *router.Router
	log    *slog.Logger
	// Kept across reconnects: power is energy between two reads.
	hw *hardware.Collector
	// Kept across reconnects too: it remembers the last package list and the pools it may scrub.
	fleet *fleet.Collector
	// Set when the executor runs backups; PBS is announced only where its client is installed.
	backupPBS *backup.PBS
	// Set when the executor can run models.
	inference *inference.Fronts
	// The private network; nil when the orchestrator has no way to link to it.
	mesh *mesh.Mesh
	edge *edge.Server
}

func New(cfg config.Config, token string, exec executors.Executor, rtl *executors.RuntimeLogs, term *executors.TerminalManager, waker *executors.Waker, relay *executors.Relay, log *slog.Logger) *Client {
	c := &Client{cfg: cfg, token: token, exec: exec, rtl: rtl, term: term, waker: waker, relay: relay, router: newRouter(cfg, exec, log), log: log, hw: hardware.New()}
	c.router.Announce = c.helloEvent
	c.fleet = fleet.New()
	c.fleet.Node, _ = os.Hostname()
	c.fleet.Version = config.Version
	c.fleet.GPUs = exec.GPUs
	c.fleet.Busy = c.router.Deploying
	c.router.Fleet = c.fleet
	if bh, ok := exec.(backupHoster); ok {
		c.backupPBS = backup.NewPBS(cfg.BackupDir)
		m := &backup.Manager{
			Opener:    backup.NewOpener(cfg.BackupDir, cfg.ControlPlaneURL),
			Host:      bh.BackupHost(),
			Guests:    backup.NewGuests(),
			PBS:       c.backupPBS,
			BinDir:    filepath.Join(cfg.BackupDir, "bin"),
			DenyPaths: []string{filepath.Dir(cfg.TokenPath), cfg.BackupDir},
		}
		bh.SetBackups(m)
		c.router.Backup = m
	}
	if ih, ok := exec.(inferenceHoster); ok {
		dir := filepath.Dir(cfg.ServiceStatePath)
		count := inference.OpenCounter(filepath.Join(dir, "inference-usage.json"))
		keys := inference.OpenKeySet(filepath.Join(dir, "inference-keys.pb"), count)
		runner := inference.NewRunner(ih.Orchestrator(), ih, ih.GPUs, dir)
		// Same bind as Access: it is where a tunnel connector on this host reaches loopback routers.
		c.inference = inference.OpenFronts(filepath.Join(dir, "inference-fronts.json"), os.Getenv("OWNSHIP_ACCESS_BIND"), runner, keys, count)
		ih.SetInference(c.inference)
		c.router.Inference = c.inference
	}
	if oh, ok := exec.(interface{ Orchestrator() executors.Orchestrator }); ok {
		c.mesh = newMesh(cfg, oh.Orchestrator(), log)
	}
	if eh, ok := exec.(interface{ SetEdge(endpoint.Edge) }); ok {
		c.edge = edge.Open(filepath.Dir(cfg.ServiceStatePath))
		eh.SetEdge(c.edge)
	}
	return c
}

func newMesh(cfg config.Config, orch executors.Orchestrator, log *slog.Logger) *mesh.Mesh {
	rl, ok := orch.(executors.RemoteLinker)
	if !ok {
		return nil
	}
	dir := filepath.Dir(cfg.ServiceStatePath)
	m, err := mesh.New(mesh.Config{StateDir: dir, Log: log, DialWorkload: orch.DialAddr})
	if err != nil {
		log.Warn("private network disabled", "err", err)
		return nil
	}
	if err := rl.EnableMeshLinks(filepath.Join(dir, "mesh-links.json"), m.Dial); err != nil {
		log.Warn("some links to other machines did not reopen", "err", err)
	}
	return m
}

// inferenceHoster is the Deployer: its orchestrator runs models and its endpoints front them.
type inferenceHoster interface {
	Orchestrator() executors.Orchestrator
	Service(workloadID string) (string, bool)
	SetService(workloadID, url string)
	DropService(workloadID string)
	GPUs(ctx context.Context) []*agentv1.Gpu
	SetInference(i endpoint.Inference)
}

// backupHoster is the Deployer: it gives Backup its commands and restores Backup's hints.
type backupHoster interface {
	BackupHost() backup.Host
	SetBackups(m *backup.Manager)
}

// Run keeps a stream open until ctx is cancelled, reconnecting with exponential backoff.
func (c *Client) Run(ctx context.Context) error {
	backoff := minBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		start := time.Now()
		if err := c.session(ctx); err != nil {
			c.log.Warn("stream ended, reconnecting", "err", err, "backoff", backoff)
		}
		// A session that stayed up was healthy; reset the backoff.
		if time.Since(start) > healthyThreshold {
			backoff = minBackoff
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// session runs one WebSocket: Events out, Commands in, as protobuf.
func (c *Client) session(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	conn, err := dialWebSocket(c.cfg.ControlPlaneURL, c.token)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.MaxPayloadBytes = maxFrameBytes

	// websocket writes aren't concurrency-safe, so a single writer drains sendCh.
	sendCh := make(chan []byte, outboundQueueDepth)
	emit := func(e *agentv1.Event) error {
		b, err := proto.Marshal(e)
		if err != nil {
			return err
		}
		select {
		case sendCh <- b:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// Drains the whole burst per wakeup.
	go func() {
		writeBurst := func(first []byte) bool {
			if websocket.Message.Send(conn, first) != nil {
				return false
			}
			for {
				select {
				case b := <-sendCh:
					if websocket.Message.Send(conn, b) != nil {
						return false
					}
				default:
					return true
				}
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case b := <-sendCh:
				if !writeBurst(b) {
					cancel()
					return
				}
			}
		}
	}()

	// Point long-lived followers (runtime logs, terminals, waker) at this session.
	c.rtl.SetEmit(emit)
	c.term.SetEmit(emit)
	c.waker.SetEmit(emit)
	c.relay.SetEmit(emit)
	if c.mesh != nil {
		c.mesh.SetEmit(emit)
		go c.mesh.Loop(ctx)
	}
	if c.edge != nil {
		c.edge.SetEmit(edge.Emit(emit))
	}

	// Enqueued first, so Hello is sent first.
	_ = emit(c.helloEvent(ctx))
	// Lets the control plane reconcile and GC orphans.
	_ = emit(c.stateEvent(ctx))
	go c.heartbeat(ctx, emit)
	go c.sampleMetrics(ctx, emit)
	go c.exec.MonitorApps(ctx, emit)
	go c.reportState(ctx, emit)
	go c.reportHardware(ctx, emit)
	go c.fleet.Loop(ctx, emit)
	if c.inference != nil {
		go c.inference.Loop(ctx, emit)
	}
	if ar, ok := c.exec.(interface {
		RunAccessReports(context.Context, func(*agentv1.Event) error)
	}); ok {
		go ar.RunAccessReports(ctx, emit)
	}
	go c.sweepVMImages(ctx, emit)

	// Close the socket on cancellation so Receive returns.
	go func() {
		<-ctx.Done()
		conn.Close()
	}()

	for {
		var data []byte
		if err := websocket.Message.Receive(conn, &data); err != nil {
			return err
		}
		var cmd agentv1.Command
		if err := proto.Unmarshal(data, &cmd); err != nil {
			c.log.Warn("dropped malformed command frame", "err", err)
			continue
		}
		// Keystrokes bypass the durable queue (they must never replay) and stay in order.
		if ti := cmd.GetTerminalInput(); ti != nil {
			c.term.Handle(ctx, ti)
			continue
		}
		// Relay frames are live-only too, and their order is the byte order.
		if rr := cmd.GetRelayRequest(); rr != nil {
			c.relay.Handle(ctx, rr)
			continue
		}
		// Edge frames are live-only, and their order is the byte order.
		if es := cmd.GetEdgeStream(); es != nil {
			if c.edge != nil {
				c.edge.Handle(ctx, es)
			}
			continue
		}
		// Mesh frames are live-only and fire-and-forget, like the packets they carry.
		if mp := cmd.GetMeshPacket(); mp != nil {
			if c.mesh != nil {
				c.mesh.HandlePacket(mp.GetMachineId(), mp.GetData())
			}
			continue
		}
		if mu := cmd.GetMeshUpdate(); mu != nil {
			if c.mesh != nil {
				if err := c.mesh.Apply(mu); err != nil {
					c.log.Warn("private network update failed", "err", err)
				}
			}
			continue
		}
		// Re-send state and Hello, e.g. so a newly downloaded template shows up.
		if cmd.GetRequestState() != nil {
			go func() {
				c.exec.InvalidateCaches()
				_ = emit(c.helloEvent(ctx))
				_ = emit(c.stateEvent(ctx))
			}()
			continue
		}
		// Live-only: a link can carry a token, so these never come through the durable queue.
		if f := cmd.GetFetchVmImage(); f != nil {
			go c.fetchVMImage(ctx, f, emit)
			continue
		}
		if r := cmd.GetRemoveVmImage(); r != nil {
			go c.removeVMImage(ctx, r, emit)
			continue
		}
		// Off the receive loop, so a long deploy doesn't block delivery.
		go c.router.Handle(ctx, &cmd, emit)
	}
}

// dialWebSocket maps https/http to wss/ws; the token goes in the Authorization header.
func dialWebSocket(controlPlaneURL, token string) (*websocket.Conn, error) {
	wsURL := controlPlaneURL
	switch {
	case strings.HasPrefix(wsURL, "https://"):
		wsURL = "wss://" + strings.TrimPrefix(wsURL, "https://")
	case strings.HasPrefix(wsURL, "http://"):
		wsURL = "ws://" + strings.TrimPrefix(wsURL, "http://")
	}
	wsURL = strings.TrimRight(wsURL, "/") + "/agent"

	cfg, err := websocket.NewConfig(wsURL, controlPlaneURL)
	if err != nil {
		return nil, err
	}
	cfg.Header = http.Header{"Authorization": {"Bearer " + token}}
	return websocket.DialConfig(cfg)
}

func (c *Client) reportHardware(ctx context.Context, emit executors.Emit) {
	node, _ := os.Hostname()
	wait := hardwareFirstDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = hardwareInterval
		if err := emit(&agentv1.Event{Payload: &agentv1.Event_Hardware{Hardware: c.hw.Report(ctx, node)}}); err != nil {
			return
		}
	}
}

func (c *Client) sampleMetrics(ctx context.Context, emit executors.Emit) {
	ticker := time.NewTicker(metricsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			samples := c.exec.Sample(ctx)
			if len(samples) == 0 {
				continue
			}
			if err := emit(&agentv1.Event{
				Payload: &agentv1.Event_Metrics{Metrics: &agentv1.Metrics{Samples: samples}},
			}); err != nil {
				return
			}
		}
	}
}

func (c *Client) heartbeat(ctx context.Context, emit executors.Emit) {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case t := <-ticker.C:
			if err := emit(&agentv1.Event{
				Payload: &agentv1.Event_Heartbeat{
					Heartbeat: &agentv1.Heartbeat{
						Ts:            t.UnixMilli(),
						DiskFreeBytes: diskFreeBytes(),
						Nodes:         c.exec.Nodes(ctx),
					},
				},
			}); err != nil {
				return
			}
		}
	}
}

func (c *Client) helloEvent(ctx context.Context) *agentv1.Event {
	ev := hello(c.cfg, c.exec.Nodes(ctx), c.exec.Templates(ctx), c.exec.Bridges(ctx), c.exec.LanCAPEM(), c.exec.GPUs(ctx), c.exec.PveVersion(ctx), c.exec.Engines(ctx))
	withVMs(ev.GetHello(), c.exec.VMs(ctx))
	if c.backupPBS != nil && c.backupPBS.Available() {
		h := ev.GetHello()
		h.Capabilities = append(slices.Clone(h.Capabilities), backup.CapabilityPBS)
	}
	if c.mesh != nil {
		h := ev.GetHello()
		h.Capabilities = append(slices.Clone(h.Capabilities), mesh.Capability)
	}
	if c.edge != nil {
		h := ev.GetHello()
		h.Capabilities = append(slices.Clone(h.Capabilities), edge.Capability)
	}
	return ev
}

// withVMs announces guest_vm only on a capable host, so the control plane never sends a VM
// to an agent that would build it as something else.
func withVMs(h *agentv1.Hello, vm executors.VMReport) {
	h.VmImages = vm.Images
	h.VmBlockedReason = vm.BlockedReason
	h.VmImageDirError = vm.DirError
	if vm.Capable {
		h.Capabilities = append(slices.Clone(h.Capabilities), GuestVMCapability, VMImageFetchCapability, VMImagePrefetchCapability)
	}
	if vm.Convert {
		h.Capabilities = append(slices.Clone(h.Capabilities), GuestConvertCapability)
	}
	if vm.DiskSize {
		h.Capabilities = append(slices.Clone(h.Capabilities), DiskSizeCapability)
	}
}

// VMImageFetchCapability matches VM_IMAGE_FETCH_CAPABILITY in @ownship/core: this agent fetches
// catalogue images and handles FetchVmImage / RemoveVmImage.
const VMImageFetchCapability = "vm_image_fetch"

// VMImagePrefetchCapability matches VM_IMAGE_PREFETCH_CAPABILITY in @ownship/core: a FetchVmImage
// may carry a catalogue source instead of a link.
const VMImagePrefetchCapability = "vm_image_prefetch"

// A link fetch may take long on a slow line; a stall still fails within the idle timeout.
const vmImageFetchTimeout = 3 * time.Hour

// Progress events are throttled; the dashboard polls them, not every megabyte.
const vmImageStatusEvery = 2 * time.Second

func (c *Client) fetchVMImage(ctx context.Context, f *agentv1.FetchVmImage, emit executors.Emit) {
	ctx, cancel := context.WithTimeout(ctx, vmImageFetchTimeout)
	defer cancel()
	var last time.Time
	status := func(state string, done, total int64, err error) {
		if state == "downloading" && time.Since(last) < vmImageStatusEvery {
			return
		}
		last = time.Now()
		_ = emit(vmImageStatus(f.GetImageId(), state, done, total, err))
	}
	if err := c.exec.FetchVMImage(ctx, f, status); err != nil {
		c.log.Warn("VM image fetch failed", "image", f.GetImageId(), "err", err)
	}
	_ = emit(c.helloEvent(ctx))
}

func (c *Client) removeVMImage(ctx context.Context, r *agentv1.RemoveVmImage, emit executors.Emit) {
	err := c.exec.RemoveVMImage(ctx, r.GetImageId())
	state := "removed"
	if err != nil {
		state = "failed"
	}
	_ = emit(vmImageStatus(r.GetImageId(), state, 0, 0, err))
	_ = emit(c.helloEvent(ctx))
}

// sweepVMImages keeps a catalogue copy on disk no longer than its 15 days. The first pass runs
// soon after connecting, so a new machine starts building its ready template before any deploy.
func (c *Client) sweepVMImages(ctx context.Context, emit executors.Emit) {
	first := time.NewTimer(time.Minute)
	defer first.Stop()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-first.C:
			if c.exec.SweepVMImages() {
				_ = emit(c.helloEvent(ctx))
			}
		case <-ticker.C:
			if c.exec.SweepVMImages() {
				_ = emit(c.helloEvent(ctx))
			}
		}
	}
}

func vmImageStatus(id, state string, done, total int64, err error) *agentv1.Event {
	st := &agentv1.VmImageFetchStatus{ImageId: id, State: state, BytesDone: uint64(max(done, 0)), BytesTotal: uint64(max(total, 0))}
	if err != nil {
		st.Error = err.Error()
	}
	return &agentv1.Event{Payload: &agentv1.Event_VmImageFetchStatus{VmImageFetchStatus: st}}
}

// GuestConvertCapability matches GUEST_CONVERT_CAPABILITY in @ownship/core.
const GuestConvertCapability = "guest_convert"

// DiskSizeCapability matches DISK_SIZE_CAPABILITY in @ownship/core.
const DiskSizeCapability = "disk_size"

// instanceID is fixed for the life of this process, so the gateway can tell a restart from a reconnect.
var instanceID = func() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}()

// GuestVMCapability matches GUEST_VM_CAPABILITY in @ownship/core.
const GuestVMCapability = "guest_vm"

func hello(cfg config.Config, nodes []*agentv1.NodeInfo, templates []string, bridges []string, lanCA string, gpus []*agentv1.Gpu, pveVersion string, engines []*agentv1.EngineInfo) *agentv1.Event {
	dockerVersion := ""
	for _, e := range engines {
		if e.GetKind() == agentv1.ContainerEngine_CONTAINER_ENGINE_DOCKER {
			dockerVersion = e.GetVersion()
		}
	}
	return &agentv1.Event{
		Payload: &agentv1.Event_Hello{
			Hello: &agentv1.Hello{
				Agent:          &agentv1.AgentInfo{Version: config.Version, Os: cfg.OS, Arch: cfg.Arch},
				Nodes:          nodes,
				Templates:      templates,
				Bridges:        bridges,
				LanCaPem:       lanCA,
				Gpus:           gpus,
				ProxmoxVersion: pveVersion,
				Engines:        engines,
				Capabilities:   append(slices.Clone(router.Capabilities), fleet.Capability, fleet.PackagesCapability),
				InstanceId:     instanceID,
				// Older control planes still read it.
				DockerVersion: dockerVersion,
			},
		},
	}
}

func (c *Client) stateEvent(ctx context.Context) *agentv1.Event {
	inv, err := c.exec.List(ctx)
	if err != nil {
		c.log.Warn("failed to list state", "err", err)
	}
	return executors.StateEvent(inv, err)
}

// reportState re-sends the inventory so outside deletions are noticed without a reconnect.
func (c *Client) reportState(ctx context.Context, emit executors.Emit) {
	ticker := time.NewTicker(stateInterval)
	defer ticker.Stop()
	removed := make(chan struct{}, 1)
	if w, ok := c.exec.(executors.InventoryWatcher); ok {
		go w.WatchInventory(ctx, func() {
			select {
			case removed <- struct{}{}:
			default:
			}
		})
	}
	var confirm <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-removed:
			select {
			case <-ctx.Done():
				return
			case <-time.After(stateDebounce):
			}
			confirm = time.After(stateConfirmDelay)
		case <-confirm:
			confirm = nil
		}
		if err := emit(c.stateEvent(ctx)); err != nil {
			return
		}
	}
}

func newRouter(cfg config.Config, exec executors.Executor, log *slog.Logger) *router.Router {
	r := router.New(exec, log)
	r.Uninstall = func() error { return uninstall.Run(cfg) }
	r.Terraform = terraform.New(cfg.TerraformDir, log)
	return r
}
