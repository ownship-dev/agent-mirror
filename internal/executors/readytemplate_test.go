package executors

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func fakeStorageType(t *testing.T, typ string) {
	t.Helper()
	orig := storageConfig
	storageConfig = func(context.Context, string) ([]byte, error) {
		if typ == "" {
			return nil, errors.New("no storage")
		}
		return []byte(`{"type":"` + typ + `"}`), nil
	}
	t.Cleanup(func() { storageConfig = orig })
}

func TestReadyKeyRoundTrips(t *testing.T) {
	for _, c := range []struct {
		kind GuestKind
		of   string
		eng  EngineKind
	}{
		{GuestLXC, "local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst", KindDocker},
		{GuestVM, "debian-12", KindPodman},
		{GuestVM, "ubuntu-24.04", 0},
	} {
		kind, of, eng, ok := readyKeyParts(readyKey(c.kind, c.of, c.eng))
		if !ok || kind != c.kind || of != c.of || eng != normalizeKind(c.eng) {
			t.Errorf("%v %q %v: got %v %q %v %v", c.kind, c.of, c.eng, kind, of, eng, ok)
		}
	}
	if _, _, _, ok := readyKeyParts("vm:debian-12:NOT_AN_ENGINE"); ok {
		t.Error("an unknown engine must not parse")
	}
}

func TestReadyToolsScriptInstallsOnceAndPerEngine(t *testing.T) {
	docker := readyToolsScript(KindDocker, true)
	if strings.Count(docker, "apt-get update") != 1 || !strings.Contains(docker, "get.docker.com") ||
		!strings.Contains(docker, "qemu-guest-agent") || !strings.Contains(docker, "nixpacks.com/install.sh") {
		t.Fatalf("docker script: %s", docker)
	}
	podman := readyToolsScript(KindPodman, false)
	if strings.Contains(podman, "get.docker.com") || !strings.Contains(podman, "podman fuse-overlayfs") || strings.Contains(podman, "qemu-guest-agent") {
		t.Fatalf("podman script: %s", podman)
	}
	if !strings.Contains(docker, `docker pull -q "$img"`) || !strings.Contains(podman, `podman pull -q "$img"`) {
		t.Fatal("each engine pulls the Nixpacks base image into the template")
	}
	if strings.Contains(readySealScript(false), "ssh_host_") || !strings.Contains(readySealScript(true), "ssh_host_") {
		t.Fatal("only a VM drops its host keys; cloud-init makes new ones")
	}
}

func TestLinkedClonesOnlyOnStorageThatMakesThem(t *testing.T) {
	for typ, want := range map[string]bool{"lvmthin": true, "zfspool": true, "rbd": true, "lvm": false, "dir": false, "": false} {
		fakeStorageType(t, typ)
		if got := linkedCloneOK(context.Background(), "s"); got != want {
			t.Errorf("%q: %v", typ, got)
		}
	}
}

func TestBuildReadyVMBootsInstallsSealsAndTemplates(t *testing.T) {
	o := vmProxmox(t)
	o.readyLocks = newKeyedLocks()
	o.cfg.RootfsGB = 8
	_ = o.vms.setBase("debian-12", vmBase{Vmid: "9000", Sha256: "aa"})
	fakeClusterGuests(t, `[{"vmid":9000,"type":"qemu","tags":"ownship-base"}]`, nil)
	fakeNextVmid(t, "9100")
	fakeStorageType(t, "")
	origPoll := vmExecPoll
	vmExecPoll = time.Millisecond
	t.Cleanup(func() { vmExecPoll = origPoll })
	var scripts []string
	calls := fakeQM(t, func(args []string) ([]byte, error) {
		switch {
		case args[0] == "config":
			return []byte("scsi0: local-lvm:vm-9100-disk-0,size=3G\n"), nil
		case args[0] == "guest" && args[1] == "exec":
			scripts = append(scripts, args[len(args)-1])
			return []byte(`{"pid":7}`), nil
		case args[0] == "guest" && args[1] == "exec-status":
			return guestExecReply("", 0), nil
		}
		return nil, nil
	})

	vmid, err := o.buildReadyVM(context.Background(), testImage("aa"), KindDocker, noLog)
	if err != nil || vmid != "9100" {
		t.Fatalf("%q %v", vmid, err)
	}
	got := verbs(*calls)
	want := []string{"clone", "set", "config", "resize", "start", "agent"}
	if !slices.Equal(got[:len(want)], want) {
		t.Fatalf("verbs %v", got)
	}
	if tail := got[len(got)-3:]; !slices.Equal(tail, []string{"shutdown", "set", "template"}) {
		t.Fatalf("tail %v", tail)
	}
	if clone := strings.Join((*calls)[0], " "); clone != "clone 9000 9100 --name ownship-ready-debian-12 --full 1 --storage local-lvm" {
		t.Fatalf("clone %s", clone)
	}
	if set := strings.Join((*calls)[1], " "); !strings.Contains(set, "--tags ownship-base") {
		t.Fatalf("a ready template must never carry the workload tag: %s", set)
	}
	if len(scripts) != 3 || !strings.Contains(scripts[1], "get.docker.com") || !strings.Contains(scripts[2], "cloud-init clean") {
		t.Fatalf("scripts %q", scripts)
	}
	r, ok := o.vms.ready(readyKey(GuestVM, "debian-12", KindDocker))
	if !ok || r.Vmid != "9100" || r.Source != "aa" || r.Kind != "vm" {
		t.Fatalf("ready %+v", r)
	}
}

func TestBuildReadyVMRemovesAHalfBuiltGuest(t *testing.T) {
	o := vmProxmox(t)
	o.readyLocks = newKeyedLocks()
	_ = o.vms.setBase("debian-12", vmBase{Vmid: "9000", Sha256: "aa"})
	fakeClusterGuests(t, `[{"vmid":9000,"type":"qemu","tags":"ownship-base"}]`, nil)
	fakeNextVmid(t, "9100")
	fakeStorageType(t, "")
	calls := fakeQM(t, func(args []string) ([]byte, error) {
		if args[0] == "start" {
			return []byte("no space"), errors.New("exit 1")
		}
		return nil, nil
	})
	if _, err := o.buildReadyVM(context.Background(), testImage("aa"), KindDocker, noLog); err == nil {
		t.Fatal("want an error")
	}
	if got := verbs(*calls); got[len(got)-1] != "destroy" || (*calls)[len(got)-1][1] != "9100" {
		t.Fatalf("verbs %v", got)
	}
	if _, ok := o.vms.ready(readyKey(GuestVM, "debian-12", KindDocker)); ok {
		t.Fatal("a failed build must not be recorded")
	}
}

func TestReplacedReadyTemplateWaitsWhileClonesUseIt(t *testing.T) {
	o := vmProxmox(t)
	key := readyKey(GuestVM, "debian-12", KindDocker)
	_ = o.vms.setReady(key, readyTemplate{Vmid: "9100", Kind: "vm", Source: "aa"})
	inUse := func(context.Context, string) error { return errors.New("base volume in use") }
	if err := o.recordReady(context.Background(), key, readyTemplate{Vmid: "9200", Kind: "vm", Source: "bb"}, inUse); err != nil {
		t.Fatal(err)
	}
	if r, _ := o.vms.ready(key); r.Vmid != "9200" {
		t.Fatalf("ready %+v", r)
	}
	if st := o.vms.stale(); len(st) != 1 || st[0].Vmid != "9100" || st[0].Kind != "vm" {
		t.Fatalf("stale %+v", st)
	}
}

func TestDestroyReadyVMLeavesOtherGuestsAlone(t *testing.T) {
	o := vmProxmox(t)
	fakeClusterGuests(t, `[{"vmid":9100,"type":"qemu","tags":"ownship"},{"vmid":9101,"type":"lxc","tags":"ownship-base"}]`, nil)
	calls := fakeQM(t, func([]string) ([]byte, error) { return nil, nil })
	for _, id := range []string{"9100", "9101", "9102"} {
		if err := o.destroyReadyVM(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("touched %v", *calls)
	}
}

func TestReadyForNeedsTheSameSourceAndALiveTemplate(t *testing.T) {
	o := vmProxmox(t)
	key := readyKey(GuestVM, "debian-12", KindDocker)
	_ = o.vms.setReady(key, readyTemplate{Vmid: "9100", Kind: "vm", Source: "aa"})
	fakeClusterGuests(t, `[{"vmid":9100,"type":"qemu","tags":"ownship-base"}]`, nil)
	if v, ok := o.readyFor(context.Background(), key, GuestVM, "aa"); !ok || v != "9100" {
		t.Fatalf("%q %v", v, ok)
	}
	if _, ok := o.readyFor(context.Background(), key, GuestVM, "bb"); ok {
		t.Fatal("a changed image must not reuse the old template")
	}
	fakeClusterGuests(t, `[{"vmid":9100,"type":"qemu","tags":"ownship"}]`, nil)
	if _, ok := o.readyFor(context.Background(), key, GuestVM, "aa"); ok {
		t.Fatal("a recycled vmid is not our template")
	}
}

func TestVMCloneOfAReadyTemplateIsLinkedAndSkipsTheSnippet(t *testing.T) {
	o := vmProxmox(t)
	calls := fakeQM(t, func([]string) ([]byte, error) { return nil, nil })
	g := newVMGuest(o)
	req := createReq{Vmid: "201", BaseVmid: "9100", Hostname: "app", Storage: "local-lvm", Ready: true, Linked: true, LogLine: noLog}
	if err := g.Create(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join((*calls)[0], " "); got != "clone 9100 201 --name app --full 0" {
		t.Fatalf("clone %s", got)
	}
}

func TestPhaseTimerLine(t *testing.T) {
	p := newPhaseTimer()
	p.mark("guest")
	p.mark("engine")
	if l := p.line(); !strings.HasPrefix(l, "timings: guest ") || !strings.Contains(l, ", engine ") || !strings.Contains(l, "(total ") {
		t.Fatal(l)
	}
}
