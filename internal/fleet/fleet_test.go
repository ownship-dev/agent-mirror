package fleet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestParseOSReleaseAndCPU(t *testing.T) {
	r := parseOSRelease([]byte("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian\"\nVERSION_ID=\"12\"\nID=debian\n"))
	if r.id != "debian" || r.version != "12" || r.name != "Debian GNU/Linux 12 (bookworm)" {
		t.Fatalf("os-release: %+v", r)
	}
	cpu := parseCPUInfo([]byte(strings.Repeat("", 0) +
		"processor\t: 0\nmodel name\t: AMD Ryzen 7\nphysical id\t: 0\ncore id\t: 0\n\n" +
		"processor\t: 1\nmodel name\t: AMD Ryzen 7\nphysical id\t: 0\ncore id\t: 0\n\n" +
		"processor\t: 2\nmodel name\t: AMD Ryzen 7\nphysical id\t: 0\ncore id\t: 1\n\n"))
	if cpu.model != "AMD Ryzen 7" || cpu.threads != 3 || cpu.cores != 2 {
		t.Fatalf("cpuinfo: %+v", cpu)
	}
	// An ARM board reports no core ids: count threads.
	if c := parseCPUInfo([]byte("processor\t: 0\n\nprocessor\t: 1\n")); c.cores != 2 {
		t.Fatalf("cores without core ids = %d", c.cores)
	}
	if m := parseMemTotal([]byte("MemTotal:       16303428 kB\nMemFree: 1 kB\n")); m != 16303428*1024 {
		t.Fatalf("memtotal = %d", m)
	}
}

func TestParseLsblkKeepsWholeDisksAcrossVersions(t *testing.T) {
	disks := parseLsblk([]byte(`{"blockdevices":[
		{"name":"nvme0n1","model":"Samsung 980","serial":"S1","size":1000204886016,"rota":false,"tran":"nvme","type":"disk"},
		{"name":"sda","model":"WDC","serial":"W1","size":"4000787030016","rota":"1","tran":"sata","type":"disk"},
		{"name":"zd0","size":1,"type":"disk"},
		{"name":"sr0","type":"rom"}]}`))
	if len(disks) != 2 {
		t.Fatalf("disks = %v", disks)
	}
	if disks[0].GetSizeBytes() != 1000204886016 || disks[0].GetRotational() || disks[1].GetSizeBytes() != 4000787030016 || !disks[1].GetRotational() {
		t.Fatalf("sizes/rota: %v", disks)
	}
}

func TestParseIPAddrSkipsGuestDevices(t *testing.T) {
	ifs := parseIPAddr([]byte(`[
		{"ifname":"lo","address":"00:00:00:00:00:00","operstate":"UNKNOWN","mtu":65536},
		{"ifname":"enp1s0","address":"aa:bb","operstate":"UP","mtu":1500,"master":"vmbr0"},
		{"ifname":"vmbr0","address":"aa:bb","operstate":"UP","mtu":1500,"linkinfo":{"info_kind":"bridge"},
		 "addr_info":[{"local":"192.168.1.10","prefixlen":24},{"local":"fe80::1","prefixlen":64}]},
		{"ifname":"vmbr0.20","operstate":"UP","linkinfo":{"info_kind":"vlan","info_data":{"id":20}}},
		{"ifname":"veth101i0","operstate":"UP"},{"ifname":"tap100i0","operstate":"UP"}]`))
	if len(ifs) != 3 {
		t.Fatalf("interfaces = %v", ifs)
	}
	if ifs[0].GetMaster() != "vmbr0" || ifs[0].GetState() != "up" {
		t.Fatalf("nic: %v", ifs[0])
	}
	if got := ifs[1].GetAddresses(); len(got) != 2 || got[0] != "192.168.1.10/24" || ifs[1].GetKind() != "bridge" {
		t.Fatalf("bridge: %v", ifs[1])
	}
	if ifs[2].GetVlanId() != 20 {
		t.Fatalf("vlan: %v", ifs[2])
	}
}

func TestParseAptMarksSecurityByOrigin(t *testing.T) {
	pkgs := parseAptUpgradable([]byte("Listing...\n" +
		"openssl/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]\n" +
		"pve-manager/stable 8.3.1 all [upgradable from: 8.2.4]\n" +
		"libc6/jammy-updates,jammy-security 2.35-0ubuntu3.8 amd64 [upgradable from: 2.35-0ubuntu3.7]\n"))
	if len(pkgs) != 3 {
		t.Fatalf("pkgs = %v", pkgs)
	}
	if !pkgs[0].GetSecurity() || pkgs[0].GetCurrentVersion() != "3.0.14-1~deb12u2" || pkgs[0].GetNewVersion() != "3.0.15-1~deb12u1" {
		t.Fatalf("openssl: %v", pkgs[0])
	}
	if pkgs[1].GetSecurity() || !pkgs[2].GetSecurity() {
		t.Fatalf("security flags: %v", pkgs)
	}
}

func TestParseDnfAndSecurity(t *testing.T) {
	pkgs := parseDnfCheckUpdate([]byte("\nopenssl-libs.x86_64   1:3.0.7-27.el9   baseos\nkernel.x86_64  5.14.0-503.el9  baseos\nObsoleting Packages\n"))
	if len(pkgs) != 2 || pkgs[0].GetName() != "openssl-libs" || pkgs[1].GetOrigin() != "baseos" {
		t.Fatalf("dnf: %v", pkgs)
	}
	markDnfSecurity(pkgs, []byte("RHSA-2024:1234 Important/Sec. openssl-libs-1:3.0.7-27.el9.x86_64\n"))
	if !pkgs[0].GetSecurity() || pkgs[1].GetSecurity() {
		t.Fatalf("security: %v", pkgs)
	}
	// "openssl" must not match "openssl-libs-…".
	p := []*agentv1.PackageUpdate{{Name: "openssl"}}
	markDnfSecurity(p, []byte("RHSA-1 Important/Sec. openssl-libs-1:3.0.7-27.el9.x86_64\n"))
	if p[0].GetSecurity() {
		t.Fatal("a package was flagged by another package's advisory")
	}
}

func TestParseZpool(t *testing.T) {
	pools := parseZpoolList([]byte("rpool\tONLINE\t1000\t400\t600\t7\ntank\tDEGRADED\t2000\t1500\t500\t-\n"))
	if len(pools) != 2 || pools[0].GetFragmentationPct() != 7 || pools[1].GetHealth() != "DEGRADED" {
		t.Fatalf("pools = %v", pools)
	}
	status := `  pool: rpool
 state: ONLINE
  scan: scrub repaired 0B in 00:01:02 with 0 errors on Sun Dec 14 00:25:03 2025
config:

	NAME        STATE     READ WRITE CKSUM
	rpool       ONLINE       0     0     0
	  sda3      ONLINE       0     0     0

errors: No known data errors

  pool: tank
 state: DEGRADED
status: One or more devices could not be used because the label is missing or
	invalid.  Sufficient replicas exist for the pool to continue
  scan: scrub in progress since Mon Dec 15 01:00:00 2025
config:

	NAME        STATE     READ WRITE CKSUM
	tank        DEGRADED     1     2     3
	  mirror-0  DEGRADED     0     0     0
`
	applyZpoolStatus(pools, []byte(status), time.UTC)
	want := time.Date(2025, 12, 14, 0, 25, 3, 0, time.UTC).Unix()
	if pools[0].GetLastScrubEnd() != want || pools[0].GetScrubRunning() {
		t.Fatalf("rpool scan: %v", pools[0])
	}
	if !pools[1].GetScrubRunning() || pools[1].GetReadErrors() != 1 || pools[1].GetChecksumErrors() != 3 ||
		!strings.Contains(pools[1].GetStatus(), "label is missing or invalid.") {
		t.Fatalf("tank: %v", pools[1])
	}
}

// fakeHost answers commands from a table and records what ran.
type fakeHost struct {
	mu    sync.Mutex
	ran   []string
	out   map[string]string
	fail  map[string]error
	tools map[string]bool
	files map[string]bool
}

func (h *fakeHost) collector() *Collector {
	c := New()
	c.look = func(n string) bool { return h.tools[n] }
	c.exists = func(p string) bool { return h.files[p] }
	c.readFile = func(string) ([]byte, error) { return nil, errors.New("absent") }
	c.run = func(_ context.Context, _ []string, name string, args ...string) ([]byte, error) {
		key := strings.TrimSpace(name + " " + strings.Join(args, " "))
		h.mu.Lock()
		defer h.mu.Unlock()
		h.ran = append(h.ran, key)
		return []byte(h.out[key]), h.fail[key]
	}
	c.stream = func(_ context.Context, _ []string, w io.Writer, name string, args ...string) error {
		key := strings.TrimSpace(name + " " + strings.Join(args, " "))
		h.mu.Lock()
		h.ran = append(h.ran, key)
		err := h.fail[key]
		h.mu.Unlock()
		fmt.Fprintln(w, "output of", name)
		return err
	}
	return c
}

func (h *fakeHost) didRun(prefix string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.ran {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	return false
}

type events struct {
	mu  sync.Mutex
	all []*agentv1.Event
}

func (e *events) emit(ev *agentv1.Event) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.all = append(e.all, ev)
	return nil
}

func (e *events) result(t *testing.T) *agentv1.FleetRunResult {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	last := e.all[len(e.all)-1].GetFleetRunResult()
	if last == nil {
		t.Fatalf("last event is not a run result: %v", e.all[len(e.all)-1])
	}
	return last
}

const aptList = "Listing...\nopenssl/stable-security 2 amd64 [upgradable from: 1]\npve-manager/stable 9 all [upgradable from: 8]\n"

func TestUpdatesSkipsWhileDeployingAndKeepsTheLastListOnError(t *testing.T) {
	h := &fakeHost{tools: map[string]bool{"apt-get": true}, out: map[string]string{"apt list --upgradable": aptList}, fail: map[string]error{}}
	c := h.collector()
	busy := true
	c.Busy = func() bool { return busy }
	if u := c.Updates(context.Background(), "n"); u != nil || h.didRun("apt-get update") {
		t.Fatalf("checked during a deploy: %v", u)
	}
	busy = false
	u := c.Updates(context.Background(), "n")
	if u.GetManager() != "apt" || len(u.GetPackages()) != 2 || u.GetError() != "" {
		t.Fatalf("updates: %v", u)
	}
	h.fail["apt-get update -qq"] = errors.New("mirror down")
	u = c.Updates(context.Background(), "n")
	if !strings.Contains(u.GetError(), "mirror down") || len(u.GetPackages()) != 2 {
		t.Fatalf("a failed check lost the last list: %v", u)
	}
	if c.recentUpdates() == nil {
		t.Fatal("a fresh good list is not reused on reconnect")
	}
}

func TestUnsupportedHostReportsNoManager(t *testing.T) {
	h := &fakeHost{tools: map[string]bool{}}
	u := h.collector().Updates(context.Background(), "n")
	if u.GetSupported() || u.GetManager() != "" {
		t.Fatalf("updates: %v", u)
	}
}

func TestApplySecurityOnlyUpgradesJustTheSecurityPackages(t *testing.T) {
	h := &fakeHost{tools: map[string]bool{"apt-get": true}, out: map[string]string{"apt list --upgradable": aptList}, fail: map[string]error{}}
	c := h.collector()
	ev := &events{}
	c.Apply(context.Background(), &agentv1.FleetApplyUpdates{RunId: "r1", SecurityOnly: true}, ev.emit)
	if !h.didRun("apt-get install --only-upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold openssl") {
		t.Fatalf("ran: %v", h.ran)
	}
	if h.didRun("apt-get dist-upgrade") || h.didRun("shutdown") {
		t.Fatalf("ran more than asked: %v", h.ran)
	}
	res := ev.result(t)
	if !res.GetOk() || res.GetRunId() != "r1" || res.GetRebootScheduled() {
		t.Fatalf("result: %v", res)
	}
	var output string
	for _, e := range ev.all {
		output += string(e.GetFleetRunOutput().GetData())
	}
	if !strings.Contains(output, "$ apt-get update") || !strings.Contains(output, "Done.") {
		t.Fatalf("output: %q", output)
	}
}

func TestApplyNamedPackagesUpgradesOnlyPendingOnesInTheList(t *testing.T) {
	h := &fakeHost{tools: map[string]bool{"apt-get": true}, out: map[string]string{"apt list --upgradable": aptList}, fail: map[string]error{}}
	ev := &events{}
	h.collector().Apply(context.Background(), &agentv1.FleetApplyUpdates{RunId: "r1", Packages: []string{"openssl", "not-pending", "bad;name"}}, ev.emit)
	if !h.didRun("apt-get install --only-upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold openssl") {
		t.Fatalf("ran: %v", h.ran)
	}
	if h.didRun("apt-get dist-upgrade") || h.didRun("not-pending") || h.didRun("bad;name") {
		t.Fatalf("ran more than asked: %v", h.ran)
	}
	if !ev.result(t).GetOk() {
		t.Fatal("run failed")
	}
}

func TestApplyAllRebootsOnlyWhenAskedAndNeeded(t *testing.T) {
	h := &fakeHost{tools: map[string]bool{"apt-get": true}, out: map[string]string{"apt list --upgradable": aptList}, fail: map[string]error{}, files: map[string]bool{}}
	c := h.collector()
	ev := &events{}
	c.Apply(context.Background(), &agentv1.FleetApplyUpdates{RunId: "r", Reboot: true}, ev.emit)
	if !h.didRun("apt-get dist-upgrade") || h.didRun("shutdown") || ev.result(t).GetRebootScheduled() {
		t.Fatalf("rebooted without needing to: %v", h.ran)
	}
	h.files["/var/run/reboot-required"] = true
	ev = &events{}
	c.Apply(context.Background(), &agentv1.FleetApplyUpdates{RunId: "r2", Reboot: true}, ev.emit)
	if !h.didRun("shutdown -r +1") || !ev.result(t).GetRebootScheduled() {
		t.Fatalf("no reboot: %v", h.ran)
	}
}

func TestApplyReportsAFailureAndRefusesAConcurrentRun(t *testing.T) {
	h := &fakeHost{tools: map[string]bool{"apt-get": true}, out: map[string]string{"apt list --upgradable": aptList},
		fail: map[string]error{"apt-get update": errors.New("exit status 100")}}
	c := h.collector()
	ev := &events{}
	c.Apply(context.Background(), &agentv1.FleetApplyUpdates{RunId: "r"}, ev.emit)
	if res := ev.result(t); res.GetOk() || !strings.Contains(res.GetError(), "exit status 100") {
		t.Fatalf("result: %v", res)
	}
	c.running = true
	ev = &events{}
	c.Apply(context.Background(), &agentv1.FleetApplyUpdates{RunId: "r2"}, ev.emit)
	if res := ev.result(t); res.GetOk() || res.GetError() != errBusy.Error() {
		t.Fatalf("concurrent: %v", res)
	}
}

func TestScrubOnlyAReportedPool(t *testing.T) {
	h := &fakeHost{tools: map[string]bool{"zpool": true}, out: map[string]string{
		"zpool list -H -p -o name,health,size,alloc,free,frag": "rpool\tONLINE\t1\t1\t0\t0\n",
	}, fail: map[string]error{}}
	c := h.collector()
	ev := &events{}
	c.Scrub(context.Background(), &agentv1.ZfsScrub{RunId: "s", Pool: "rpool"}, ev.emit)
	if ev.result(t).GetOk() || h.didRun("zpool scrub") {
		t.Fatal("scrubbed a pool before any report named it")
	}
	if _, ok := c.Zfs(context.Background(), "n"); !ok {
		t.Fatal("no zfs report")
	}
	for _, bad := range []string{"tank", "-f", "rpool; reboot"} {
		ev = &events{}
		c.Scrub(context.Background(), &agentv1.ZfsScrub{RunId: "s", Pool: bad}, ev.emit)
		if ev.result(t).GetOk() {
			t.Fatalf("scrubbed %q", bad)
		}
	}
	ev = &events{}
	c.Scrub(context.Background(), &agentv1.ZfsScrub{RunId: "s", Pool: "rpool"}, ev.emit)
	if !ev.result(t).GetOk() || !h.didRun("zpool scrub rpool") {
		t.Fatalf("ran: %v", h.ran)
	}
}

func TestChunkerSplitsLargeOutput(t *testing.T) {
	ev := &events{}
	w := newChunker("r", ev.emit)
	_, _ = w.Write([]byte(strings.Repeat("x", chunkBytes*2+10)))
	w.Close()
	var total int
	for _, e := range ev.all {
		d := e.GetFleetRunOutput().GetData()
		if len(d) > chunkBytes {
			t.Fatalf("chunk of %d bytes", len(d))
		}
		total += len(d)
	}
	if total != chunkBytes*2+10 {
		t.Fatalf("total = %d", total)
	}
}
