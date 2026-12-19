package fleet

import (
	"bufio"
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// Caps keep a pathological host from producing a report the gateway refuses whole.
const (
	maxDisks      = 256
	maxInterfaces = 512
	maxAddresses  = 64
	maxPackages   = 5000
	maxPools      = 256
	maxField      = 256
)

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > maxField {
		return s[:maxField]
	}
	return s
}

type osRelease struct{ id, name, version string }

func parseOSRelease(b []byte) osRelease {
	var r osRelease
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			r.id = clip(v)
		case "PRETTY_NAME":
			r.name = clip(v)
		case "VERSION_ID":
			r.version = clip(v)
		}
	}
	return r
}

type cpuInfo struct {
	model          string
	cores, threads uint32
}

// Cores are distinct (physical id, core id) pairs; a host that reports neither counts threads.
func parseCPUInfo(b []byte) cpuInfo {
	var c cpuInfo
	cores := map[string]struct{}{}
	var phys, core string
	flush := func() {
		if core != "" {
			cores[phys+"/"+core] = struct{}{}
		}
		phys, core = "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "processor":
			c.threads++
		case "model name", "Model":
			if c.model == "" {
				c.model = clip(v)
			}
		case "physical id":
			phys = v
		case "core id":
			core = v
		}
	}
	flush()
	c.cores = uint32(len(cores))
	if c.cores == 0 {
		c.cores = c.threads
	}
	return c
}

func parseMemTotal(b []byte) uint64 {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseUint(f[1], 10, 64)
			return kb * 1024
		}
	}
	return 0
}

// flexible reads a value lsblk prints as a number, a bool or a string depending on its version.
type flexible string

func (f *flexible) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*f = flexible(s)
		return nil
	}
	*f = flexible(strings.Trim(string(b), `"`))
	return nil
}

func (f flexible) uint() uint64 { n, _ := strconv.ParseUint(string(f), 10, 64); return n }
func (f flexible) bool() bool   { return f == "true" || f == "1" }

// parseLsblk keeps whole disks; `lsblk -J -b -d -o NAME,MODEL,SERIAL,SIZE,ROTA,TRAN,TYPE`.
func parseLsblk(b []byte) []*agentv1.BlockDevice {
	var out struct {
		Blockdevices []struct {
			Name, Model, Serial, Tran, Type flexible
			Size, Rota                      flexible
		} `json:"blockdevices"`
	}
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	var disks []*agentv1.BlockDevice
	for _, d := range out.Blockdevices {
		if d.Type != "disk" || strings.HasPrefix(string(d.Name), "zd") || len(disks) == maxDisks {
			continue
		}
		disks = append(disks, &agentv1.BlockDevice{
			Name:       clip(string(d.Name)),
			Model:      clip(string(d.Model)),
			Serial:     clip(string(d.Serial)),
			SizeBytes:  d.Size.uint(),
			Rotational: d.Rota.bool(),
			Transport:  clip(string(d.Tran)),
		})
	}
	return disks
}

// parseIPAddr reads `ip -j -d addr`; speed comes from sysfs, so the caller fills it.
func parseIPAddr(b []byte) []*agentv1.NetInterface {
	var links []struct {
		Ifname    string `json:"ifname"`
		Address   string `json:"address"`
		Operstate string `json:"operstate"`
		Mtu       uint32 `json:"mtu"`
		Master    string `json:"master"`
		Linkinfo  struct {
			InfoKind string `json:"info_kind"`
			InfoData struct {
				ID uint32 `json:"id"`
			} `json:"info_data"`
		} `json:"linkinfo"`
		AddrInfo []struct {
			Local     string `json:"local"`
			Prefixlen int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if json.Unmarshal(b, &links) != nil {
		return nil
	}
	var out []*agentv1.NetInterface
	for _, l := range links {
		if l.Ifname == "lo" || len(out) == maxInterfaces {
			continue
		}
		// Guests' tap and veth devices come and go with every workload.
		if strings.HasPrefix(l.Ifname, "veth") || strings.HasPrefix(l.Ifname, "tap") || strings.HasPrefix(l.Ifname, "fwbr") ||
			strings.HasPrefix(l.Ifname, "fwpr") || strings.HasPrefix(l.Ifname, "fwln") {
			continue
		}
		n := &agentv1.NetInterface{
			Name:   clip(l.Ifname),
			Mac:    clip(l.Address),
			State:  strings.ToLower(clip(l.Operstate)),
			Master: clip(l.Master),
			Kind:   clip(l.Linkinfo.InfoKind),
			Mtu:    l.Mtu,
		}
		if n.Kind == "vlan" {
			n.VlanId = l.Linkinfo.InfoData.ID
		}
		for _, a := range l.AddrInfo {
			if a.Local == "" || len(n.Addresses) == maxAddresses {
				continue
			}
			n.Addresses = append(n.Addresses, a.Local+"/"+strconv.Itoa(a.Prefixlen))
		}
		out = append(out, n)
	}
	return out
}

// parseAptUpgradable reads `apt list --upgradable`:
// "openssl/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]".
func parseAptUpgradable(b []byte) []*agentv1.PackageUpdate {
	var out []*agentv1.PackageUpdate
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		name, rest, ok := strings.Cut(line, "/")
		if !ok || strings.Contains(name, " ") || len(out) == maxPackages {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 2 {
			continue
		}
		origin := f[0]
		p := &agentv1.PackageUpdate{
			Name:       clip(name),
			NewVersion: clip(f[1]),
			Origin:     clip(origin),
			Security:   isSecurityOrigin(origin),
		}
		if i := strings.Index(line, "upgradable from: "); i >= 0 {
			p.CurrentVersion = clip(strings.TrimSuffix(line[i+len("upgradable from: "):], "]"))
		}
		out = append(out, p)
	}
	return out
}

// An origin is a comma-separated list of suites, e.g. "jammy-updates,jammy-security".
func isSecurityOrigin(origin string) bool {
	for _, s := range strings.Split(origin, ",") {
		if strings.HasSuffix(s, "-security") {
			return true
		}
	}
	return false
}

// parseDnfCheckUpdate reads `dnf -q check-update`: "openssl-libs.x86_64  1:3.0.7-27.el9  baseos".
func parseDnfCheckUpdate(b []byte) []*agentv1.PackageUpdate {
	var out []*agentv1.PackageUpdate
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// Continuation lines and the "Obsoleting Packages" section don't have three columns.
		if len(f) != 3 || strings.HasSuffix(f[0], ":") || len(out) == maxPackages {
			continue
		}
		dot := strings.LastIndex(f[0], ".")
		if dot <= 0 {
			continue
		}
		out = append(out, &agentv1.PackageUpdate{Name: clip(f[0][:dot]), NewVersion: clip(f[1]), Origin: clip(f[2])})
	}
	return out
}

// markDnfSecurity flags the updates `dnf -q updateinfo list --security` names: "RHSA-… Important/Sec. nvr".
func markDnfSecurity(pkgs []*agentv1.PackageUpdate, b []byte) {
	nvrs := map[string]struct{}{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 3 {
			nvrs[f[len(f)-1]] = struct{}{}
		}
	}
	for _, p := range pkgs {
		for nvr := range nvrs {
			if rest, ok := strings.CutPrefix(nvr, p.Name+"-"); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
				p.Security = true
				break
			}
		}
	}
}

// parseZpoolList reads `zpool list -H -p -o name,health,size,alloc,free,frag`.
func parseZpoolList(b []byte) []*agentv1.ZfsPool {
	var out []*agentv1.ZfsPool
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 6 || len(out) == maxPools {
			continue
		}
		num := func(s string) uint64 { n, _ := strconv.ParseUint(strings.TrimSuffix(s, "%"), 10, 64); return n }
		out = append(out, &agentv1.ZfsPool{
			Name:             clip(f[0]),
			Health:           clip(f[1]),
			SizeBytes:        num(f[2]),
			AllocatedBytes:   num(f[3]),
			FreeBytes:        num(f[4]),
			FragmentationPct: uint32(num(f[5])),
		})
	}
	return out
}

var scrubDone = regexp.MustCompile(`scrub repaired \S+ in \S+ with (\d+) errors on (.+)$`)

// applyZpoolStatus fills scrub state, the status line and error counters from `zpool status -p`.
func applyZpoolStatus(pools []*agentv1.ZfsPool, b []byte, loc *time.Location) {
	byName := map[string]*agentv1.ZfsPool{}
	for _, p := range pools {
		byName[p.Name] = p
	}
	var cur *agentv1.ZfsPool
	var inStatus bool
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if k, v, ok := strings.Cut(trimmed, ":"); ok && !strings.Contains(k, " ") && k != "" {
			inStatus = false
			v = strings.TrimSpace(v)
			switch k {
			case "pool":
				cur = byName[v]
				continue
			case "status":
				if cur != nil {
					cur.Status = v
					inStatus = true
				}
				continue
			case "scan":
				if cur == nil {
					continue
				}
				if strings.Contains(v, "scrub in progress") {
					cur.ScrubRunning = true
				} else if m := scrubDone.FindStringSubmatch(v); m != nil {
					cur.LastScrubErrors, _ = strconv.ParseUint(m[1], 10, 64)
					if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", strings.Join(strings.Fields(m[2]), " "), loc); err == nil {
						cur.LastScrubEnd = t.Unix()
					}
				}
				continue
			}
		}
		if cur == nil {
			continue
		}
		if inStatus && strings.HasPrefix(line, "\t") && trimmed != "" && !strings.HasPrefix(trimmed, "NAME") {
			if len(cur.Status) < 2000 {
				cur.Status += " " + trimmed
			}
			continue
		}
		// The pool's own row in the config table carries its error counters.
		f := strings.Fields(trimmed)
		if len(f) >= 5 && f[0] == cur.Name {
			cur.ReadErrors, _ = strconv.ParseUint(f[2], 10, 64)
			cur.WriteErrors, _ = strconv.ParseUint(f[3], 10, 64)
			cur.ChecksumErrors, _ = strconv.ParseUint(f[4], 10, 64)
		}
	}
	for _, p := range pools {
		if len(p.Status) > 2000 {
			p.Status = p.Status[:2000]
		}
	}
}
