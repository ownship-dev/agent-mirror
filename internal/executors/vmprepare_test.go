package executors

import (
	"context"
	"testing"
)

func countAnnounce(n *int) func() error {
	return func() error { *n++; return nil }
}

func TestPrepareVMBaseStaysQuietWhenTheTemplateIsReady(t *testing.T) {
	o := vmProxmox(t)
	_ = o.vms.setBase("debian-12", vmBase{Vmid: "9000", Sha256: "aa"})
	fakeClusterGuests(t, `[{"vmid":9000,"type":"qemu","tags":"ownship-base"}]`, nil)
	calls := fakeQM(t, importReply)
	n := 0
	if err := o.prepareVMBase(context.Background(), RunSpec{WorkloadID: "w", VmImage: "debian-12", LogLine: noLog}, countAnnounce(&n)); err != nil {
		t.Fatal(err)
	}
	if n != 0 || len(*calls) != 0 {
		t.Fatalf("announced %d, qm %v", n, *calls)
	}
}

func TestPrepareVMBaseAnnouncesWhenTheTemplateIsMissing(t *testing.T) {
	o := vmProxmox(t)
	_ = o.vms.setBase("debian-12", vmBase{Vmid: "9000", Sha256: "aa"})
	fakeClusterGuests(t, `[]`, nil)
	fakeQM(t, importReply)
	n := 0
	err := o.prepareVMBase(context.Background(), RunSpec{WorkloadID: "w", VmImage: "debian-12", LogLine: noLog}, countAnnounce(&n))
	// The image is absent, so resolving it fails; how depends on who runs the test.
	if n != 1 || err == nil {
		t.Fatalf("announced %d, err %v", n, err)
	}
}

func TestPrepareGuestLeavesLXCsAndExistingGuestsToRun(t *testing.T) {
	o := vmProxmox(t)
	n := 0
	if err := o.PrepareGuest(context.Background(), RunSpec{WorkloadID: "w", LogLine: noLog}, countAnnounce(&n)); err != nil {
		t.Fatal(err)
	}
	_ = o.vms.set("vm-app", vmWorkload{Vmid: "201"})
	spec := RunSpec{WorkloadID: "vm-app", GuestKind: GuestVM, VmImage: "debian-12", LogLine: noLog}
	if err := o.PrepareGuest(context.Background(), spec, countAnnounce(&n)); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("announced %d", n)
	}
}

func TestPrepareGuestRefusesBeforeAnnouncing(t *testing.T) {
	o := vmProxmox(t)
	n := 0
	spec := RunSpec{WorkloadID: "w", GuestKind: GuestVM, VmImage: "debian-12", BaseTemplate: "debian", LogLine: noLog}
	if err := o.PrepareGuest(context.Background(), spec, countAnnounce(&n)); err == nil || n != 0 {
		t.Fatalf("announced %d, err %v", n, err)
	}
}
