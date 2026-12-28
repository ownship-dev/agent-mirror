package executors

import (
	"context"
	"slices"
	"testing"

	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

func TestLXCResizeGrowsTheDiskOnlyUpward(t *testing.T) {
	pcts := fakePct(t)
	t.Setenv("FAKE_PCT_CONFIG", "rootfs: local-lvm:vm-104-disk-0,size=8G")
	ctx := context.Background()
	if _, err := (lxcGuest{}).Resize(ctx, "104", &agentv1.Resources{DiskGb: 20}); err != nil {
		t.Fatal(err)
	}
	if !hasPct(pcts(), "resize", "104", "rootfs", "20G") {
		t.Fatalf("disk not grown: %v", pcts())
	}
	before := len(pcts())
	if _, err := (lxcGuest{}).Resize(ctx, "104", &agentv1.Resources{DiskGb: 4}); err != nil {
		t.Fatal(err)
	}
	for _, c := range pcts()[before:] {
		if c.argv[0] == "resize" {
			t.Fatalf("shrink attempted: %v", c.argv)
		}
	}
}

func TestVMResizeGrowsToTheRequestedDisk(t *testing.T) {
	_, g := testVMGuest(t)
	calls := vmQM(t, "", nil)
	if _, err := g.Resize(context.Background(), "201", &agentv1.Resources{DiskGb: 40}); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(*calls, func(c []string) bool { return slices.Equal(c, []string{"resize", "201", "scsi0", "40G"}) }) {
		t.Fatalf("disk not grown to 40G: %v", *calls)
	}
}

func TestGuestDiskPrefersTheRequestedSize(t *testing.T) {
	if got := guestDiskGB(&agentv1.Resources{DiskGb: 30}, 8); got != 30 {
		t.Fatalf("got %d", got)
	}
	if got := guestDiskGB(&agentv1.Resources{}, 8); got != 8 {
		t.Fatalf("got %d", got)
	}
	if got := guestDiskGB(nil, 8); got != 8 {
		t.Fatalf("got %d", got)
	}
}
