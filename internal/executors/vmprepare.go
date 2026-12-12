package executors

import (
	"context"
	"fmt"
)

// PrepareGuest fetches a first VM deploy's image and imports its template; announce runs only
// when that work is still to do. A workload that already has a guest is left to Run.
func (o *ProxmoxLXC) PrepareGuest(ctx context.Context, spec RunSpec, announce func() error) error {
	if normalizeGuestKind(spec.GuestKind) != GuestVM || o.guestConflict(spec.WorkloadID) != nil {
		return nil
	}
	if _, ok := o.guestFor(spec.WorkloadID); ok {
		return nil
	}
	if err := o.vmRefusal(ctx, spec); err != nil {
		return err
	}
	return o.prepareVMBase(ctx, spec, announce)
}

func (o *ProxmoxLXC) prepareVMBase(ctx context.Context, spec RunSpec, announce func() error) error {
	if o.vmBaseReady(ctx, spec.VmImage) {
		return nil
	}
	if err := announce(); err != nil {
		return err
	}
	img, err := o.resolveVMImage(ctx, spec.VmImage, spec.VmImageSource, spec.LogLine)
	if err != nil {
		return err
	}
	if err := rhelNeedsSubscription(img, spec); err != nil {
		return err
	}
	_, err = o.ensureVMBase(ctx, img, spec.LogLine)
	return err
}

// vmBaseReady is true when the image's template is recorded and still a VM template in Proxmox.
func (o *ProxmoxLXC) vmBaseReady(ctx context.Context, imageID string) bool {
	if o.vms == nil {
		return false
	}
	b, ok := o.vms.base(imageID)
	if !ok {
		return false
	}
	all, err := clusterGuests(ctx)
	if err != nil {
		return false
	}
	g, ok := all[b.Vmid]
	return ok && g.is(GuestVM) && g.Base
}

func rhelNeedsSubscription(img vmImageFile, spec RunSpec) error {
	if img.Info.GetFamily() == "rhel" && spec.RhelSubscription.GetActivationKey() == "" {
		return fmt.Errorf("VM image %s is RHEL, which needs a Red Hat subscription in the Keychain", spec.VmImage)
	}
	return nil
}
