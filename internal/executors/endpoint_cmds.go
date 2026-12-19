package executors

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/ownship/agent/internal/endpoint"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// endpointKey is the workload's id for a workload endpoint, so its routes are the ones the
// deploy made; a host-port endpoint has no workload and goes by its own id.
func endpointKey(spec *agentv1.EndpointSpec) string {
	if w := spec.GetWorkloadId(); w != "" {
		return w
	}
	return spec.GetId()
}

// EndpointUpdate applies a spec to a running workload or a port on this machine.
func (d *Deployer) EndpointUpdate(ctx context.Context, cmd *agentv1.EndpointUpdate, emit Emit) error {
	spec := cmd.GetSpec()
	res := &agentv1.EndpointResult{RequestId: cmd.GetRequestId(), EndpointId: spec.GetId()}
	err := d.endpointUpdate(ctx, spec, res)
	if err != nil {
		res.Error = err.Error()
	}
	res.Ok = err == nil
	if e := emit(&agentv1.Event{Payload: &agentv1.Event_EndpointResult{EndpointResult: res}}); e != nil {
		return e
	}
	return err
}

func (d *Deployer) endpointUpdate(ctx context.Context, spec *agentv1.EndpointSpec, res *agentv1.EndpointResult) error {
	key := endpointKey(spec)
	if key == "" {
		return errors.New("endpoint has neither a workload nor an id")
	}
	var direct string
	var health *agentv1.HealthcheckConfig
	if w := spec.GetWorkloadId(); w != "" {
		u, ok := d.services.get(w)
		if !ok {
			return fmt.Errorf("workload %s is not running; the endpoint applies on its next deploy", w)
		}
		direct = u
		_, health, _ = d.endpoints.Last(key)
	} else {
		u, err := endpoint.HostURL(spec.GetHostTarget(), endpoint.LocalIPs)
		if err != nil {
			return err
		}
		direct = u
		// No workload to wake.
		spec.Wake = false
	}
	log := slog.With("endpoint", spec.GetId())
	out, err := d.endpoints.Apply(ctx, key, spec, direct, health, func(stream agentv1.LogStream, msg string) {
		log.Info(msg, "stream", stream.String())
	}, func(string) error { return ctx.Err() })
	if err != nil {
		return err
	}
	res.Url, res.LanCaPem = out.URL, out.LanCA
	return nil
}

// EndpointRemove takes an endpoint's routes down; the workload keeps running.
func (d *Deployer) EndpointRemove(ctx context.Context, cmd *agentv1.EndpointRemove, emit Emit) error {
	key := endpointKey(cmd.GetLast())
	if key == "" {
		key = cmd.GetEndpointId()
	}
	err := d.endpoints.Remove(ctx, key, cmd.GetLast())
	res := &agentv1.EndpointResult{RequestId: cmd.GetRequestId(), EndpointId: cmd.GetEndpointId(), Ok: err == nil, Removed: err == nil}
	if err != nil {
		res.Error = err.Error()
	}
	if e := emit(&agentv1.Event{Payload: &agentv1.Event_EndpointResult{EndpointResult: res}}); e != nil {
		return e
	}
	return err
}
