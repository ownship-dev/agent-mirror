package router

import (
	"context"
	"time"

	"github.com/ownship/agent/internal/executors"
	agentv1 "github.com/ownship/agent/internal/gen/ownship/agent/v1"
)

// InferenceRunner is internal/inference's Fronts; an interface so the router tests can fake it.
type InferenceRunner interface {
	Run(ctx context.Context, run *agentv1.ModelRun) error
	Stop(ctx context.Context, stop *agentv1.ModelStop) error
	ApplyKeys(keys *agentv1.InferenceKeys) bool
}

// A first run downloads the weights, which can take hours on a slow line.
var modelRunTimeout = 6 * time.Hour

// handleInference runs an Inference command; false means cmd is not one.
func (r *Router) handleInference(ctx context.Context, cmd *agentv1.Command, emit executors.Emit) bool {
	var res *agentv1.ModelResult
	switch p := cmd.GetPayload().(type) {
	case *agentv1.Command_ModelRun:
		res = &agentv1.ModelResult{RequestId: p.ModelRun.GetRequestId(), WorkloadId: p.ModelRun.GetWorkloadId(), Error: "this agent can't run models"}
		if r.Inference != nil {
			c, cancel := context.WithTimeout(ctx, modelRunTimeout)
			err := r.Inference.Run(c, p.ModelRun)
			cancel()
			res.Ok, res.Error = err == nil, errString(err)
		}
	case *agentv1.Command_ModelStop:
		res = &agentv1.ModelResult{RequestId: p.ModelStop.GetRequestId(), WorkloadId: p.ModelStop.GetWorkloadId(), Error: "this agent can't run models"}
		if r.Inference != nil {
			c, cancel := context.WithTimeout(ctx, commandTimeout)
			err := r.Inference.Stop(c, p.ModelStop)
			cancel()
			res.Ok, res.Error = err == nil, errString(err)
		}
	case *agentv1.Command_InferenceKeys:
		if r.Inference != nil {
			r.Inference.ApplyKeys(p.InferenceKeys)
		}
		return true
	default:
		return false
	}
	_ = emit(&agentv1.Event{Payload: &agentv1.Event_ModelResult{ModelResult: res}})
	return true
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
