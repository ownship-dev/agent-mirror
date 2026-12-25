// Mirrors router.Capabilities in the agent: what every supported agent announces in Hello.
// vm_workloads: the agent manages VM guests it already runs (stop, destroy, exec), even on a host
// that can't create new ones. Distinct from guest_vm, which says this host can create them.
// replicas: the agent runs extra replicas and the per-project balancer (BalancerUpdate).
// terraform: the agent plans and applies Terraform stacks (TerraformRun).
// deploy_cancel: the agent serializes work per workload and stops a deploy before it starts (CancelDeploy).
// deploy_force_cancel: it also stops one past PHASE_STARTING when CancelDeploy.force is set.
export const AGENT_CAPABILITIES = [
  'db_query',
  'self_update',
  'adopt',
  'mongo_typed_json',
  'uninstall',
  'vm_workloads',
  'root_password',
  'replicas',
  'terraform',
  'deploy_cancel',
  'deploy_force_cancel',
] as const;

// Announced only where the machine supports them, so their absence never marks an agent outdated.
// fleet_v1 and endpoints_v1 sit here until every agent has them, so older agents aren't marked outdated.
export const OPTIONAL_AGENT_CAPABILITIES = [
  'guest_vm',
  'guest_convert',
  'vm_image_fetch',
  'vm_image_prefetch',
  'fleet_v1',
  'endpoints_v1',
  // Access: the guard in front of protected endpoints, the machine's own shell, and SSH over the live channel.
  'access_v1',
  'host_terminal',
  'ssh_tunnel',
  // Backup: restic jobs on any machine; PBS only where proxmox-backup-client is installed.
  'backup_restic',
  'backup_pbs',
  // Inference: model runs, the OpenAI-compatible router and GPU memory reports.
  'inference',
  // Harbor's private network between machines.
  'mesh_v1',
  // Harbor's own public edge: EdgeStreams and EndpointSpec.edge.
  'edge_v1',
] as const;

export type AgentCapability = (typeof AGENT_CAPABILITIES)[number] | (typeof OPTIONAL_AGENT_CAPABILITIES)[number];

// An agent missing any capability is outdated: features that need the agent refuse it until it
// updates, which it does by itself within the hour.
export function agentIsCurrent(capabilities: readonly string[] | null | undefined): boolean {
  return AGENT_CAPABILITIES.every((c) => capabilities?.includes(c));
}

// Whether the control plane can push an update, rather than wait for the agent's hourly check.
export function agentTakesRemoteUpdate(capabilities: readonly string[] | null | undefined): boolean {
  return capabilities?.includes('self_update') ?? false;
}
