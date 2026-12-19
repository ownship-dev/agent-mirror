// Curated Proxmox base OS catalogue (browser-safe). Keep in sync with
// apps/agent/internal/executors/baseos.go.

export const BASE_OS_IDS = [
  'debian-12',
  'debian-13',
  'ubuntu-22.04',
  'ubuntu-24.04',
  'centos-9-stream',
  'centos-10-stream',
] as const;

export type BaseOsId = (typeof BASE_OS_IDS)[number];

export type BaseOsFamily = 'debian' | 'ubuntu' | 'rhel';

export interface BaseOsOption {
  id: BaseOsId;
  label: string;
  family: BaseOsFamily;
  // pveam template prefix, resolved to the newest patch version.
  templatePrefix: string;
}

export const BASE_OS_OPTIONS: readonly BaseOsOption[] = [
  { id: 'debian-12', label: 'Debian 12 (Bookworm)', family: 'debian', templatePrefix: 'debian-12-standard' },
  { id: 'debian-13', label: 'Debian 13 (Trixie)', family: 'debian', templatePrefix: 'debian-13-standard' },
  { id: 'ubuntu-22.04', label: 'Ubuntu 22.04 LTS', family: 'ubuntu', templatePrefix: 'ubuntu-22.04-standard' },
  { id: 'ubuntu-24.04', label: 'Ubuntu 24.04 LTS', family: 'ubuntu', templatePrefix: 'ubuntu-24.04-standard' },
  { id: 'centos-9-stream', label: 'CentOS Stream 9', family: 'rhel', templatePrefix: 'centos-9-stream-default' },
  { id: 'centos-10-stream', label: 'CentOS Stream 10', family: 'rhel', templatePrefix: 'centos-10-stream-default' },
];

export const DEFAULT_BASE_OS: BaseOsId = 'debian-12';

// What a Proxmox LXC is built from: a golden template to clone (vmid), a vztmpl volid
// (template), or a curated OS. Exactly one, so it is stored as one value.
export type ProjectBase =
  | { kind: 'vmid'; value: string }
  | { kind: 'template'; value: string }
  | { kind: 'os'; value: BaseOsId };

// The api's three optional inputs, in their order of precedence; null leaves it to the agent.
export function projectBase(input: { templateVmid?: string; baseTemplate?: string; baseOs?: BaseOsId }): ProjectBase | null {
  if (input.templateVmid) return { kind: 'vmid', value: input.templateVmid };
  if (input.baseTemplate) return { kind: 'template', value: input.baseTemplate };
  return input.baseOs ? { kind: 'os', value: input.baseOs } : null;
}

// The Deploy command's fields, one of which is set.
export function baseCommandFields(base: ProjectBase | null): { templateVmid: string; baseTemplate: string; baseOs: string } {
  return {
    templateVmid: base?.kind === 'vmid' ? base.value : '',
    baseTemplate: base?.kind === 'template' ? base.value : '',
    baseOs: base?.kind === 'os' ? base.value : '',
  };
}
