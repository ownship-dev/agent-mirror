import { ARCHES, type Arch } from './arch.js';
import { VM_IMAGE_ID_RE, type VmImageInfo } from './guest-kind.js';

// Mirrors vmfetch.Hosts in the agent, which refuses any other host whatever the catalogue says.
export const VM_IMAGE_HOSTS = [
  'cloud-images.ubuntu.com',
  'cloud.debian.org',
  'repo.almalinux.org',
  'dl.rockylinux.org',
  'cloud.centos.org',
  'dl.fedoraproject.org',
  'download.fedoraproject.org',
] as const;

// Announced by an agent that downloads catalogue images and accepts images from a link.
export const VM_IMAGE_FETCH_CAPABILITY = 'vm_image_fetch';
// Announced by an agent that downloads a catalogue image on request, before a VM needs it.
export const VM_IMAGE_PREFETCH_CAPABILITY = 'vm_image_prefetch';

export const VM_IMAGE_FAMILY_RE = /^[a-z0-9-]{1,24}$/;
export const VM_IMAGE_SIGNING_KEY_MAX = 64 * 1024;

export interface VmImageCatalogEntry {
  id: string;
  label: string;
  family: string;
  arch: Arch;
  imageUrl: string;
  checksumUrl: string;
  signatureUrl: string | null;
  signingKey: string | null;
  enabled: boolean;
  sortOrder: number;
}

export function machineFetchesVmImages(capabilities: readonly string[] | null | undefined): boolean {
  return capabilities?.includes(VM_IMAGE_FETCH_CAPABILITY) ?? false;
}

export function machinePrefetchesVmImages(capabilities: readonly string[] | null | undefined): boolean {
  return capabilities?.includes(VM_IMAGE_PREFETCH_CAPABILITY) ?? false;
}

// The problem with a catalogue URL, or null. The agent re-checks the same rules before it dials.
export function vmImageUrlProblem(raw: string, what: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return `${what} is not a URL`;
  }
  if (u.protocol !== 'https:') return `${what} must use https`;
  if (u.username || u.password) return `${what} must not carry credentials`;
  if (u.port && u.port !== '443') return `${what} must use the default https port`;
  if (!(VM_IMAGE_HOSTS as readonly string[]).includes(u.hostname.toLowerCase())) {
    return `${what} must be on ${VM_IMAGE_HOSTS.join(', ')}`;
  }
  if (raw.length > 2048) return `${what} is too long`;
  return null;
}

// Every rule a catalogue entry has to meet before it is saved.
export function vmImageCatalogProblem(e: Omit<VmImageCatalogEntry, 'enabled' | 'sortOrder' | 'arch'> & { arch?: string }): string | null {
  if (!VM_IMAGE_ID_RE.test(e.id)) return 'id must be lowercase letters, digits, dots, dashes or underscores';
  if (e.arch !== undefined && !(ARCHES as readonly string[]).includes(e.arch)) return `arch must be ${ARCHES.join(' or ')}`;
  if (!e.label.trim() || e.label.length > 80) return 'label must be 1 to 80 characters';
  if (!VM_IMAGE_FAMILY_RE.test(e.family)) return 'family must be lowercase letters, digits or dashes';
  const bad =
    vmImageUrlProblem(e.imageUrl, 'the image URL') ??
    vmImageUrlProblem(e.checksumUrl, 'the checksum URL') ??
    (e.signatureUrl ? vmImageUrlProblem(e.signatureUrl, 'the signature URL') : null);
  if (bad) return bad;
  const file = new URL(e.imageUrl).pathname.split('/').pop() ?? '';
  if (!file) return 'the image URL must name a file';
  if (e.signingKey) {
    if (e.signingKey.length > VM_IMAGE_SIGNING_KEY_MAX) return 'the signing key is too large';
    if (!e.signingKey.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----')) return 'the signing key must be an armored OpenPGP public key';
  }
  return null;
}

// What a machine can boot: its reported images, then catalogue entries it would download. An
// entry for another architecture is left out; with the arch unknown (an older agent) all show.
export function mergeVmImages(
  reported: readonly VmImageInfo[],
  catalog: readonly (Pick<VmImageCatalogEntry, 'id' | 'label' | 'family'> & { arch?: Arch })[],
  canFetch: boolean,
  machineArch: Arch | null = null,
): VmImageInfo[] {
  const out = [...reported];
  for (const c of catalog) {
    if (out.some((i) => i.id === c.id)) continue;
    if (machineArch && (c.arch ?? 'amd64') !== machineArch) continue;
    out.push({
      id: c.id,
      label: c.label,
      family: c.family,
      sizeBytes: 0,
      sha256: '',
      usable: canFetch,
      reason: canFetch ? '' : 'Update the agent to download catalogue images.',
      source: 'available',
      expiresAt: null,
    });
  }
  return out;
}

// RHEL images come only from the owner, so they need the org's Red Hat subscription to boot.
export const isRhelFamily = (family: string): boolean => family === 'rhel';

// queued and removing are set by the api; the agent reports the rest.
export const VM_IMAGE_FETCH_STATES = ['queued', 'downloading', 'verifying', 'done', 'failed', 'removing'] as const;
export type VmImageFetchState = (typeof VM_IMAGE_FETCH_STATES)[number];

export interface VmImageFetch {
  imageId: string;
  state: VmImageFetchState;
  bytesDone: number;
  bytesTotal: number;
  error: string;
  updatedAt: string;
}

// A fetch entry outlives the longest download the agent allows (3h).
export const VM_IMAGE_FETCH_TTL_SECONDS = 4 * 60 * 60;

// The agent reports progress, so each field is bounded before it is stored.
export function sanitizeVmImageFetch(raw: {
  imageId: string;
  state: string;
  bytesDone: bigint | number;
  bytesTotal: bigint | number;
  error: string;
}): VmImageFetch | null {
  if (!VM_IMAGE_ID_RE.test(raw.imageId)) return null;
  if (!(VM_IMAGE_FETCH_STATES as readonly string[]).includes(raw.state)) return null;
  const n = (v: bigint | number) => {
    const x = Number(v);
    return Number.isFinite(x) && x > 0 ? Math.floor(x) : 0;
  };
  return {
    imageId: raw.imageId,
    state: raw.state as VmImageFetchState,
    bytesDone: n(raw.bytesDone),
    bytesTotal: n(raw.bytesTotal),
    // A link can carry a token; the agent scrubs it, and so does this.
    error: raw.error.replace(/\b[a-z][a-z0-9+.-]*:\/\/\S+/gi, '[link]').slice(0, 500),
    updatedAt: new Date().toISOString(),
  };
}

const GNU_LINE = /^([0-9a-fA-F]{64}|[0-9a-fA-F]{128})\s+\*?(\S+)$/;
const BSD_LINE = /^(SHA256|SHA512)\s*\((.+)\)\s*=\s*([0-9a-fA-F]+)$/;

// Port of the agent's vmfetch.FindExpected: the digest a checksum file lists for `name`.
export function findImageChecksum(file: string, name: string): { algo: 'sha256' | 'sha512'; hex: string } | { error: string } {
  let found: { algo: 'sha256' | 'sha512'; hex: string } | null = null;
  for (const raw of file.split('\n')) {
    const line = raw.trim();
    let algo: 'sha256' | 'sha512';
    let listed: string;
    let sum: string;
    const bsd = BSD_LINE.exec(line);
    const gnu = bsd ? null : GNU_LINE.exec(line);
    if (bsd) {
      algo = bsd[1] === 'SHA256' ? 'sha256' : 'sha512';
      listed = bsd[2]!;
      sum = bsd[3]!;
      if (sum.length !== (algo === 'sha256' ? 64 : 128)) continue;
    } else if (gnu) {
      sum = gnu[1]!;
      listed = gnu[2]!;
      algo = sum.length === 128 ? 'sha512' : 'sha256';
    } else {
      continue;
    }
    if (listed.replace(/^\.\//, '').split('/').pop() !== name) continue;
    const e = { algo, hex: sum.toLowerCase() };
    if (found && (found.algo !== e.algo || found.hex !== e.hex)) {
      return { error: `the checksum file lists ${name} twice with different digests` };
    }
    found = e;
  }
  return found ?? { error: `the checksum file has no line for ${name}` };
}

export const imageFileName = (imageUrl: string): string => new URL(imageUrl).pathname.split('/').pop() ?? '';
