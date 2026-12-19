// Managed database engines, shared by api and worker so they never drift.

import { DomainError } from './errors.js';

export type ServiceEngine = 'postgres' | 'redis' | 'mysql' | 'mongo';

// The login and database a service was created with; null fields take the engine's defaults.
export interface ServiceLayout {
  dbUser: string | null;
  dbName: string | null;
}

export interface EngineSpec {
  defaultVersion: string;
  image: (version: string) => string;
  port: number;
  mountPath: string;
  env: (password: string) => Record<string, string>;
  args: (password: string) => string[];
  url: (password: string, host: string, port: number, layout: ServiceLayout) => string;
  // Console argv; credentials come from the container's env, never the argv.
  console: string[];
}

export const engines: Record<ServiceEngine, EngineSpec> = {
  postgres: {
    defaultVersion: '16-alpine',
    image: (v) => `postgres:${v}`,
    port: 5432,
    mountPath: '/var/lib/postgresql/data',
    // Only the server: the image's own postgres login and database, nothing created on top.
    env: (pw) => ({ POSTGRES_PASSWORD: pw, POSTGRES_USER: 'postgres' }),
    args: () => [],
    url: (pw, host, port, l) => `postgresql://${l.dbUser ?? 'postgres'}:${pw}@${host}:${port}/${l.dbName ?? 'postgres'}`,
    // The image's pg_hba trusts local socket connections; older services log in as ownship.
    console: ['sh', '-c', 'exec psql -U "${POSTGRES_USER:-postgres}" "${POSTGRES_DB:-${POSTGRES_USER:-postgres}}"'],
  },
  redis: {
    defaultVersion: '7-alpine',
    image: (v) => `redis:${v}`,
    port: 6379,
    mountPath: '/data',
    // Not read by the image; lets in-container tools read the password from env.
    env: (pw) => ({ REDIS_PASSWORD: pw }),
    args: (pw) => ['redis-server', '--requirepass', pw],
    url: (pw, host, port) => `redis://:${pw}@${host}:${port}`,
    console: ['sh', '-c', 'REDISCLI_AUTH="$REDIS_PASSWORD" exec redis-cli'],
  },
  mysql: {
    defaultVersion: '8',
    image: (v) => `mysql:${v}`,
    port: 3306,
    mountPath: '/var/lib/mysql',
    env: (pw) => ({ MYSQL_ROOT_PASSWORD: pw }),
    args: () => [],
    url: (pw, host, port, l) => `mysql://root:${pw}@${host}:${port}${l.dbName ? `/${l.dbName}` : ''}`,
    // Unquoted so an unset MYSQL_DATABASE adds no argument.
    console: ['sh', '-c', 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mysql -u root $MYSQL_DATABASE'],
  },
  mongo: {
    defaultVersion: '7',
    image: (v) => `mongo:${v}`,
    port: 27017,
    mountPath: '/data/db',
    env: (pw) => ({ MONGO_INITDB_ROOT_USERNAME: 'root', MONGO_INITDB_ROOT_PASSWORD: pw }),
    args: () => [],
    url: (pw, host, port) => `mongodb://root:${pw}@${host}:${port}`,
    // Expands inside the container's shell.
    console: ['sh', '-c', 'exec mongosh --quiet "mongodb://root:${MONGO_INITDB_ROOT_PASSWORD}@127.0.0.1:27017/admin"'],
  },
};

// Throws a typed error for an unknown type instead of returning undefined.
export function engineFor(type: string): EngineSpec {
  const spec = engines[type as ServiceEngine];
  if (!spec) throw new DomainError('INVALID_STATE', `unknown service engine: ${type}`);
  return spec;
}
