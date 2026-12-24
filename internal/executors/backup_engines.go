package executors

// Scripts run inside the service's container, so passwords stay in its env. Engine ids must
// match packages/core/src/services.ts.
type engineBackup struct {
	dumpScript    string
	restoreScript string
	// Redis has no online restore, so restores replace a file with the workload stopped.
	restoreVolumeFile string
	// verifyScript starts the engine in a scratch container, loads the dump from stdin and
	// prints what it holds on its last line; verifyEnv is that container's environment.
	verifyScript string
	verifyEnv    []string
}

var engineBackups = map[string]engineBackup{
	// Every database on the server, not one: users create their own from the studio. An older
	// single-database dump still restores into POSTGRES_DB, which only older services set.
	"postgres": {
		dumpScript:    `PGPASSWORD="$POSTGRES_PASSWORD" pg_dumpall --clean --if-exists -h 127.0.0.1 -U "${POSTGRES_USER:-postgres}"`,
		restoreScript: `PGPASSWORD="$POSTGRES_PASSWORD" psql -q -h 127.0.0.1 -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-postgres}" -f -`,
		verifyEnv:     []string{"POSTGRES_PASSWORD=verify", "POSTGRES_HOST_AUTH_METHOD=trust"},
		verifyScript: `docker-entrypoint.sh postgres </dev/null >/tmp/server.log 2>&1 & ` +
			`for i in $(seq 180); do pg_isready -q -h 127.0.0.1 -U postgres && break; sleep 1; done; ` +
			`psql -q -h 127.0.0.1 -U postgres -d postgres -f - >/dev/null 2>/tmp/load.log || exit 1; ` +
			`n=$(psql -At -h 127.0.0.1 -U postgres -d postgres -c "select count(*) from pg_database where not datistemplate") || exit 1; ` +
			`echo "$n databases"`,
	},
	"mysql": {
		dumpScript: `export MYSQL_PWD="$MYSQL_ROOT_PASSWORD"; ` +
			`dbs=$(mysql -uroot -N -B -e "select schema_name from information_schema.schemata where schema_name not in ('mysql','information_schema','performance_schema','sys')") || exit 1; ` +
			`if [ -z "$dbs" ]; then echo '-- no user databases'; else mysqldump -uroot --add-drop-database --routines --events --databases $dbs; fi`,
		restoreScript: `MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot`,
		verifyEnv:     []string{"MYSQL_ALLOW_EMPTY_PASSWORD=yes"},
		verifyScript: `docker-entrypoint.sh mysqld </dev/null >/tmp/server.log 2>&1 & ` +
			`for i in $(seq 180); do mysqladmin ping -h127.0.0.1 -uroot --silent && break; sleep 1; done; ` +
			`mysql -h127.0.0.1 -uroot || exit 1; ` +
			`n=$(mysql -h127.0.0.1 -uroot -N -B -e "select count(*) from information_schema.tables where table_schema not in ('mysql','information_schema','performance_schema','sys')") || exit 1; ` +
			`echo "$n tables"`,
	},
	"mongo": {
		dumpScript:    `mongodump --quiet --archive -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD"`,
		restoreScript: `mongorestore --quiet --archive --drop -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD"`,
		verifyScript: `mongod --bind_ip 127.0.0.1 --dbpath /tmp </dev/null >/tmp/server.log 2>&1 & ` +
			`for i in $(seq 180); do mongosh --quiet --eval 1 >/dev/null 2>&1 && break; sleep 1; done; ` +
			`mongorestore --quiet --archive || exit 1; ` +
			`n=$(mongosh --quiet --eval "db.adminCommand({listDatabases:1}).databases.length") || exit 1; ` +
			`echo "$n databases"`,
	},
	"redis": {
		// SAVE is synchronous, so the rdb is a consistent snapshot.
		dumpScript:        `redis-cli -a "$REDIS_PASSWORD" --no-auth-warning SAVE >/dev/null && cat /data/dump.rdb`,
		restoreVolumeFile: "dump.rdb",
		verifyScript: `cat > /tmp/dump.rdb && redis-server --dir /tmp --dbfilename dump.rdb --port 6379 --bind 127.0.0.1 </dev/null >/tmp/server.log 2>&1 & ` +
			`sleep 1; for i in $(seq 120); do [ "$(redis-cli ping 2>/dev/null)" = PONG ] && break; sleep 1; done; ` +
			`n=$(redis-cli dbsize) || exit 1; echo "$n keys"`,
	},
}
