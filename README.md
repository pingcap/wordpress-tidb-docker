# WordPress with TiDB

A local HTTPS WordPress deployment backed by a **dedicated TiDB database and account**. Only `https://localhost:8443` is published, on `127.0.0.1`. WordPress itself has no published port. Finish installation locally before designing a public deployment.

## Requirements

- Docker Engine **28 or later**, with its normal firewall rules enabled, and Docker Compose v2, installed from [Docker's official instructions](https://docs.docker.com/engine/install/). The isolated gateway mode requires Engine 28+. Run `sh install.sh` to check the installed engine before setup.
- Python 3.9 or later for local configuration generation.
- A TiDB DNS hostname with a certificate issued by the database CA you configure and an account allowed to create a dedicated database/user. Literal IP addresses and the reserved Compose names `wordpress`, `proxy`, `db-relay`, `database-gateway` are rejected.

`sh install.sh` only checks prerequisites. It does not install packages, fetch signing keys, or run commands as root.

## Configure and start

1. Clone this repository and its pinned submodule:

   ```sh
   git submodule update --init --recursive
   python3 scripts/setup.py
   python3 scripts/setup.py --database-ca /path/to/database-ca.pem
   ```

   Setup generates unique project, database and table-prefix names, eight independent signing keys, and a random database password. It refuses to overwrite existing settings. It never prints secrets. Setup records your numeric UID as `WORDPRESS_SECRET_SOURCE_UID`. If you use rootless Docker, set this to `0` when the engine maps your host account to container root. For remapped engines, the source owner must be mapped into the container; keep the source files owner-only.

   Obtain the current CA certificate from your database provider or administrator. The second command stores the CA and creates a separate audit HMAC key in the private secrets directory. Existing deployments can run the second command directly before upgrading. Keep the audit key in the encrypted deployment backup so that audit identifiers remain comparable.

2. Set `TIDB_HOST` and `TIDB_USER` in `.env`. Keep the generated database name and table prefix. Database names must contain letters/numbers only, avoiding wildcard semantics in database grants. Each installation needs a separate database and account; a prefix alone is not an isolation boundary.

3. In TiDB's administrative console, create the generated database and a dedicated account using the password in `secrets/db_password`. Grant only `SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX, REFERENCES` on that database's tables. Require SSL for that account where supported. Do not grant global privileges, roles, access to other databases, or `GRANT OPTION`. Restrict allowed source addresses to the deployment's egress addresses. The database account is used for both initial schema creation and subsequent WordPress migrations.

   The runtime rejects `root`/`*.root` identities, shared `test` databases, default `wp_` prefixes, and accounts whose effective direct grants extend beyond the configured schema. Role-based grants deliberately fail closed. Never copy a cluster administrator password into the application.

4. Build and start:

   ```sh
   docker compose config --quiet
   docker compose up --build -d
   docker compose ps
   ```

5. Export the local HTTPS certificate authority's **public certificate**:

   ```sh
   docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt ./localhost-ca.crt
   ```

   Trust this certificate through your operating system/browser's normal certificate-management process. This is a deployment-specific local CA; keep its private keys in the Docker volume. Do not bypass browser certificate errors. For a CLI verification without changing a trust store:

   ```sh
   curl --cacert localhost-ca.crt https://localhost:8443/wp-admin/install.php
   ```

6. Open `https://localhost:8443` and create the WordPress administrator account. Use a unique strong password. Only local processes can reach the installer; on a shared workstation, complete setup before allowing other users access. The initial administrator creation and subsequent authentication/role events are audited.

## Origin TLS

Setup uses the local OpenSSL command to create a one-year server certificate for the Docker service name `wordpress`. Each generation has a dedicated issuer whose signing key is discarded before activation. Only WordPress receives the server private key. For an existing deployment, run `python3 scripts/setup.py --init-origin-tls` before rebuilding. This preserves the database password and WordPress salts. The proxy and WordPress must pick up the same certificate generation.

Renew before expiry with `python3 scripts/setup.py --rotate-origin-tls`. Inspect the certificate with `openssl x509 -in secrets/origin-tls/current/cert.pem -noout -enddate`. During a maintenance window, stop WordPress and the proxy, run `docker compose run --rm --no-deps stage-secrets`, recreate both services and check their health and a normal login. Previous key pairs remain under the owner-only `secrets/origin-tls` directory for rollback until the operator retires them.

The edge policy limits forms and framing to the same origin and disables embedded objects. The localhost demo omits HSTS because browsers apply it across ports. A dedicated non-loopback site using the same Caddy rules sends a one-year HSTS header. WordPress and plugin-specific script restrictions require testing with the installed theme and editor.

## Security properties

- Caddy verifies the WordPress origin over TLS on the private Docker network. The proxy trusts only this deployment’s dedicated origin issuer and checks the DNS name `wordpress`. Apache accepts TLS on its application listener. Caddy overwrites the forwarded protocol header and WordPress forces HTTPS for administration.
- The database drop-in configures the CA bundle and peer/hostname verification before connecting. It requires a negotiated TLS cipher and validates schema-scoped grants before permitting WordPress queries. Initial connections and reconnects use the same policy. Connection failures return a generic error, without credentials or host details.
- The four long-running services run as non-root with dropped capabilities, no-new-privileges, a read-only root filesystem, bounded CPU/memory/PIDs and rotated logs. Health checks check process readiness, not database availability. Relay health checks use private Unix sockets in a bounded temporary filesystem; they do not reserve TCP ports or open database sessions.
- WordPress core, configuration and plugins are built into the image. Uploads and private security state use separate writable volumes; Apache refuses uploaded PHP and symlinks without disabling normal site permalinks. Symlink checks are defense in depth, not protection against an attacker already able to run code as the application user. Dashboard file editing, plugin/theme installation and automatic file modifications are disabled. Updates require rebuilding and replacing the image. Startup requires both the DB drop-in and audit plugin.
- Apache accepts application requests only from the current `proxy` service address, resolved through Docker DNS on each request. The base image's broad `mod_remoteip` trust is disabled so forwarded input cannot replace the peer used for this check. Only the static health check accepts local connections. Caddy overwrites the HTTPS and client-address headers. Do not attach untrusted services with the `proxy` network alias or enable a module that rewrites Apache's peer address; the Docker daemon and network administrators remain trusted. This check does not encrypt the private proxy-to-application hop.
- The compatibility plugin is pinned at Git commit `3c714b9145cf5e05da821266404317e1b0f68eee` and its PHP file is verified against SHA-256 `aa234d6c8fe89d1c9fea7804d9099d03c5ed4dea106015cb24131d04291fe0dc` during the build. A missing or modified submodule fails the build. There is no host source-code bind mount.
- Host private keys and credentials are mode `0600` inside an owner-only directory. The proxy mounts only the public origin CA. Before WordPress starts, a one-shot helper runs as the source owner with group 33, a read-only source mount, all capabilities dropped, and networking disabled. It stages the database credentials and CA, the audit key, WordPress salts and the origin identity as `0440` in a project-scoped Docker volume. WordPress mounts this volume read-only as UID/GID 33. Protect the host and Docker storage with disk encryption and restricted Docker access. For production, use an encrypted secret manager and equivalent mounts.
- Image versions and digests are pinned. Review and update them regularly, rebuild, test, then recreate containers. Pinning prevents unexpected changes; it does not replace security updates.

### Database egress

WordPress joins only the internal `backend` network. Its `isolated` gateway mode removes the host bridge address, and Docker provides no external route or recursive external DNS to this container. IPv6 is disabled on the internal networks. It can reach Caddy and a fixed TCP database relay, but cannot directly reach the real database, arbitrary Internet/LAN endpoints, external DNS or cloud metadata services. Do not add other networks, routes, host aliases or untrusted peers to this network; Docker administrators and the host firewall remain trusted.

The connection path is `WordPress → db-relay → database-gateway → TIDB_HOST:TIDB_PORT`. On the app network, the original database hostname resolves to `db-relay`. The second relay is on a separate internal transit network and resolves that hostname using the real external DNS; separating them avoids resolving the database name back to the first relay. Only the gateway joins the outward-facing `database_egress` network. Neither relay mounts secrets, WordPress code or uploads, and neither accepts a destination supplied by a client. Both forward a byte stream to one fixed destination, with bounded connections and timeouts; they are not HTTP/CONNECT or SOCKS proxies.

MySQL TLS remains end-to-end between WordPress and TiDB: the relays do not terminate TLS, and WordPress still verifies the **original database hostname and certificate chain**. The gateway follows DNS changes for the operator-configured hostname; protect that configuration and its DNS. Network restrictions cannot prevent disclosure through legitimate site responses or protect data after a database/application compromise.

General WordPress outbound HTTP requests are intentionally unavailable, including remote embed discovery, download/update checks and plugins that call external APIs. Image updates happen at build time outside this isolated runtime. Any additional outbound integration needs an explicit reviewed destination and transport policy. Do not restore a general-purpose application egress bridge as a workaround. After changing the database endpoint, recreate `database-gateway`, `db-relay` and `wordpress` together and verify database access.

## Logs and operations

`docker compose logs` includes structured `wordpress_security` events for administrator bootstrap, successful/failed login, logout, account creation/deletion, account password and e-mail changes, application-password authentication and lifecycle events, individual capability changes, role assignments and role-definition creation/update/deletion, password resets, key security options, and database query/connection validation failures. Database events use the same explicit stderr destination as the plugin, so Apache's general `LogLevel crit` cannot discard them. Events contain numeric actor/target IDs, timestamps and random request IDs, never passwords, tokens, SQL, supplied usernames or option values. Login events add fixed-length HMAC tags for the normalized account and proxy-observed client IP. Tags permit correlation without storing raw values, are different across deployments, and remain stable when WordPress signing keys rotate; they are still sensitive audit data. The proxy access log records a fixed route label for login, administration, REST, uploads, static resources and health checks. Other paths are labeled `other`. Requests to the front controller using `rest_route` also carry `rest_via_query`. Query values, free-form path segments, cookies and headers are excluded. PHP exception arguments are suppressed.

Each service uses Docker's `local` log driver, limited to five 10 MB files. In addition, administrator bootstrap, successful logins/logout, user/role changes, password resets and security-option changes are retained separately in `/var/lib/wordpress-security/privileged.jsonl`, with four rotated files, each at most 1 MiB. Anonymous failures, access noise and database errors cannot evict these privileged records. This directory uses a persistent project-scoped `security_state` volume, mode `0700`, with `0600` files owned by the application user. Rotation and appends share a bounded process lock. Container recreation preserves both records and login admission state.

Only authorized Docker administrators should read or back up these files. Forward privileged records and stderr to an access-controlled collector for production retention. Local files are not tamper-proof against an application compromise or Docker administrator, writes are not atomic with database changes, and bounded local rotation is not archival storage. Monitor `audit_storage_unavailable`: disk/lock failures are reported to stderr, where the original event is also emitted, but the separate retained copy may then be missing. Startup refuses unavailable or insecure storage. Do not delete the volume to clear a login limit; this also erases audit history. Follow your organization's retention policy.

### Off-host audit retention

For a shared or production site, provision an approved syslog collector on a separate host. Configure it to require mutual TLS, restrict the deployment identity to ingestion, and grant retention and deletion privileges to a separate administrator. Set a retention window and reserved storage for privileged events. The collector should record its own arrival time and sender identity, retain append-only or immutable copies for that window, and alert on ingestion gaps, certificate expiry and storage failure.

On the Docker daemon host, provision a trusted collector CA, a deployment-specific client certificate, and its restricted private key outside the application project. Set `AUDIT_SYSLOG_HOST`, `AUDIT_SYSLOG_CA`, `AUDIT_SYSLOG_CERT` and `AUDIT_SYSLOG_KEY`. The default collector port is 6514; set `AUDIT_SYSLOG_PORT` to change it. Only Docker reads the client key. Use Docker Compose v2.24.4 or later:

```bash
docker compose -f docker-compose.yml -f compose.audit.yaml config --quiet
docker compose -f docker-compose.yml -f compose.audit.yaml up -d
```

The Docker daemon forwards all WordPress stdout and stderr records, including privileged events, as RFC 5424 syslog over verified TLS. Forwarded records survive rotation or removal of local files and containers once the collector has accepted them. Sort privileged events into protected storage separately from high-volume access records. The default local files still aid short-term diagnosis. The driver uses blocking delivery; a collector outage can delay writes or prevent container startup. Monitor the delivery path independently. TLS authenticates transport; an application that stops emitting events requires independent detection.

After rollout and certificate renewal, perform a normal sign-in with a test account. Check the collector for the expected `login_success`, its request ID and deployment identity. Confirm that the application account cannot read or delete the retained record.


### Login admission

Login, recovery email requests, and reset completion use separate 60-second windows. Login and recovery email requests allow five attempts per source and normalized identifier and 20 across identifiers per source. Reset completion uses its own 20-request source allowance. WordPress verifies the reset cookie and key. Another source submitting the same name or an empty reset form uses its own allowance. WordPress resolves the action before choosing a flow. Caddy supplies the client address. Clients behind the same NAT can share a source limit.

Each flow uses up to 256 private files selected by the keyed source-address tag. Each file has a capacity of 60 admitted requests per window. Sources mapped to the same file share that capacity and lock. New files appear on first use. Upgrading starts fresh admission windows. The existing privileged audit history stays in its original volume.

Exhausted budgets return HTTP `429` with `Retry-After` and recover after the window expires; there is no persistent account lockout. Missing, malformed or busy admission storage returns a generic `503` before authentication. A file lock makes admissions atomic across PHP processes, and state/lock waiting are bounded. Only the first denial per window and a later aggregate denial count are added to the audit stream. Denied identifiers cannot grow the state indefinitely. Login-form GETs and trusted CLI operations remain available.

HTTP Basic application-password authentication on the WordPress REST API uses a separate window with the same per-source, identifier and file limits. Each request reserves a slot before WordPress looks up the account. Successful authentication releases that slot so sequential authenticated requests can continue. Failures and concurrent checks consume slots until the window expires. Cookie-authenticated requests and public REST reads use their usual authentication flow.

These limits apply to one Compose deployment. Plugins with their own authentication mechanisms need separate review. XML-RPC is disabled. Before public hosting, add edge limits, review any additional authentication paths and expected traffic, and monitor availability: distributed traffic can saturate multiple files. Do not weaken source attribution or expose the backend to bypass a limit.

XML-RPC and web-triggered cron are disabled. If scheduled WordPress tasks are required, arrange a host scheduler to run this command every five minutes:

```sh
docker compose exec -T wordpress php /opt/wordpress/wp-cron.php
```

Back up the TiDB database, uploads and security-state volumes, `.env`, signing keys and Caddy state using encrypted backups. Test restoration. `docker compose down` preserves named volumes. Do not remove volumes unless you intend to erase deployment data.

### Rotation

To rotate WordPress signing keys and invalidate existing login sessions, prepare the owner-only source file, stage it, then verify the running service. Staging makes the new keys available to WordPress immediately:

```sh
python3 scripts/setup.py --rotate-salts
docker compose run --rm --no-deps stage-secrets
docker compose up -d --no-deps --force-recreate wordpress
python3 scripts/verify-salts.py
```

Wait for WordPress to become healthy before verification. The verifier checks this checkout's Compose project/service identity and compares the prepared file with the running container's mounted secret without printing keys or fingerprints. A stale mount, stopped/unhealthy service, or unexpected project fails verification. Finally, confirm that a previously logged-in browser must log in again and that a fresh login works. Do not report revocation complete merely because file generation succeeded. Interrupted replacement removes its own temporary file; a process killed before cleanup can still leave a `secrets/salts-*` file. Keep that directory private, investigate any such file, and remove only confirmed unused temporary files.

For database credentials, create a replacement schema-scoped account, replace `secrets/db_password` with an owner-only file and update `TIDB_USER`. During the cutover, stop WordPress, run `docker compose run --rm --no-deps stage-secrets`, recreate WordPress and verify database access before revoking the old account. Investigate and rotate credentials if an older public deployment or writable plugin was compromised; changing this repository cannot revoke previously exposed credentials.

### Existing deployments

This hardening changes the original `http://localhost` setup to `https://localhost:8443`, requires a dedicated schema/account and unique table prefix, and replaces writable code with an image build. Back up first. Migrate existing tables to the dedicated schema and preserve or deliberately migrate table prefixes; changing a prefix without migrating tables makes WordPress appear uninstalled. Migrate uploads into the new project-scoped uploads volume and update WordPress `home`/`siteurl` to the HTTPS URL. Include reviewed custom plugins/themes in the Dockerfile rather than enabling dashboard writes. Validate the migration in a separate project before cutover.

For deployments initialized with mode-0444 secret files, use the following one-time migration while preparing the updated images. Run these commands as the original owner of `secrets/`. Add `WORDPRESS_SECRET_SOURCE_UID` to the existing `.env` with the numeric output of `id -u`, or `0` for a rootless engine mapping that account to root. Preserve the existing project name and schedule a brief cutover. The file contents and existing sessions are preserved.

```sh
docker compose stop wordpress
chmod 0700 secrets
chmod 0600 secrets/db_password secrets/wp_salts.json
docker compose up --build -d
python3 scripts/verify-salts.py
```

For an existing deployment that predates isolated gateway networks, schedule a short outage, back up, run `docker compose down` **without `--volumes`**, then `docker compose up --build -d`. Docker must recreate the old bridge networks to apply the new gateway mode; merely rebuilding the application does not change an existing network's isolation. Preserve the project name and all data volumes. Confirm HTTPS, database access and the network checks before declaring the deployment updated.

### Public deployments

The shipped configuration is local-only. Public hosting requires a reviewed deployment configuration: a real domain and publicly trusted TLS, an initialized administrator account, authentication/rate limiting at the edge, preserved database egress restrictions, external audit retention, backups and monitoring. This Compose isolation depends on Docker's bridge/firewall implementation; a different deployment platform needs equivalent controls for DNS, IPv6, host/metadata access and the fixed database destination. Validate database connectivity and denied paths on that platform. Do not merely change the host bind to `0.0.0.0`, forward port 8443, or publish the WordPress backend.

The database connection verifies the configured hostname and a chain to the deployment’s selected CA. For a planned CA change, supply the current and new CA certificates together in a PEM file, run the configuration command, restage secrets, and verify a fresh database connection. Once the server has switched, repeat with the new CA alone. Signing-key and CA rotation preserve the independent audit key.

## REST user directory

The example requires a signed-in WordPress user for the REST user directory, including author details embedded through REST. WordPress applies its usual permissions to authenticated requests. Public posts and the front-end author pages remain available. API clients displaying author profiles can sign in or use public author pages.

The local HTTPS proxy disables geolocation, camera, and microphone access and isolates unrelated windows while allowing login popups. Sites that use these browser features should review the proxy policy before deployment.

## Verification

`python3 -m unittest discover -s tests` checks setup isolation, secret handling and overwrite/interrupted-rotation behaviour. `python3 tests/integration.py` builds the pinned images in an isolated temporary project and checks HTTPS, database TLS/permissions, empty grant results, case variants of the forbidden prefix, installation, non-root/read-only execution, blocked endpoints, upload execution/symlinks, real Apache database audit output, role-definition events, spoofed source headers, permalinks, and old-session rejection after a verified secret remount. It also exercises concurrent PHP and HTTP admissions, source/global limits, expiry, corrupt/contended state, bounded private audit rotation and persistence across container recreation. Network tests confirm a live canary is accessible from the gateway but denied from WordPress, with direct database/public/metadata/IPv6 paths and external DNS blocked, no host gateway, TLS identity rejection through the relays, and recovery after gateway recreation. Its database and credentials are disposable test fixtures; it never connects to TiDB Cloud. HTTP probes, the canary and state test are added only to the disposable test image. GitHub Actions runs these checks for changes.
