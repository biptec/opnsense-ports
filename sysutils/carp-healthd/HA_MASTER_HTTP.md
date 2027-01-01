# Go HA MASTER HTTP healthcheck

`carp-healthd run` continues to provide its root-only status socket. It also
serves `GET /ha-master?carp=<interface>-<vhid>` on a second local Unix socket,
`/var/run/api_extensions_carp_health-http.sock` (`root:www`, `0660`). The bundled lighttpd
`conf.d/ha-master.conf` proxies **only** `/ha-master` to that socket. No new
network listener or TLS trust boundary is introduced.

## Health contract

- Return `200` **only** for a kernel-reported CARP `MASTER` with an authentic,
  current `hasync_writer_ready.json.<interface>-<vhid>` lease, using the same XXH3-128 config
  fingerprint and pending-queue bit as the Core PHP implementation. Recheck
  the kernel role and fingerprint immediately before responding. With a legacy
  peer, only a fresh authenticated PHP success can substitute for the lease.
- Return `503` for BACKUP, unknown VHID, absent/stale/malformed lease, pending
  queue that changed the fingerprint, peer uncertainty, or I/O errors.
- Validate a new CARP/configuration epoch through
  the existing PHP `ha_master.php` logic. This is **not** per-request PHP and
  does not replace OPNsense's native authenticated XML-RPC HA Sync. Concurrent
  callers share one validation; at most one PHP cold probe is active globally.
  Transient failures deny the request and retry with backoff (1–10 seconds).
  Restart or observed loss of MASTER forces a new handshake before reuse.
  Stable authenticated decisions do not poll. Disconnected decisions expire
  after 10 seconds. Pending denials expire after 5 seconds for revalidation,
  but a durable peer fence still requires authenticated confirmation of drain.
  Only a nonempty local queue retries notification every 20 seconds.
  Legacy PHP approvals are consumed by the current request only.
  `05-hasync-writer` publishes a fresh epoch on
  each relevant CARP event so a rapid MASTER/BACKUP/MASTER transition can
  revalidate even if the config bytes have not changed.
- A crashed health daemon removes the live socket connection. The TLS frontend
  then fails closed instead of serving a stale positive static status file.

## Rolling deployment

1. Update Core and the matching Go package together on the CARP BACKUP node. Restart `carp-healthd`;
   validate the Unix socket, lighttpd proxy configuration and new endpoint.
2. After verified failover, repeat on the new BACKUP. The existing `/ha_master.php` endpoint remains
   available throughout; **do not** change HAProxy URI until both Go endpoints
   have been validated through the actual TLS frontend.
3. Set the HAProxy management health URI to `/ha-master?carp=<interface>-<vhid>`
   and test both IPv4/IPv6 origins and both MASTER directions. Shorten the
   `inter`/`downinter` interval to two seconds **only if** ON/OFF/ON CPU
   measurements on each 2-vCPU router remain below one percentage point.
4. Roll back the HAProxy URI to `/ha_master.php` before downgrading the Go
   package if any acceptance test fails. Core PHP remains the safe fallback.

The Go status endpoint does **not** remove native PF/service reconfiguration
work from Terraform apply. That is tracked separately in
`biptec/core-router-infra#306`.
