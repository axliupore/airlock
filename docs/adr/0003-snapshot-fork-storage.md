# ADR 0003: Snapshot/fork storage and shared snapshot UID

- Status: Accepted (v0.1)

## Context

Airlock snapshots only the writable overlay `upper/` directory as a
`tar --xattrs --xattrs-include=* --acls --numeric-owner | zstd` stream, stores
it content-addressed in the BlobStore (`blobs/sha256/<hex>`), and writes a
manifest at `snapshots/<tenant>/<snapshot_id>/manifest.json`. Forking should
share a read-only lower layer across forks while giving each sandbox its own
copy-on-write upper layer.

Sandboxes run in separate user namespaces whose container uid 0 maps to a
different host uid range per sandbox (UID slots of 65536). Files extracted
from a snapshot keep the original host uid, which is unmapped in a fork
userns; overlayfs copy-up of such files fails with `EOVERFLOW`. Storing one
copy of the extracted lower layer per fork would break sharing.

## Decision

1. Extract each snapshot digest once per worker into
   `StateDir/layers/<digest>` (local layer cache, reused across forks).
2. Chown every extracted inode to a worker-configured shared snapshot host
   UID (`Config.SnapshotUID`, default `UIDBase-1`) and map that single host id
   into every sandbox user namespace as container uid/gid 65536
   (`UidMappings`/`GidMappings` extra line). Modes are normalized (clear
   setuid/setgid, ensure regular files/dirs accessible) so copy-up works from
   any fork mapping. Whiteout device nodes (0/0) and xattrs/ACLs are preserved
   by host-root `tar`; `mknod` support on the state filesystem is required
   (worker deploy uses ext4; Docker test harness mounts a loop ext4 state FS).
3. Forks create fresh loop disks (`disk/upper`, `disk/work`) and overlay lower
   layers = `[snapshot layer dir] + template layers`.
4. Snapshot deletion is a tombstone state machine `active -> deleting ->
   deleted`: refcount is maintained by DB triggers on sandbox insert/terminal
   transitions (active sandboxes); deleting/deleted snapshots reject forks;
   online workers are asked to purge the digest cache (offline workers purge
   via `CachedLayers`/`DeleteLayers` in reconcile); the manifest and upper
   blob are deleted once no other active/deleting snapshot references the
   digest. GC is idempotent and retried by `Reap` (`SnapshotGCGrace`).
5. Snapshot state is filesystem-level only; no process memory is captured.

## Consequences

- Decent 1→5 fork latency (~25–63 ms including layer install on this dev
  machine) with shared read-only lower pages and per-fork upper disks.
- Sandbox user namespaces have one additional mapped host id (snapshot UID)
  in addition to their exclusive 65536-id range. That id is only used for
  snapshot lower layers and never exposed on host paths; document it in the
  threat model.
- The worker state filesystem must support device-node whiteouts and xattrs
  (`ext4`/`xfs`); test containers mount a loop ext4 state directory.
