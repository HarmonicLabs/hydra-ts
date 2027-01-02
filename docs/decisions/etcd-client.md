# Decision: etcd v3 client transport for protocol v2 — HTTP/gRPC JSON gateway

Date: 2027-01-01 (slice 31) · Status: accepted — spike complete.

## Decision

The protocol v2 network talks to the local etcd 3.6.6 member through the **etcd
v3 HTTP/json gRPC gateway** (`POST /v3/kv/range`, `/v3/kv/put`, `/v3/kv/txn`,
`/v3/kv/compaction`, `/v3/watch` NDJSON stream, `/v3/lease/*`), using Bun
`fetch` + `ReadableStream` (NDJSON line decoding) only. No `@grpc/grpc-js`
fallback was needed; it is not installed (`node_modules/@grpc` absent, no
`@grpc/*` entry in `package.json`/`bun.lock`) and adding it would mean editing
the package manifest outside this slice's files.

Implementation: `src/network/etcdKv.ts` (`EtcdKvClient`, `EtcdWatchSession`).
Tests against the real local etcd child (slice 30 `EtcdProcess`):
`tests/etcdKv.test.ts`.

## Context

- hydra-node 2.5.0 (`Hydra/Network/Etcd.hs` at cardano-scaling/hydra
  `343292628ec5f2b0c4306e108378cc46b906b525`) spawns etcd with
  `--listen-client-urls http://127.0.0.1:<clientPort>` (gRPC) and
  `--listen-client-http-urls http://127.0.0.1:0` (HTTP gateway on a **random**
  port announced only on stderr as `"traffic":"http","address":"127.0.0.1:<n>"`).
  The gRPC port rejects plain HTTP; the HTTP listener serves `/health` and the
  `/v3/*` JSON gateway (verified in slice 30/31: `POST /v3/cluster/member/list`
  and `/v3/kv/*` answer on the HTTP port, the gRPC port does not).
- The Haskell node uses a gRPC client over the stable client port. In Bun there
  is no protobuf/HTTP2 client stack in the repo; the gateway maps etcd's proto
  to JSON (bytes base64, int64 decimal strings) with no extra dependencies.
- Both transports face the same failure modes (etcd child restarted, gateway
  HTTP port re-randomised). The client takes the gateway base URL as a string
  or a resolver function (`() => proc.httpUrl`) and re-resolves it before every
  request and every watch reconnect attempt, so a restarted child's new HTTP
  port is picked up. (A gRPC fallback on the stable client port would not need
  port re-discovery, but still needs reconnect/last-known-revision logic.)

## Measured roundtrip latency (gateway, local loopback)

Command (benchmark script, scratch): `bun run bench31.ts` against an embedded
etcd 3.6.6 child (`assets/etcd/etcd`) over `http://127.0.0.1:<random>` loopback,
Bun 1.5.0 test runtime, `requestTimeoutMs=3000`, event log sink no-op, 3
warm-up calls per op, latency `performance.now()` around the client call:

```
BENCH put                         n=100 min=5.623 p50=6.154  p95=13.256 max=17.705 ms
BENCH range_single                n=200 min=0.164 p50=0.304  p95=0.424  max=11.469 ms
BENCH range_prefix (100 keys)     n=100 min=0.457 p50=0.687  p95=1.061  max=2.256  ms
BENCH cas_put_match               n=100 min=5.750 p50=6.162  p95=12.008 max=17.428 ms
BENCH cas_compare_fail            n=100 min=5.834 p50=6.251  p95=6.738  max=17.419 ms
BENCH lease_grant                 n=50  min=5.883 p50=6.140  p95=10.676 max=22.107 ms
BENCH lease_keepalive             n=100 min=0.200 p50=0.307  p95=0.463  max=20.003 ms
BENCH watch_put_roundtrip         n=50  min=5.851 p50=6.132  p95=6.572  max=17.743 ms
BENCH watch_put_to_event_delivery n=50  min=5.844 p50=6.119  p95=6.533  max=17.724 ms
BENCH watch events received=50 compaction_ok=true gateway_ops_ok=true
BENCH lease id=651230652666855383 bigint_gt_2_53=false   (another run: 5837407098525126615 > 2^53)
```

Interpretation:

- Mutations (`put`, CAS match/fail, lease grant) are Raft-fsynced etcd writes
  — ~6 ms p50 on loopback. Reads (`range` single 0.30 ms, prefix 0.69 ms) and
  lease keep-alive (0.31 ms) are sub-millisecond.
- `watch_put_to_event_delivery` p50 6.12 ms ≈ `watch_put_roundtrip` 6.13 ms:
  the watch NDJSON stream delivers the event by the time the put response
  returns (no polling delay). Watch is a streaming long-poll HTTP response, not
  a per-event request.
- CAS compare failure costs the same ~6 ms as a write (linearizable txn routed
  through the leader), still well within slice 30's 1 s broadcast budget.

## Gateway capability coverage (no proven gap → no gRPC fallback)

| Need (Hydra.Network.Etcd) | Gateway endpoint | Verified behaviour |
|---|---|---|
| range prefix `msg`→`msh`, `alive`→`alivf` | `/v3/kv/range` with `range_end` | etcd sorts keys, excludes boundary neighbours (`msh-out`, `alivx`); count/revision correct |
| `put` message / alive key | `/v3/kv/put` | header revision returned; `lease` field binds key to lease |
| `putMessage` CAS on `mod_revision` | `/v3/kv/txn` compare `MOD`/`EQUAL` + success `put` + failure `range` | `succeeded:true` on match; false omitted on mismatch; failure `response_range.kvs[0].mod_revision` read-back; no second write / revision bump |
| watch from `lastKnown+1` | `/v3/watch` `create_request` + `start_revision` | NDJSON `result` lines; `created:true`; events carry kv; compaction returns `canceled:true`,`compact_revision` |
| watch compaction fallback | same stream | `compact_revision` → persist `compact_revision-1` → reconnect at `compact_revision` reads the first surviving (fresh) revisions; compacted-away events absent |
| lease grant / keepalive / revoke | `/v3/lease/grant`, `/v3/lease/keepalive`, `/v3/lease/revoke` | grant returns upper-case `ID`/`TTL`; keepalive returns remaining `TTL`; revoke drops attached keys immediately; lost lease keepalive returns `ttl 0` |
| compaction trigger (tests) | `/v3/kv/compaction` | compacts below the requested revision |

No gap was proven that forces gRPC: txn compare/range, prefix range, watch
`start_revision`/`compact_revision`, and lease lifecycle all work. One shape
difference: `/v3/lease/keepalive` over the gateway is **one response per POST**
(grpc-gateway does not expose a persistent bidi client stream). hydra-node's
`aliveLoop` sends one keepalive per poll (~1 s), so one roundtrip per keepalive
has the same semantics and costs 0.3 ms; a future high-frequency multiplexed
keepalive stream would be the only candidate for a gRPC fallback, and there is
none in protocol 2.5.0. Fallback evidence: none triggered (no fallback path).

## Gateway JSON quirks (etcd 3.6.6 / grpc-gateway v2) — measured

These were probed against the real binary and are encoded in the client:

- Unary KV/lease responses are **unwrapped** at top level
  (`{"header":{...}, "kvs":[...], "count":"1"}`), while streaming RPCs
  (`/v3/watch`, `/v3/lease/keepalive`) return NDJSON lines wrapped in
  `{"result": {...}}`. The client accepts both shapes.
- `succeeded` is omitted (proto3 JSON default false) on a failed `/v3/kv/txn`;
  a successful txn has `"succeeded":true` and `responses[0].response_put`
  (`response_range` on failure). Compare `target:"MOD"`, `result:"EQUAL"`,
  field name `mod_revision` (decimal string) all accepted.
- Lease request/response JSON fields are the literal **upper-case** proto
  names `ID` and `TTL`. `{"TTL":"60"}` grants 60 s; `{"ttl":"60"}` is parsed
  as 0 and etcd grants its 2 s minimum/default. `/v3/lease/keepalive` and
  `/v3/lease/revoke` need `{"ID":"<id>"}`; a lower-case `id` is silently
  ignored (keepalive answers header only, revoke returns
  `{"code":5,"message":"etcdserver: requested lease not found"}` for ID 0).
  Lease ids can exceed 2^53 (observed `5837407098525126615`) so all int64 fields
  are modelled as `bigint`.
- `/v3/kv/compaction` with `{"revision":"4"}` removes history up to 4; watchers
  started at `start_revision <= 4` receive `created:true` then
  `canceled:true, compact_revision:"4"`; watchers started at 4 (or 5) get
  events from the first surviving revision (5). Cancellation line has a header
  without `revision` (only `compact_revision`).
- `kv` bytes are base64; int64 values (revision, mod_revision, count,
  create_revision, version, lease, ID, TTL) are decimal strings.
- Error responses are HTTP status + `{"code":<grpc code>,"message":"..."}`
  (e.g. lease not found = 404 code 5).

## Watch revision + reconnect policy

`src/network/etcdKv.ts` implements `Hydra.Network.Etcd` `waitMessages`:

- On each attempt: start revision = `lastKnownRevision + 1`; with a
  `revisionFile` the initial last known is read from that file (missing = 0;
  a malformed existing file throws `InvalidLastKnownRevisionError` — fatal,
  same as Haskell `LastKnownRevisionException`, with the delete-file hint).
- Every watch response header with a revision updates the persisted file
  atomically (temp + rename, JSON number); `created:true` resets the reconnect
  backoff attempt counter.
- `canceled:true` with `compact_revision`: persist
  `max(compact_revision - 1, 0)` and resume at `compact_revision` (no delay,
  no backoff penalty), so the continuation reads the first surviving fresh
  revision.
- Stream end / fetch failure: exponential backoff `initialDelayMs * 2^(n-1)`
  capped at `maxDelayMs` (defaults 100 ms / 1000 ms, configurable per watch),
  `onError`/`onReconnect` callbacks and machine-readable log lines; endpoint
  re-resolved each attempt. `reconnect: false` ends the session instead.
- Stop is an `AbortSignal` (`session.stop()`), abortable sleep; `done`
  resolves after `event=etcd_kv_watch_stop`.

## Acceptance evidence (this slice)

Commands run in the slice worktree:

- `bun x tsc --noEmit -p tsconfig.json` → exit 0.
- `bun test tests/etcdKv.test.ts` → 9 pass, 0 fail, 203 expect() calls,
  17–22 s across one file:
  - range/put prefix roundtrips against real local etcd (msg/msh, alive/alivf)
  - CAS put on mod_revision: create baseline 0, match, stale compare read-back
    dedupe without revision bump, missing-key fatal
  - watch from revision and persisted revision resume at last known + 1
  - compaction fallback: canceled compact_revision, persists compact-1,
    resumes at compact_revision, receives fresh post-compaction events
  - lease grant/put-with-lease/keepalive renews past TTL/expiry after stop/
    revoke drops key/keepalive on lost lease ttl 0
  - watch survives etcd child restart: stream breaks, reconnect attempts per
    policy (first delay 50 ms), new random HTTP gateway port resolved, resume
    from last-known revision, new puts delivered and old ones not replayed
    (8–14 s test).
