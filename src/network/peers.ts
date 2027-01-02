/**
 * Slice 33 — Hydra.Network layer: peer party list + connectivity outputs.
 *
 * Ported from cardano-scaling/hydra @ 343292628ec5f2b0c4306e108378cc46b906b525
 * (hydra-node 2.5.0) `hydra-node/src/Hydra/Network.hs` and
 * `hydra-node/src/Hydra/Network/Types.hs`:
 *
 *   - `Network m msg` = broadcast msg to the whole configured Hydra network;
 *     `NetworkCallback msg` = deliver incoming msg + observe Connectivity;
 *     `NetworkComponent m inbound outbound a` = callback -> network action -> a.
 *   - `withAuthentication` configured peer list is `allParties = me : parties`,
 *     where `me = deriveParty signingKey` and `parties` are the configured
 *     other Hydra parties (`otherParties` in NetworkConfiguration). Party
 *     membership is equality of the 32-byte verification key (`Party` `Ord`/
 *     `Eq` compare the vkey bytes / key hash).
 *   - Connectivity outputs relevant to the auth wrapper: `NetworkConnected`,
 *     `NetworkDisconnected`, `VersionMismatch {ourVersion, theirVersion}`
 *     (theirVersion may be null when the stored value failed to decode), plus
 *     the per-peer `PeerConnected` / `PeerDisconnected` events emitted by the
 *     lease poller. The auth middleware forwards every connectivity event
 *     unchanged (Haskell `withAuthentication` reuses raw `onConnectivity`).
 *
 * No secrets and no IO here: pure topology + event constructors.
 */
import type { Connectivity, Host, ProtocolVersion } from "../headLogic/types.ts";
import type { Party } from "../crypto/hydraKeys.ts";

// ---------------------------------------------------------------------------
// Hydra.Network component interfaces
// ---------------------------------------------------------------------------

/** `Network m msg`: broadcast a message to the whole configured network. */
export interface Network<Msg> {
  readonly broadcast: (msg: Msg) => Promise<void> | void;
}

/** `NetworkCallback msg m`: incoming message consumer + connectivity observer. */
export interface NetworkCallback<Msg> {
  readonly deliver: (msg: Msg) => void | Promise<void>;
  readonly onConnectivity: (event: Connectivity) => void | Promise<void>;
}

/**
 * `NetworkComponent m inbound outbound a`:
 * take the authenticated callback and an action over the outbound network,
 * run it against the component's transport, and return the action's result.
 */
export type NetworkComponent<InboundMsg, OutboundMsg, Result = void> = (
  callback: NetworkCallback<InboundMsg>,
  action: (network: Network<OutboundMsg>) => Promise<Result> | Result,
) => Promise<Result> | Result;

// ---------------------------------------------------------------------------
// Peer party list (`allParties = me : parties`)
// ---------------------------------------------------------------------------

/** Configured hydra party equality (same verification key bytes). */
export function sameParty(a: Party, b: Party): boolean {
  return a.vkey.toLowerCase() === b.vkey.toLowerCase();
}

/** `allParties = me : parties`: local party first, then configured peers in order. */
export function configuredParties(
  me: Party,
  otherParties: readonly Party[] = [],
): readonly Party[] {
  return [me, ...otherParties];
}

/** Haskell `party \`elem\` allParties`, compared by verification key. */
export function isConfiguredParty(
  party: Party,
  configured: readonly Party[],
): boolean {
  return configured.some((candidate) => sameParty(candidate, party));
}

/**
 * The authenticated network's view of its peers: the local party plus every
 * configured other party. Mirrors `withAuthentication`'s `allParties` and its
 * `party \`elem\` allParties` gate; membership is keyed by the 32-byte vkey.
 */
export class PeerList {
  readonly me: Party;
  readonly otherParties: readonly Party[];
  readonly allParties: readonly Party[];
  readonly #vkeys: ReadonlySet<string>;

  constructor(me: Party, otherParties: readonly Party[] = []) {
    this.me = me;
    this.otherParties = [...otherParties];
    this.allParties = configuredParties(me, otherParties);
    this.#vkeys = new Set(this.allParties.map((party) => party.vkey.toLowerCase()));
  }

  /** Local party is always a member of the list (`allParties[0]`). */
  isSelf(party: Party): boolean {
    return sameParty(party, this.me);
  }

  /** Membership check over the whole list (local + configured peers). */
  contains(party: Party): boolean {
    return this.#vkeys.has(party.vkey.toLowerCase());
  }

  /** Configured other party members (peers excluding self). */
  get peers(): readonly Party[] {
    return this.otherParties;
  }

  /** Number of entries in `allParties` (includes self). */
  get size(): number {
    return this.allParties.length;
  }
}

// ---------------------------------------------------------------------------
// Connectivity outputs (`Hydra.Network.Types.Connectivity`)
// ---------------------------------------------------------------------------

/** `NetworkConnected`. */
export function networkConnected(): Connectivity {
  return { kind: "NetworkConnected" };
}

/** `NetworkDisconnected`. */
export function networkDisconnected(): Connectivity {
  return { kind: "NetworkDisconnected" };
}

/** `VersionMismatch {ourVersion, theirVersion}`. */
export function versionMismatch(
  ourVersion: ProtocolVersion,
  theirVersion: ProtocolVersion | null,
): Connectivity {
  return { kind: "VersionMismatch", ourVersion, theirVersion };
}

/** `PeerConnected {peer}` (emitted by the alive-lease poller, slice 32). */
export function peerConnected(peer: Host): Connectivity {
  return { kind: "PeerConnected", peer };
}

/** `PeerDisconnected {peer}` (emitted by the alive-lease poller, slice 32). */
export function peerDisconnected(peer: Host): Connectivity {
  return { kind: "PeerDisconnected", peer };
}

/**
 * Whether an event is one of the network-level outputs the auth wrapper wires
 * through to its consumer: NetworkConnected, NetworkDisconnected, VersionMismatch.
 */
export function isNetworkLevelConnectivity(event: Connectivity): boolean {
  switch (event.kind) {
    case "NetworkConnected":
    case "NetworkDisconnected":
    case "VersionMismatch":
      return true;
    default:
      return false;
  }
}

/** Stable text tag for an event (`NetworkConnected`, `PeerConnected:<h>`, ...). */
export function connectivityTag(event: Connectivity): string {
  switch (event.kind) {
    case "PeerConnected":
      return `PeerConnected:${event.peer.hostname}:${event.peer.port}`;
    case "PeerDisconnected":
      return `PeerDisconnected:${event.peer.hostname}:${event.peer.port}`;
    case "NetworkConnected":
      return "NetworkConnected";
    case "NetworkDisconnected":
      return "NetworkDisconnected";
    case "VersionMismatch":
      return `VersionMismatch:${event.ourVersion.toString()}->${
        event.theirVersion === null ? "none" : event.theirVersion.toString()
      }`;
    case "ClusterIDMismatch":
      return `ClusterIDMismatch:${event.clusterPeers}`;
    case "BroadcastStalled":
      return `BroadcastStalled:${event.pendingBroadcasts.toString()}`;
    case "BroadcastResumed":
      return "BroadcastResumed";
    default: {
      const exhausted: never = event;
      return String(exhausted);
    }
  }
}
