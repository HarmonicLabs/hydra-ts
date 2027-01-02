/**
 * Slice 42 — e2e L1 matrix shared types.
 *
 * The harness models one L1 chain backend per `E2E_L1` entry and drives two
 * TS nodes (party A/B) through the full Head lifecycle. Reports are written
 * under `docs/reports/` with node ids and head ids.
 */
export type BackendKind = "direct" | "blockfrost" | "offline";

export type BackendTransport = "simulated" | "live";

export interface BackendSpec {
  /** Report key, e.g. "direct-cardano-node" or "offline". */
  readonly name: string;
  readonly kind: BackendKind;
  /** Target implementation: cardano-node / dingo / gerolamo / ryo / hosted / offline. */
  readonly implementation: string;
  readonly transport: BackendTransport;
  /** Direct socket path or Blockfrost base URL; null when simulated. */
  readonly target: string | null;
  readonly networkMagic: number | null;
  readonly raw: string;
}

export interface ProbeResult {
  readonly mode: BackendTransport;
  readonly ok: boolean;
  readonly detail: string;
  readonly missingEnv?: string;
}

export interface LifecycleStep {
  readonly step: string;
  readonly state: string;
  readonly snapshotNumber: number;
  readonly snapshotVersion: number;
  readonly headId: string;
  readonly ok: boolean;
}

export interface LifecycleRestart {
  readonly nodeRole: string;
  readonly nodeId: string;
  readonly replayedEvents: number;
  readonly stateMatch: boolean;
  readonly before: string;
  readonly after: string;
}

export interface LifecycleNodeResult {
  readonly role: "party-a" | "party-b";
  readonly nodeId: string;
  readonly onChainId: string;
  readonly finalState: string;
  readonly finalHeadId: string;
  readonly headIsFinalized: boolean;
  readonly apiOutputTags: readonly string[];
  readonly localUtxoCount: number;
}

export interface LifecycleResult {
  readonly backendName: string;
  readonly headId: string;
  readonly headSeed: string;
  readonly finalized: boolean;
  readonly headIsFinalized: boolean;
  readonly steps: readonly LifecycleStep[];
  readonly restart: LifecycleRestart;
  readonly nodes: readonly LifecycleNodeResult[];
  readonly txIds: readonly string[];
  readonly snapshotNumbers: readonly number[];
  readonly apiOutputTags: readonly string[];
  readonly finalizedOutputCount: number;
}

export interface BackendReport {
  readonly name: string;
  readonly kind: BackendKind;
  readonly implementation: string;
  readonly transport: BackendTransport;
  readonly target: string;
  readonly networkMagic: number | null;
  readonly probe: ProbeResult;
  readonly lifecycle: LifecycleResult | null;
  readonly ok: boolean;
  readonly error: string | null;
}

export interface MatrixReport {
  readonly schema: "hydra-ts/e2e-l1-matrix/1";
  readonly protocolVersion: "2.5.0";
  readonly generatedAt: string;
  readonly mode: "simulated" | "live" | "mixed";
  readonly backends: readonly BackendReport[];
  readonly summary: {
    readonly backends: number;
    readonly okBackends: number;
    readonly finalizedBackends: number;
    readonly ok: boolean;
  };
}

export interface MatrixRunOptions {
  readonly reportDir: string;
  readonly log: (line: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly requireLive: boolean;
}
