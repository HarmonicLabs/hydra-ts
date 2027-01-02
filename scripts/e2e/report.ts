/**
 * Slice 42 — e2e L1 matrix report writer (JSON + Markdown summary).
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { MatrixReport } from "./types.ts";

export interface ReportPaths {
  readonly jsonPath: string;
  readonly markdownPath: string;
}

export function writeMatrixReport(
  report: MatrixReport,
  reportDir: string,
  log: (line: string) => void,
): ReportPaths {
  mkdirSync(reportDir, { recursive: true });
  const jsonPath = join(reportDir, "e2e-l1-matrix.json");
  const markdownPath = join(reportDir, "e2e-l1-matrix.md");
  writeFileSync(jsonPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
  writeFileSync(markdownPath, renderMarkdown(report), "utf8");
  log(
    `event=e2e_report path=${jsonPath} markdown=${markdownPath} backends=${report.summary.backends} finalized=${report.summary.finalizedBackends} ok=${report.summary.ok ? "true" : "false"}`,
  );
  return { jsonPath, markdownPath };
}

function renderMarkdown(report: MatrixReport): string {
  const lines: string[] = [];
  lines.push("# E2E L1 matrix report");
  lines.push("");
  lines.push(`- schema: ${report.schema}`);
  lines.push(`- protocol: hydra-node ${report.protocolVersion}`);
  lines.push(`- generated: ${report.generatedAt}`);
  lines.push(`- mode: ${report.mode}`);
  lines.push(
    `- summary: ${report.summary.okBackends}/${report.summary.backends} backends ok, ${report.summary.finalizedBackends} finalized`,
  );
  lines.push("");
  lines.push("| backend | kind | transport | target | probe | headId | snapshots | restart | HeadIsFinalized |");
  lines.push("|---|---|---|---|---|---|---|---|---|");
  for (const backend of report.backends) {
    const lc = backend.lifecycle;
    const restart = lc === null ? "n/a" : `${lc.restart.stateMatch ? "match" : "mismatch"}`;
    lines.push(
      `| ${backend.name} | ${backend.kind} | ${backend.transport} | ${backend.target} | ${backend.probe.mode}:${backend.probe.ok ? "ok" : "fail"} | ${lc?.headId ?? "-"} | ${lc === null ? "-" : lc.snapshotNumbers.join(",")} | ${restart} | ${lc === null ? "-" : lc.headIsFinalized} |`,
    );
  }
  lines.push("");
  for (const backend of report.backends) {
    const lc = backend.lifecycle;
    if (lc === null) {
      lines.push(`## ${backend.name}`);
      lines.push(`- status: failed (${backend.error ?? backend.probe.detail})`);
      lines.push("");
      continue;
    }
    lines.push(`## ${backend.name}`);
    lines.push(`- headId: ${lc.headId}`);
    lines.push(`- headSeed: ${lc.headSeed}`);
    lines.push(`- steps: ${lc.steps.map((s) => `${s.step}(${s.state},sn=${s.snapshotNumber},v=${s.snapshotVersion})`).join(" -> ")}`);
    lines.push(
      `- restart: ${lc.restart.nodeRole} node=${lc.restart.nodeId} replayedEvents=${lc.restart.replayedEvents} stateMatch=${lc.restart.stateMatch}`,
    );
    for (const node of lc.nodes) {
      lines.push(
        `- node ${node.role}: nodeId=${node.nodeId} onChainId=${node.onChainId} final=${node.finalState} head=${node.finalHeadId} HeadIsFinalized=${node.headIsFinalized}`,
      );
    }
    lines.push(`- api outputs: ${lc.apiOutputTags.join(", ")}`);
    lines.push("");
  }
  return `${lines.join("\n")}\n`;
}
