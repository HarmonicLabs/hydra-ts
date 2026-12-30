import { test, expect } from "bun:test";
import { HYDRA_PROTOCOL_VERSION, HYDRA_TS_VERSION, NETWORK_PROTOCOL_VERSION } from "../src/index";

test("targets hydra-node protocol 2.5.0 and network protocol version 2", () => {
  expect(HYDRA_PROTOCOL_VERSION).toBe("2.5.0");
  expect(NETWORK_PROTOCOL_VERSION).toBe(2);
  expect(HYDRA_TS_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
});

test("--version prints hydra-ts and the protocol version", () => {
  const proc = Bun.spawnSync(["bun", "src/index.ts", "--version"], { cwd: `${import.meta.dir}/..` });
  expect(proc.exitCode).toBe(0);
  const out = proc.stdout.toString();
  expect(out).toContain("hydra-ts");
  expect(out).toContain("2.5.0");
});

test("no args prints usage, exit 0", () => {
  const proc = Bun.spawnSync(["bun", "src/index.ts"], { cwd: `${import.meta.dir}/..` });
  expect(proc.exitCode).toBe(0);
  expect(proc.stdout.toString()).toContain("Usage: hydra-ts");
});
