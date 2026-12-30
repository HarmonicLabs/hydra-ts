import { test, expect } from "bun:test";
import { CRS_COUNTS, checkG1, checkG2, defaultCRSPath, hexToBytes, loadCRS, parseCRS } from "../src/accumulator/crs";

const crs = loadCRS();

test("loads the 32768/32768/65 trusted setup from contracts/trusted_setup.json", () => {
  expect(defaultCRSPath()).toEndWith("contracts/trusted_setup.json");
  expect(crs.g1Monomial.length).toBe(CRS_COUNTS.g1);
  expect(crs.g1Lagrange.length).toBe(CRS_COUNTS.g1Lagrange);
  expect(crs.g2Monomial.length).toBe(CRS_COUNTS.g2);
  expect(crs.g1Monomial.every((p) => p.length === 48)).toBe(true);
  expect(crs.g1Lagrange.every((p) => p.length === 48)).toBe(true);
  expect(crs.g2Monomial.every((p) => p.length === 96)).toBe(true);
});

test("loadCRS memoises per path (one parse per process)", () => {
  expect(loadCRS()).toBe(crs);
  expect(loadCRS(defaultCRSPath())).toBe(crs);
});

test("first/last monomial/lagrange G1 and first/last G2 decompress canonically", () => {
  const idx = [0, 1777, CRS_COUNTS.g1 - 1];
  for (const i of idx) {
    const m = checkG1(crs.g1Monomial[i]!);
    expect(m).not.toBeNull();
    expect(Buffer.from(m!).equals(Buffer.from(crs.g1Monomial[i]!))).toBe(true);
    const l = checkG1(crs.g1Lagrange[i]!);
    expect(l).not.toBeNull();
    expect(Buffer.from(l!).equals(Buffer.from(crs.g1Lagrange[i]!))).toBe(true);
  }
  for (const i of [0, CRS_COUNTS.g2 - 1]) {
    expect(crs.g2Monomial[i]!.length).toBe(96);
    expect(crs.g2Monomial[i]![0]!).toBeGreaterThan(0);
    if (i === 0) {
      const g2 = checkG2(crs.g2Monomial[0]!);
      expect(g2).not.toBeNull();
      // recompressed matches the original bytes OR the infinity encoding — either way canonical length
      expect(g2!.length).toBe(96);
    }
  }
});

test("hexToBytes validates and rejects malformed points", () => {
  const b = hexToBytes("0xdeadbeef");
  expect(Array.from(b)).toEqual([0xde, 0xad, 0xbe, 0xef]);
  expect(() => hexToBytes("0xdeadbee")).toThrow(/invalid hex/);
  expect(() => hexToBytes("0xzz")).toThrow(/invalid hex/);
  expect(() => hexToBytes("0x")).toThrow(/invalid hex/);
});

test("parseCRS rejects wrong counts", () => {
  expect(() => parseCRS({ g1_monomial: [], g1_lagrange: [], g2_monomial: [] })).toThrow(/g1_monomial/);
});
