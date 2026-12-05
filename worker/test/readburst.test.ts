// A2 counts distinct keys and projects per window, not reads (src/readburst.ts).
import { describe, it, expect } from "vitest";
import { env } from "cloudflare:test";
import { updateReadBurst, READ_BURST_DISTINCT_KEYS, READ_BURST_PROJECTS, type ReadBurstState } from "../src/readburst.js";
import { auditAppendBatch } from "../src/audit.js";
import type { AuditRow } from "../src/audit.js";

const empty = (): ReadBurstState => ({ keys: [], projects: [] });

const keysOf = (n: number, prefix = "K") => Array.from({ length: n }, (_, i) => `${prefix}${i}`);

describe("A2 value-read burst", () => {
  it("repeated execs of the same project never fire, however many reads they make", () => {
    let state = empty();
    const exec = keysOf(60);
    for (let i = 0; i < 100; i++) {
      const u = updateReadBurst(state, "emlak-radar", exec);
      expect(u.fire).toBe(false);
      state = u.next;
    }
    expect(state.keys.length).toBe(60);
    expect(state.projects).toEqual(["emlak-radar"]);
  });

  it("a normal busy window (194 keys in 13 projects, the measured peak) does not fire", () => {
    let state = empty();
    let fired = false;
    for (let p = 0; p < 13; p++) {
      const u = updateReadBurst(state, `proj${p}`, keysOf(p < 12 ? 15 : 14, `p${p}k`));
      fired ||= u.fire;
      state = u.next;
    }
    expect(state.keys.length).toBe(194);
    expect(fired).toBe(false);
  });

  it("fires once when distinct keys cross the threshold, and not again in the window", () => {
    let state = empty();
    const fires: boolean[] = [];
    for (let p = 0; p < 10; p++) {
      const u = updateReadBurst(state, `proj${p}`, keysOf(40, `p${p}k`));
      fires.push(u.fire);
      state = u.next;
    }
    expect(state.keys.length).toBe(400);
    expect(fires.filter(Boolean).length).toBe(1);
    expect(fires.indexOf(true)).toBe(Math.ceil(READ_BURST_DISTINCT_KEYS / 40) - 1);
  });

  it("fires when many projects are read, even with few keys each", () => {
    let state = empty();
    const fires: boolean[] = [];
    for (let p = 0; p < READ_BURST_PROJECTS; p++) {
      const u = updateReadBurst(state, `proj${p}`, ["ONE"]);
      fires.push(u.fire);
      state = u.next;
    }
    expect(fires.lastIndexOf(true)).toBe(READ_BURST_PROJECTS - 1);
    expect(fires.filter(Boolean).length).toBe(1);
  });

  it("the same key name in two projects counts twice", () => {
    const u = updateReadBurst(updateReadBurst(empty(), "a", ["TOKEN"]).next, "b", ["TOKEN"]);
    expect(u.next.keys.sort()).toEqual(["a/TOKEN", "b/TOKEN"]);
  });

  it("parallel bulk reads across many projects are counted atomically by the audit DO and fire once", async () => {
    const principal = `burst-${crypto.randomUUID()}@wapps.dev`;
    const read = (project: string): AuditRow[] =>
      Array.from({ length: 25 }, (_, i) => ({ principal, principal_type: "human", project, key: `K${i}`, verb: "value.read.bulk", decision: "allow", intent: null, ip: null, cf_ray: null, token_jti: null }) as AuditRow);
    // 20 projects x 25 keys = 500 distinct keys, all sent at once: a read-modify-write
    // counter outside the DO would lose names to the race and never cross the threshold.
    const acks = await Promise.all(Array.from({ length: 20 }, (_, p) => auditAppendBatch(env.AUDIT_LOG, read(`proj${p}`), { requestId: crypto.randomUUID() })));
    const fired = acks.filter((a) => a.readBurst);
    expect(fired.length).toBe(1);
    expect(fired[0].readBurst?.principal).toBe(principal);
  });

  it("the audit DO does not fire on repeated reads of one project", async () => {
    const principal = `quiet-${crypto.randomUUID()}@wapps.dev`;
    const rows = Array.from({ length: 60 }, (_, i) => ({ principal, principal_type: "human", project: "emlak-radar", key: `K${i}`, verb: "value.read.bulk", decision: "allow", intent: null, ip: null, cf_ray: null, token_jti: null }) as AuditRow);
    for (let i = 0; i < 10; i++) {
      const ack = await auditAppendBatch(env.AUDIT_LOG, rows, { requestId: crypto.randomUUID() });
      expect(ack.readBurst).toBeUndefined();
    }
  });
});
