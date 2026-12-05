// A2 counts distinct keys and projects per window, not reads (src/readburst.ts).
import { describe, it, expect } from "vitest";
import { parseReadBurst, updateReadBurst, READ_BURST_DISTINCT_KEYS, READ_BURST_PROJECTS } from "../src/readburst.js";

const keysOf = (n: number, prefix = "K") => Array.from({ length: n }, (_, i) => `${prefix}${i}`);

describe("A2 value-read burst", () => {
  it("repeated execs of the same project never fire, however many reads they make", () => {
    let state = parseReadBurst(null);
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
    let state = parseReadBurst(null);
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
    let state = parseReadBurst(null);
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
    let state = parseReadBurst(null);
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
    const u = updateReadBurst(updateReadBurst(parseReadBurst(null), "a", ["TOKEN"]).next, "b", ["TOKEN"]);
    expect(u.next.keys.sort()).toEqual(["a/TOKEN", "b/TOKEN"]);
  });

  it("an unreadable stored window counts as empty", () => {
    expect(parseReadBurst("not json")).toEqual({ keys: [], projects: [] });
    expect(parseReadBurst('{"keys":[1,"x"],"projects":"y"}')).toEqual({ keys: ["x"], projects: [] });
  });
});
