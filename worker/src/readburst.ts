// A2 (value-read burst): how much of the store one principal read in one 10-minute window.
//
// The rule counts DISTINCT keys and distinct projects, not reads. Every `wapps secrets exec`
// reads all keys of a project and its shared ids (about 50), and every session runs as the
// owner's one principal, so a count of reads fired on almost every 10-minute window of normal
// work (2026-12-04/05: 50 alerts in 48 h, all A2, from repeated execs). Measured over 7 days
// of audit rows (2026-12-05): normal work peaks at 194 distinct keys and 13 projects in one
// window; the store holds about 730 keys in 31 projects. The thresholds sit about 1.5x above
// that peak and still fire well before half of the store is read. A deliberate read of a
// planted key is caught on the first read by A11 (the tripwire), with no threshold.

export const READ_BURST_WINDOW_MS = 600_000;
export const READ_BURST_DISTINCT_KEYS = 300;
export const READ_BURST_PROJECTS = 16;

/** What one window has seen so far: distinct `project/key` names and distinct projects. */
export interface ReadBurstState {
  keys: string[];
  projects: string[];
}

export interface ReadBurstUpdate {
  next: ReadBurstState;
  /** True only on the read that first crosses a threshold in this window. */
  fire: boolean;
}

/** Parses a stored window; anything unreadable counts as an empty window. */
export function parseReadBurst(raw: string | null): ReadBurstState {
  if (raw === null) return { keys: [], projects: [] };
  try {
    const v = JSON.parse(raw) as Partial<ReadBurstState>;
    const keys = Array.isArray(v.keys) ? v.keys.filter((k): k is string => typeof k === "string") : [];
    const projects = Array.isArray(v.projects) ? v.projects.filter((p): p is string => typeof p === "string") : [];
    return { keys, projects };
  } catch {
    return { keys: [], projects: [] };
  }
}

function crossed(state: ReadBurstState): boolean {
  return state.keys.length >= READ_BURST_DISTINCT_KEYS || state.projects.length >= READ_BURST_PROJECTS;
}

/** Adds one read of `keys` in `project` to the window and says whether the alert fires now. */
export function updateReadBurst(prev: ReadBurstState, project: string, keys: string[]): ReadBurstUpdate {
  const keySet = new Set(prev.keys);
  for (const k of keys) keySet.add(`${project}/${k}`);
  const projectSet = new Set(prev.projects);
  projectSet.add(project);
  const next = { keys: [...keySet], projects: [...projectSet] };
  return { next, fire: !crossed(prev) && crossed(next) };
}
