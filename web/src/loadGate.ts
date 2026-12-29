/**
 * One background key pass at a time. A look that comes while one runs is dropped (the next is seconds
 * away); a refresh waits for it, and only the newest one runs.
 */
export function passLane() {
  let busy = false;
  let next: (() => Promise<unknown>) | undefined;
  const start = (run: () => Promise<unknown>) => {
    busy = true;
    void run().catch(() => undefined).finally(() => {
      busy = false;
      const due = next;
      next = undefined;
      if (due) start(due);
    });
  };
  return {
    look(run: () => Promise<unknown>) { if (!busy) start(run); },
    refresh(run: () => Promise<unknown>) { if (busy) next = run; else start(run); },
  };
}

/**
 * A pass for each notebook in turn. left: those whose pass says so. The first that fails, or where the person said
 * no ("stop"), ends it, since the next would ask the same again; it and those after it are left too.
 */
export async function passEach<C>(notebooks: readonly C[], pass: (notebook: C) => Promise<boolean | "stop">): Promise<{ left: C[]; error?: unknown }> {
  const left: C[] = [];
  for (const [at, notebook] of notebooks.entries()) {
    try {
      const without = await pass(notebook);
      if (without === "stop") return { left: [...left, ...notebooks.slice(at)] };
      if (without) left.push(notebook);
    } catch (error) {
      return { left: [...left, ...notebooks.slice(at)], error };
    }
  }
  return { left };
}

/** Coming back to a tab starts a key pass only when it can matter: soon while somebody waits for keys, otherwise after a longer pause. */
export const passDue = (sinceLast: number, waits: boolean): boolean => sinceLast > (waits ? 15_000 : 5 * 60_000);

/** Who was invited in this tab to which notebook, and until when they are looked for sooner. */
export type Expected = Map<string, { until: number; people: Set<string> }>;
/**
 * A key pass for the invited people who are there by now. They are looked for until one has worked; what is
 * expected may have been replaced meanwhile, by another invitation.
 */
export async function passForJoined(expecting: Expected, id: string, there: readonly string[], pass: () => Promise<unknown>): Promise<void> {
  const joined = there.filter((who) => expecting.get(id)?.people.has(who));
  if (!joined.length || !(await pass().then(() => true, () => false))) return;
  const live = expecting.get(id);
  for (const who of joined) live?.people.delete(who);
  if (live && !live.people.size) expecting.delete(id);
}

/**
 * Notebook loads where only the newest may finish. Each begin() supersedes every earlier ticket,
 * a second load of the same notebook included (an automatic load plus a click).
 */
export function loadGate() {
  let latest = 0, added = 0;
  return {
    begin() {
      const ticket = ++latest;
      return { superseded: () => latest !== ticket };
    },
    /** A notebook this tab made joined its list: a list fetched before may lack it. No load is superseded. */
    listed() { added++; },
    /** Whether any load began or a notebook was listed after this call, without superseding the one in flight. */
    mark() {
      const at = latest, had = added;
      return () => latest !== at || added !== had;
    },
  };
}
