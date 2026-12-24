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

/** Coming back to a tab starts a key pass only when it can matter: soon while somebody waits for keys, otherwise after a longer pause. */
export const passDue = (sinceLast: number, waits: boolean): boolean => sinceLast > (waits ? 15_000 : 5 * 60_000);

/**
 * Notebook loads where only the newest may finish. Each begin() supersedes every earlier ticket,
 * a second load of the same notebook included (an automatic load plus a click).
 */
export function loadGate() {
  let latest = 0;
  return {
    begin() {
      const ticket = ++latest;
      return { superseded: () => latest !== ticket };
    },
    /** Whether any load began after this call, without superseding the one in flight. */
    mark() {
      const at = latest;
      return () => latest !== at;
    },
  };
}
