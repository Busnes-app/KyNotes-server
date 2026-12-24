import { useSyncExternalStore } from "react";
import { mergeFloor, retiredBy, type KeyFloor, type KeyState } from "./keyring";

/**
 * This tab's one in-memory sharing floor per container, shared by every component. Add-only: a
 * floor only rises until clearFloors (sign-out). Key decisions read floorOf at decision time.
 */
let floors: Readonly<Record<string, KeyFloor>> = {};
/** Peer raises for containers this tab has not loaded: never a loaded floor, only a minimum applied on load. */
let pending: Record<string, KeyFloor> = {};
/**
 * The highest generation the server reported here, or a tab of the version before said, above what this tab
 * knew. It is used up by the first key another tab names below it, or by the first one this tab knows at all:
 * that key may have been accepted before the report, so it is retired too. Only once, so that a number that
 * is far too high can't retire every key made after it.
 */
let claims: Record<string, number> = {};
/** What tabs of the version before said: a number counts once, however often they repeat it. */
let counted: Record<string, Set<number>> = {};
const listeners = new Set<() => void>();
const changed = () => { for (const listener of listeners) listener(); };
const merge = (containerID: string, floor: KeyFloor) => {
  const minimum = pending[containerID], known = heard(containerID).generation;
  if (minimum) delete pending[containerID];
  floors = { ...floors, [containerID]: mergeFloor(mergeFloor(floors[containerID], floor), minimum ?? {}) };
  if (!known) useClaim(containerID);
  changed();
};

/**
 * Other tabs of this origin hear every raise: numbers and the account, nothing secret. A message is another
 * tab's proven floor: validated here and merged add-only. For a container this tab has not loaded it is kept
 * as a minimum applied when the stored floor loads; it never makes a floor known. What is news here is stored
 * at once (keepNews), since the tab that says it may not have been able to. A tab of another account isn't heard.
 * A forged one can at most raise a floor (denial of service, never a key).
 */
const channel = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel("kynotes-floors-2");
// -2: a tab still running the version before says one number on kynotes-floors, the higher of what it accepted
// and what a server only reported to it. So it counts as a report here (reportedTo): it retires a key, and is
// never a floor. That tab is told there what this one knows, in its own terms: it stops writing below the
// generation. It reads no other field, so relayed marks our own messages for tabs like this one.
const older = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel("kynotes-floors");
const containerIDPattern = /^cnt_[0-9abcdefghjkmnpqrstvwxyz]{26}$/;
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
if (channel) channel.onmessage = (event: MessageEvent) => {
  const { containerID, shared, generation, retired = 0 } = (event.data ?? {}) as Record<string, unknown>;
  if (keeper && (event.data as { userID?: unknown } | null)?.userID !== keeper.userID) return;
  if (typeof containerID !== "string" || !containerIDPattern.test(containerID)) return;
  if (!count(shared) || !count(generation) || !count(retired)) return;
  const before = heard(containerID);
  hold(containerID, { shared, generation, retired });
  if (generation > (before.generation ?? 0)) useClaim(containerID);
  keepNews(containerID, before);
};
if (older) older.onmessage = (event: MessageEvent) => {
  const { containerID, shared, generation, relayed } = (event.data ?? {}) as Record<string, unknown>;
  if (relayed !== undefined || typeof containerID !== "string" || !containerIDPattern.test(containerID)) return;
  if (!count(shared) || !count(generation) || counted[containerID]?.has(generation)) return;
  (counted[containerID] ??= new Set()).add(generation);
  const before = heard(containerID);
  reportedTo(containerID, generation);
  keepNews(containerID, before);
};
/** Whose vault this tab stores key memory in: the mounted workspace's. None mounted, nothing is stored. */
let keeper: { userID: string; save: (containerID: string, state: KeyState) => Promise<boolean> } | undefined;
export function setFloorKeeper(next: NonNullable<typeof keeper>): () => void {
  keeper = next;
  return () => { if (keeper === next) keeper = undefined; };
}
/** What this device stores of a floor. Its generation was accepted in this browser, by this tab or another one: that is the mark. */
export const floorState = ({ generation = 0, retired }: KeyFloor): KeyState => ({ mark: generation, digests: {}, ...(retired ? { retired } : {}) });
/** Stores what this tab now holds above before. A failed save loses nothing: it stays in memory, and the next listing tries again (observe.ts). */
const keepNews = (containerID: string, before: KeyFloor) => {
  const now = heard(containerID);
  if ((now.generation ?? 0) > (before.generation ?? 0) || (now.retired ?? 0) > (before.retired ?? 0)) void keeper?.save(containerID, floorState(now)).catch(() => false);
};
const heard = (containerID: string): KeyFloor => floors[containerID] ?? pending[containerID] ?? {};
const hold = (containerID: string, floor: KeyFloor) => {
  if (floors[containerID]) merge(containerID, floor);
  else pending[containerID] = mergeFloor(pending[containerID], floor);
};
/** Retires the key this tab knows now if an open claim is higher, and uses that claim up. */
const useClaim = (containerID: string) => {
  const { generation = 0 } = heard(containerID);
  if (!generation || !(claims[containerID] > generation)) return;
  delete claims[containerID];
  hold(containerID, { retired: generation });
};
/**
 * The server reports generation for a container: one above what this tab holds or was told retires that
 * (retiredBy). Returns the floor, or the minimum for a container this tab hasn't loaded: that stays unknown.
 */
export function reportedTo(containerID: string, generation: number): KeyFloor {
  const known = heard(containerID).generation ?? 0;
  if (generation > known) claims[containerID] = Math.max(claims[containerID] ?? 0, generation);
  const retired = retiredBy(generation, { mark: known });
  if (retired && floors[containerID]) return raiseFloorIn(containerID, { retired });
  if (retired) hold(containerID, { retired });
  return heard(containerID);
}

/** undefined: not loaded in this tab, so no key. */
export const floorOf = (containerID: string): KeyFloor | undefined => floors[containerID];
/** Raises this tab's floor and tells the others; returns it as it is now. */
export function raiseFloorIn(containerID: string, floor: KeyFloor): KeyFloor {
  const before = mergeFloor(heard(containerID), floor);
  merge(containerID, floor);
  keepNews(containerID, before); // an open claim retired it
  const { shared = 0, generation = 0, retired = 0 } = floors[containerID];
  channel?.postMessage({ userID: keeper?.userID, containerID, shared, generation, retired });
  older?.postMessage({ containerID, shared, generation: Math.max(generation, retired && retired + 1), relayed: true });
  return floors[containerID];
}
export function clearFloors(): void {
  floors = {};
  pending = {};
  claims = {};
  counted = {};
  changed();
}
const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
/** Re-renders the caller when any floor rises. */
export const useFloors = () => useSyncExternalStore(subscribe, () => floors);
