import { useSyncExternalStore } from "react";
import { mergeFloor, retiredBy, type KeyFloor } from "./keyring";

/**
 * This tab's one in-memory sharing floor per container, shared by every component. Add-only: a
 * floor only rises until clearFloors (sign-out). Key decisions read floorOf at decision time.
 */
let floors: Readonly<Record<string, KeyFloor>> = {};
/** Peer raises for containers this tab has not loaded: never a loaded floor, only a minimum applied on load. */
let pending: Record<string, KeyFloor> = {};
/**
 * The highest generation the server reported here above what this tab knew. It is used up by the first
 * key another tab names below it: that key may have been accepted before the report, so it is retired too.
 * Only once, so that a number that is far too high can't retire every key made after it.
 */
let claims: Record<string, number> = {};
const listeners = new Set<() => void>();
const changed = () => { for (const listener of listeners) listener(); };
const merge = (containerID: string, floor: KeyFloor) => {
  const minimum = pending[containerID];
  if (minimum) delete pending[containerID];
  floors = { ...floors, [containerID]: mergeFloor(mergeFloor(floors[containerID], floor), minimum ?? {}) };
  changed();
};

/**
 * Other tabs of this origin hear every raise: numbers only, nothing secret. A message is another
 * tab's proven floor: validated here and merged add-only, in memory only. For a container this tab has not
 * loaded it is kept as a minimum applied when the stored floor loads; it never makes a floor known.
 * A forged one can at most raise a floor (denial of service, never a key).
 */
const channel = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel("kynotes-floors-2");
// -2: a tab still running an older build sends generations a server only reported on kynotes-floors. Nothing is
// read there, but it is told what this tab knows, in its own terms: it stops writing below the generation.
const older = typeof BroadcastChannel === "undefined" ? null : new BroadcastChannel("kynotes-floors");
const containerIDPattern = /^cnt_[0-9abcdefghjkmnpqrstvwxyz]{26}$/;
const count = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
if (channel) channel.onmessage = (event: MessageEvent) => {
  const { containerID, shared, generation, retired = 0 } = (event.data ?? {}) as Record<string, unknown>;
  if (typeof containerID !== "string" || !containerIDPattern.test(containerID)) return;
  if (!count(shared) || !count(generation) || !count(retired)) return;
  const isNew = generation > (heard(containerID).generation ?? 0);
  hold(containerID, { shared, generation, retired });
  if (isNew && claims[containerID] > generation) {
    delete claims[containerID];
    hold(containerID, { retired: generation });
  }
};
const heard = (containerID: string): KeyFloor => floors[containerID] ?? pending[containerID] ?? {};
const hold = (containerID: string, floor: KeyFloor) => {
  if (floors[containerID]) merge(containerID, floor);
  else pending[containerID] = mergeFloor(pending[containerID], floor);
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
  merge(containerID, floor);
  const { shared = 0, generation = 0, retired = 0 } = floors[containerID];
  channel?.postMessage({ containerID, shared, generation, retired });
  older?.postMessage({ containerID, shared, generation: Math.max(generation, retired && retired + 1) });
  return floors[containerID];
}
export function clearFloors(): void {
  floors = {};
  pending = {};
  claims = {};
  changed();
}
const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
/** Re-renders the caller when any floor rises. */
export const useFloors = () => useSyncExternalStore(subscribe, () => floors);
