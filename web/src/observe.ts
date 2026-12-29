import { containers, createContainer } from "./api";
import { floorState, raiseFloorIn, reportedTo, told } from "./floors";
import { provenFloor, type KeyState } from "./keyring";
import { NotConfirmedError } from "./reauth";
import { PageGoneError } from "./whileThere";

/** This device's key memory; its floor goes to the tab-wide store (floors.ts). */
export type FloorSink = {
  load: (containerID: string) => Promise<KeyState>;
  save: (containerID: string, state: KeyState) => Promise<boolean>;
};

/**
 * Every container row the server sends passes here before anyone uses it: this device's stored
 * floor is in memory first, together with what other tabs said. The generations the row reports are only a
 * claim and raise nothing; but one higher than this device's own retires that (reportedTo), here and in
 * storage, which also gets whatever this tab knows retired and storage doesn't, here or in another tab that could
 * not store it then. A key accepted here and not stored waits for the next key pass, which stores it with its digest. Storage that can't be read leaves the floor this tab holds;
 * unknown stays unknown. A page that is gone raises nothing: its floors were cleared with the sign-out.
 */
export async function observeContainer<C extends { id: string; keyGeneration: number }>(sink: FloorSink, container: C): Promise<C> {
  const stored = await sink.load(container.id).catch((error) => { if (error instanceof PageGoneError) throw error; return undefined; });
  if (stored) raiseFloorIn(container.id, provenFloor(stored));
  reportedTo(container.id, container.keyGeneration);
  const floor = told(container.id);
  if ((floor.retired ?? 0) > (stored?.retired ?? 0)) await sink.save(container.id, floorState(floor)).catch(() => false);
  return container;
}
export const observeContainers = <C extends { id: string; keyGeneration: number }>(sink: FloorSink, list: C[]) => Promise.all(list.map((entry) => observeContainer(sink, entry)));

// The only callers of the raw container fetchers; every other module imports these instead (observe.test.ts).
export const listContainers = async (sink: FloorSink) => observeContainers(sink, await containers());
export const newContainer = async (sink: FloorSink, ...args: Parameters<typeof createContainer>) => observeContainer(sink, await createContainer(...args));

export const NOT_CREATED = "The notebook could not get its own key, so it was not created. Try again.";
/** A new notebook got no key. why: what to say once it is deleted, instead of NOT_CREATED; joined: somebody was there who had not been named. */
export class UnkeyedError extends Error {
  constructor(message: string, readonly why?: string, readonly joined = false) {
    super(message);
    this.name = "UnkeyedError";
  }
}
export const UNNAMED = "The notebook was created, but its name could not be saved. It is in your list without a name: open it and rename it.";
/** A new notebook has its key, and others may have it too: only its name is missing, so it stays. */
export class UnnamedError extends Error {
  constructor(options?: ErrorOptions) {
    super(UNNAMED, options);
    this.name = "UnnamedError";
  }
}
/**
 * Creates a container, then keys and names it (setUp). If setUp fails before it has a key, remove may delete it
 * while it is blank, rather than leave an "Unnamed" notebook behind; NOT_CREATED, why (UnkeyedError) or
 * that the person did not confirm it (NotConfirmedError) then says so. Otherwise it stays (kept), somebody may already write in it, and setUp's own error stands (UNNAMED; NOT_KEYED: reopen it to finish).
 */
export async function createKeyed<C extends { id: string }>(create: () => Promise<C>, setUp: (created: C) => Promise<C>, remove: (id: string) => Promise<void>, kept: (created: C) => void = () => {}): Promise<C> {
  const created = await create();
  try {
    return await setUp(created);
  } catch (error) {
    if (!(error instanceof UnnamedError) && await remove(created.id).then(() => true, () => false)) throw new Error((error instanceof UnkeyedError && error.why) || (error instanceof NotConfirmedError && `${error.message}. No notebook was created.`) || NOT_CREATED, { cause: error });
    kept(created);
    throw error;
  }
}

/**
 * Makes a notebook for exactly the people who were named (ask). Somebody who joins in between gets nothing and the
 * notebook is not made: the people are read and named anew. undefined: the person said no.
 */
export async function createFor<P, C>(people: () => Promise<P[]>, ask: (people: P[], changed: boolean) => boolean, create: (people: P[]) => Promise<C>): Promise<C | undefined> {
  for (let joined: unknown; ;) {
    const there = await people();
    if (joined && !there.length) throw joined;
    if (there.length && !ask(there, joined !== undefined)) return undefined;
    try {
      return await create(there);
    } catch (error) {
      if (!(error instanceof Error && error.cause instanceof UnkeyedError && error.cause.joined)) throw error;
      joined = error;
    }
  }
}
