import { generatePQIdentityReady as generateIdentity } from "./pqIdentity";
import "fake-indexeddb/auto";
import { bytesToHex } from "@noble/ciphers/utils.js";
import { afterEach, beforeEach, describe, expect, it, vi, type Mock } from "vitest";
import { base64, fromBase64, sha256, type KeyRef } from "./crypto";
import type { PublicIdentity } from "./identity";
import { memberKeyStatus, mergeFloor, newContainerKey, openKeyring, ownEnvelopes, provenFloor, readKeys, sealFor, writeKey, type Envelope, type InvitationEnvelope, type KeyFloor, type Keyring, type KeyState, type Member, type ReportedContainer } from "./keyring";
import { confirmedPins, inviteWithKeys, leftWithout, openedOwn, passUnlessSame, syncContainerKeys, type Caller, type InviteAPI, type InviteKeys, type InviteTarget, type KeyAPI, type PinStore } from "./keyService";
import { clearFloors, floorOf, floorState, raiseFloorIn, reportedTo } from "./floors";
import { passNotices } from "./keyNotices";
import { PageGoneError } from "./whileThere";
import { sendEnvelopes, sendInvitation, sendNextKey, setWriteKeySource } from "./outbound";
import { observeContainer } from "./observe";
import { confirmFingerprintChange, displayName, isPinConfirmation, type PinChange, type PinConfirmation, type Pins } from "./pins";

import { AUTH_ENVELOPE_ALG, readSenderNote, signSenderNote, wrapEnvelopeForVector } from "./teamKeys";
import { clearAllDeviceKeys, getKeyState, getPins, storeConfirmedPin, openVault, storeKeyPass, storeKeyState, storePins, type KeysKept, type PinsStored } from "./storage";

const cnt = `cnt_${"a".repeat(26)}`;
const user = (name: string, c: string, role: string, withIdentity = true) => {
  const id = generateIdentity();
  const userId = `usr_${c.repeat(26)}`;
  return {
    member: { userId, username: name, role } as Member,
    held: withIdentity ? { ...id, deviceId: `dev_${c.repeat(26)}` } : undefined,
    public: withIdentity ? { deviceId: `dev_${c.repeat(26)}`, publicKey: base64(id.publicKey), fingerprint: "" } as PublicIdentity : undefined,
  };
};
type User = ReturnType<typeof user>;
const conflict = () => Object.assign(new Error("conflict"), { code: "already_exists" });

/** In-memory server with the P2/P3a envelope rules that matter to the client. */
function server(users: User[], generation = 1, shared = 0) {
  const state = { generation, shared, envelopes: [] as Envelope[], members: users };
  const accept = (rows: Envelope[], at: (row: Envelope) => boolean) => {
    for (const row of rows) {
      if (!at(row) || state.envelopes.some((e) => e.deviceId === row.deviceId && e.keyGeneration === row.keyGeneration)) throw conflict();
    }
    state.envelopes.push(...rows);
  };
  const api: KeyAPI = {
    container: async () => ({ id: cnt, keyGeneration: state.generation, sharedGeneration: state.shared }),
    envelopes: async () => state.envelopes.map((row) => ({ ...row })),
    members: async () => state.members.map((entry) => entry.member),
    userIdentity: async (id) => state.members.find((entry) => entry.member.userId === id)?.public,
    stepUp: vi.fn(async () => {}),
    wrap: vi.fn(async (_cid, rows) => accept(rows, (row) => row.keyGeneration >= state.shared && row.keyGeneration <= state.generation && state.envelopes.some((e) => e.keyGeneration === row.keyGeneration))),
    rotate: vi.fn(async ({ keyGeneration: expected }, rows) => {
      if (expected !== state.generation) throw conflict();
      state.generation += 1;
      state.shared ||= state.generation;
      accept(rows, (row) => row.keyGeneration === state.generation);
      return { keyGeneration: state.generation };
    }),
    // Whose envelope a note is for is its signer's; every test here has one person who writes them.
    noteSenders: vi.fn(async (_containerID, notes) => {
      for (const { keyGeneration, note } of notes) for (const row of state.envelopes) {
        const signer = state.members.find((entry) => entry.held?.deviceId === row.deviceId)?.held;
        if (row.keyGeneration !== keyGeneration || row.senderNote || !signer) continue;
        if (await readSenderNote(fromBase64(note), row.alg, fromBase64(row.envelope), cnt, keyGeneration, signer).then(() => true, () => false)) row.senderNote = note;
      }
    }),
  };
  return { state, api };
}
/** This device's store; keeps pins add-only and only accepts real confirmations, like storage.ts. */
const memoryStore = (initial: Pins = {}, known: KeyState = { mark: 0, digests: {} }, keeps = true) => {
  let pins = initial;
  let state = known;
  let verified: Pins = {};
  return {
    load: async () => pins,
    addFresh: vi.fn(async (next: Pins): Promise<PinsStored> => {
      if (!keeps) return { ok: false, conflicts: [] };
      const conflicts = Object.keys(next).filter((member) => pins[member] !== undefined && pins[member] !== next[member]);
      if (conflicts.length) return { ok: false, conflicts };
      pins = { ...next, ...pins };
      return { ok: true };
    }),
    confirm: vi.fn(async (confirmation: PinConfirmation, expected: string | undefined) => { if (!isPinConfirmation(confirmation) || pins[confirmation.userId] !== expected) return false; pins = { ...pins, [confirmation.userId]: confirmation.key }; verified = { ...verified, [confirmation.userId]: confirmation.key }; return true; }),
    verified: async () => verified,
    loadKeyState: async () => state,
    saveKeyState: vi.fn(async (_cid: string, next: KeyState) => { state = { ...state, ...next, mark: Math.max(state.mark, next.mark), digests: { ...next.digests, ...state.digests } }; return true; }),
    /** As storeKeyPass, over whatever this store's other two do. */
    async keepPass(this: Pick<PinStore, "addFresh" | "saveKeyState">, cid: string, next: KeyState, from: KeyState, met?: Pins): Promise<KeysKept> {
      if (state.mark !== from.mark || JSON.stringify(state.digests) !== JSON.stringify(from.digests)) return { ok: false, conflicts: [], moved: true };
      const stored: PinsStored = met ? await this.addFresh(met) : { ok: true };
      if (!stored.ok) return stored;
      return (await this.saveKeyState(cid, next)) ? stored : { ok: false, conflicts: [] };
    },
    get: () => pins,
    known: () => state,
  } satisfies PinStore & Record<string, unknown>;
};
const shown = (u: User) => displayName(u.member.username, u.member.userId);
const untrusted = (...users: User[]) => ({ kind: "untrusted", members: users.map(shown), userIds: users.map((u) => u.member.userId) });
const as = (u: User, canWrap = true, recoverable = true) => ({ userId: u.member.userId, identity: u.held, canWrap, recoverable });
const never = () => false;

describe("syncContainerKeys", () => {
  it("mints once every member has an identity, and every member opens the same key", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    const result = await syncContainerKeys(api, cnt, as(owner), store, never);
    expect(result.minted).toBe(true);
    expect(result.container).toEqual({ id: cnt, keyGeneration: 2, sharedGeneration: 2 });
    expect(store.known().mark).toBe(2);
    const editorStore = memoryStore();
    const theirs = await syncContainerKeys(api, cnt, as(editor), editorStore, never);
    expect(theirs.ring.get(2)).toEqual(result.ring.get(2));
    expect(theirs.fresh.map((member) => member.username)).toEqual(["owner"]);
    expect(editorStore.get()).toEqual({ [owner.member.userId]: owner.public!.publicKey });
    expect(store.get()).toEqual({ [editor.member.userId]: editor.public!.publicKey });
    expect(state.envelopes).toHaveLength(2);
  });

  it("mints for keyed members even while one has no identity; that member is wrapped later", async () => {
    const owner = user("owner", "b", "owner"), sso = user("sso", "c", "editor", false);
    const { state, api } = server([owner, sso]);
    const result = await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    expect(result.minted).toBe(true);
    expect(state.envelopes.map((row) => row.deviceId)).toEqual([owner.held!.deviceId]);
  });

  it("waits for a recoverable identity before a first key, never before a re-mint", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    const waiting = await syncContainerKeys(api, cnt, as(owner, true, false), store, never);
    expect(waiting.plan).toEqual({ kind: "unrecoverable" });
    expect(api.rotate).not.toHaveBeenCalled();
    expect(api.stepUp).not.toHaveBeenCalled();
    // A caller that may not wrap still hears why; nothing is offered as "share keys".
    expect((await syncContainerKeys(api, cnt, as(owner, false, false), store, never)).plan).toEqual({ kind: "unrecoverable" });
    await syncContainerKeys(api, cnt, as(owner), store, never);
    state.generation += 1; // a removal: the new generation has no envelopes
    expect((await syncContainerKeys(api, cnt, as(owner, true, false), store, never)).minted).toBe(true);
  });

  it("re-mints after a removal and wraps history for a newcomer", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), newcomer = user("new", "d", "editor");
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), store, never);
    state.generation += 1; // removal of someone else: generation 3 has no envelopes
    const second = await syncContainerKeys(api, cnt, as(owner), store, never);
    expect(second.container.keyGeneration).toBe(4);
    state.members.push(newcomer);
    await syncContainerKeys(api, cnt, as(owner), store, never);
    const theirs = await syncContainerKeys(api, cnt, as(newcomer), memoryStore(), never);
    expect([...theirs.ring.keys()].sort()).toEqual([2, 4]);
  });

  it("after a member's reset, one steward pass mints the retired generation and wraps the history", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), store, never);
    // The editor resets: the server drops the old identity's envelopes and retires generation 2.
    const id = generateIdentity();
    const device = `dev_${"e".repeat(26)}`;
    const reset: User = { member: editor.member, held: { ...id, deviceId: device }, public: { deviceId: device, publicKey: base64(id.publicKey), fingerprint: "" } as PublicIdentity };
    state.members = [owner, reset];
    state.envelopes = state.envelopes.filter((row) => row.deviceId !== editor.held!.deviceId);
    state.generation += 1;
    const pass = await syncContainerKeys(api, cnt, as(owner), store, () => true);
    expect(pass.minted).toBe(true);
    expect(api.rotate).toHaveBeenCalledTimes(2);
    expect(api.wrap).toHaveBeenCalledTimes(1);
    expect(state.envelopes.filter((row) => row.deviceId === device).map((row) => row.keyGeneration).sort()).toEqual([2, 4]);
    expect(memberKeyStatus(pass.container, pass.members, pass.envelopes)[editor.member.userId]).toBe("has-key");
    const theirs = await syncContainerKeys(api, cnt, as(reset), memoryStore(), never);
    expect([...theirs.ring.keys()].sort()).toEqual([2, 4]);
    expect(theirs.ring.get(2)).toEqual(pass.ring.get(2));
  });

  it("still offers the older keys after a mint whose second write was cancelled, failed or left out", async () => {
    const reset = async (breaks: (api: KeyAPI, unverify: () => void) => void) => {
      const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
      const { state, api } = server([owner, editor]);
      const store = memoryStore();
      await syncContainerKeys(api, cnt, as(owner), store, never);
      const id = generateIdentity(), deviceId = `dev_${"e".repeat(26)}`;
      state.members = [owner, { ...editor, held: { ...id, deviceId }, public: { deviceId, publicKey: base64(id.publicKey), fingerprint: "" } }];
      state.envelopes = state.envelopes.filter((row) => row.deviceId !== editor.held!.deviceId);
      state.generation += 1;
      let vouched = true;
      breaks(api, () => { vouched = false; });
      return { pass: await syncContainerKeys(api, cnt, { ...as(owner), verify: async () => vouched }, store, () => true), state };
    };
    const left = [
      (api: KeyAPI) => { vi.mocked(api.stepUp).mockResolvedValueOnce(undefined).mockRejectedValueOnce(new Error("Action confirmation cancelled")); },
      (api: KeyAPI) => { vi.mocked(api.wrap).mockRejectedValueOnce(new Error("offline")); },
    ];
    for (const breaks of left) {
      const { pass, state } = await reset(breaks);
      expect(pass.minted).toBe(true);
      expect(state.envelopes.filter((row) => row.keyGeneration === 2)).toHaveLength(1);
      expect([pass.deferred, pass.waiting.map((member) => member.userId)]).toEqual([true, [`usr_${"c".repeat(26)}`]]);
    }
    expect((await reset(() => {})).pass.deferred).toBe(false);
    // The page is gone: that ends the pass, and is no failed write.
    await expect(reset((api) => { vi.mocked(api.wrap).mockRejectedValueOnce(new PageGoneError()); })).rejects.toThrow(PageGoneError);
  });

  it("a steward makes the next key for one this tab holds retired, also where that could not be stored", async () => {
    const owner = user("owner", "b", "owner");
    const { api } = server([owner]);
    const store = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), store, never);
    const pass = (retired?: number) => syncContainerKeys(api, cnt, as(owner), store, never, undefined, (_id, floor) => mergeFloor({ retired }, floor));
    expect((await pass()).minted).toBe(false);
    expect((await pass(2)).container.keyGeneration).toBe(3);
  });

  it("a mint's follow-up wrap is one write at most and never blocks the mint", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), newcomer = user("new", "d", "editor");
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), store, never);
    state.members.push(newcomer);
    state.generation += 1; // a removal and a newcomer at once
    vi.mocked(api.wrap).mockRejectedValueOnce(new Error("offline"));
    const pass = await syncContainerKeys(api, cnt, as(owner), store, never);
    expect(pass.minted).toBe(true);
    expect(api.wrap).toHaveBeenCalledTimes(1);
    expect(state.envelopes.filter((row) => row.deviceId === newcomer.held!.deviceId).map((row) => row.keyGeneration)).toEqual([4]);
    // The next pass wraps what is still missing.
    await syncContainerKeys(api, cnt, as(owner), store, never);
    expect(state.envelopes.filter((row) => row.deviceId === newcomer.held!.deviceId).map((row) => row.keyGeneration).sort()).toEqual([2, 4]);
  });

  it("stops at a changed colleague key unless the user confirms it", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const store = memoryStore({ [editor.member.userId]: base64(new Uint8Array(32).fill(9)) });
    const refused = await syncContainerKeys(api, cnt, as(owner), store, never);
    expect(refused.plan).toEqual(untrusted(editor));
    expect(api.rotate).not.toHaveBeenCalled();
    const confirm = vi.fn(() => true);
    const accepted = await syncContainerKeys(api, cnt, as(owner), store, confirm);
    expect(confirm).toHaveBeenCalledOnce();
    expect(accepted.minted).toBe(true);
    expect(store.get()[editor.member.userId]).toBe(editor.public!.publicKey);
  });

  it("re-reads and re-plans once when another steward rotated first", async () => {
    const owner = user("owner", "b", "owner"), admin = user("admin", "c", "admin");
    const { state, api } = server([owner, admin]);
    const rotate = api.rotate;
    let raced = false;
    // The admin's browser mints between the owner's read and the owner's rotation.
    const racing: KeyAPI = { ...api, rotate: async (container, rows) => {
      if (!raced) { raced = true; await syncContainerKeys(api, cnt, as(admin), memoryStore(), never); }
      return rotate(container, rows);
    } };
    const result = await syncContainerKeys(racing, cnt, as(owner), memoryStore(), never);
    expect(result.minted).toBe(false);
    expect(result.container.keyGeneration).toBe(2);
    expect(result.ring.size).toBe(1);
    expect(state.envelopes.filter((row) => row.keyGeneration === 2)).toHaveLength(2); // one key, no split
    // The admin was first pinned by the attempt that lost the race; it is still surfaced.
    expect(result.fresh.map((member) => member.username)).toEqual(["admin"]);
  });

  it("only reads keys for a member, or a session that may not wrap", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    await syncContainerKeys(api, cnt, as(editor), memoryStore(), never);
    await syncContainerKeys(api, cnt, as(owner, false), memoryStore(), never);
    expect(api.stepUp).not.toHaveBeenCalled();
    expect(api.rotate).not.toHaveBeenCalled();
  });

  it("gives a reader no key from a sender who is neither a steward nor pinned", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), reader = user("reader", "d", "viewer");
    const { state, api } = server([owner, editor, reader], 1, 1);
    const me = { ...editor.held!, userId: editor.member.userId };
    const target = { ...reader.member, identity: reader.public };
    state.envelopes.push((await sealFor(target, cnt, 1, newContainerKey(), me, {})).envelope);
    const store = memoryStore();
    const result = await syncContainerKeys(api, cnt, as(reader), store, never);
    expect(result.ring.size).toBe(0);
    expect(store.addFresh).not.toHaveBeenCalled();
    expect(store.get()).toEqual({});
  });

  it("persists nothing and writes nothing when a changed key is declined", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const stale = { [editor.member.userId]: base64(new Uint8Array(32).fill(9)) };
    const store = memoryStore(stale);
    const confirm = vi.fn(() => false);
    const result = await syncContainerKeys(api, cnt, as(owner), store, confirm);
    expect(confirm).toHaveBeenCalledWith([expect.objectContaining({ pinned: stale[editor.member.userId] })]);
    expect(result.plan).toEqual(untrusted(editor));
    expect(store.get()).toEqual(stale);
    expect(store.addFresh).not.toHaveBeenCalled();
    expect(store.confirm).not.toHaveBeenCalled();
    expect(api.stepUp).not.toHaveBeenCalled();
    expect(api.wrap).not.toHaveBeenCalled();
    expect(api.rotate).not.toHaveBeenCalled();
  });

  it("does not wrap when this device cannot keep a first-seen pin", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const result = await syncContainerKeys(api, cnt, as(owner), memoryStore({}, undefined, false), never);
    expect(result.plan).toEqual({ kind: "pins-unsaved" });
    expect(api.stepUp).not.toHaveBeenCalled();
    expect(api.rotate).not.toHaveBeenCalled();
    await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    const reader = await syncContainerKeys(api, cnt, as(editor), memoryStore({}, undefined, false), never);
    expect(reader.plan).toEqual({ kind: "pins-unsaved" });
  });

  it("surfaces a key conflict and never wraps that generation", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), newcomer = user("new", "d", "editor");
    const { state, api } = server([owner, editor]);
    const first = await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    // A reader that remembers a different key for generation 2 refuses the envelope.
    const remembered = memoryStore({}, { mark: 2, digests: { 2: "00".repeat(32) } });
    const reader = await syncContainerKeys(api, cnt, as(editor), remembered, never);
    expect(reader.conflicts).toEqual([2]);
    expect(reader.ring.has(2)).toBe(false);
    expect(remembered.known().digests[2]).toBe("00".repeat(32));
    // A steward holding a different key for generation 2 in this session does not wrap it.
    state.members.push(newcomer);
    const odd = new Map([[2, newContainerKey()]]);
    const steward = await syncContainerKeys(api, cnt, as(owner), memoryStore(), never, odd);
    expect(steward.conflicts).toEqual([2]);
    expect(steward.ring.get(2)).not.toEqual(first.ring.get(2));
    expect(steward.plan).toEqual({ kind: "idle" });
    expect(api.wrap).not.toHaveBeenCalled();
  });

  it("refuses a changed steward-sender key until the reader confirms it", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    const stale = { [owner.member.userId]: base64(new Uint8Array(32).fill(9)) };
    const store = memoryStore(stale);
    const declined = await syncContainerKeys(api, cnt, as(editor), store, never);
    expect(declined.plan).toEqual(untrusted(owner));
    expect(declined.changed.map((change) => change.member.username)).toEqual(["owner"]);
    expect(declined.ring.size).toBe(0);
    expect(store.get()).toEqual(stale);
    const accepted = await syncContainerKeys(api, cnt, as(editor), store, () => true);
    expect(store.confirm).toHaveBeenCalledOnce();
    expect(isPinConfirmation(store.confirm.mock.calls[0][0])).toBe(true);
    expect(accepted.ring.has(2)).toBe(true);
    expect(store.get()[owner.member.userId]).toBe(owner.public!.publicKey);
  });

  it("asks again when a confirmation reveals another changed recipient", async () => {
    const owner = user("owner", "b", "owner"), admin = user("admin", "c", "admin"), editor = user("editor", "d", "editor");
    const { state, api } = server([owner, admin]);
    await syncContainerKeys(api, cnt, as(admin), memoryStore(), never);
    state.members.push(editor);
    const nine = base64(new Uint8Array(32).fill(9));
    const store = memoryStore({ [admin.member.userId]: nine, [editor.member.userId]: nine });
    const confirm = vi.fn((_changes: PinChange[]) => true);
    const result = await syncContainerKeys(api, cnt, as(owner), store, confirm);
    expect(confirm.mock.calls.map(([changes]) => changes.map((change) => change.member.username))).toEqual([["admin"], ["editor"]]);
    expect(result.plan.kind).toBe("wrap");
    expect(state.envelopes.some((row) => row.deviceId === editor.public!.deviceId)).toBe(true);
  });

  it("only an explicit true confirms a changed key", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const store = memoryStore({ [editor.member.userId]: base64(new Uint8Array(32).fill(9)) });
    const result = await syncContainerKeys(api, cnt, as(owner), store, (() => "yes") as unknown as () => boolean);
    expect(result.plan).toEqual(untrusted(editor));
    expect(store.confirm).not.toHaveBeenCalled();
  });

  it("keeps key memory when the step-up fails, and reports an unsaved one", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), newcomer = user("new", "d", "editor");
    const { state, api } = server([owner, editor]);
    const minted = await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    expect(minted.keyStateSaved).toBe(true);
    state.members.push(newcomer);
    const store = memoryStore();
    const failing: KeyAPI = { ...api, stepUp: async () => { throw new Error("cancelled"); } };
    await expect(syncContainerKeys(failing, cnt, as(owner), store, never)).rejects.toThrow("cancelled");
    expect(store.known().mark).toBe(2);
    expect(Object.keys(store.known().digests)).toEqual(["2"]);
    const unkept = { ...memoryStore(), saveKeyState: async () => false };
    expect((await syncContainerKeys(api, cnt, as(editor), unkept, never)).keyStateSaved).toBe(false);
  });
});

vi.stubGlobal("localStorage", { getItem: () => null, removeItem: () => undefined });

/** The browser's real store (IndexedDB vault record), as main.tsx wires it. */
const vault = (u: User): PinStore => ({
  load: () => getPins("me", u.member.userId),
  addFresh: (pins) => storePins("me", u.member.userId, pins),
  confirm: (confirmation, expected) => storeConfirmedPin("me", u.member.userId, confirmation, expected),
  loadKeyState: (id) => getKeyState("me", u.member.userId, id),
  saveKeyState: (id, state) => storeKeyState("me", u.member.userId, id, state),
  keepPass: (id, state, from, pins) => storeKeyPass("me", u.member.userId, id, state, from, pins),
});

describe("sharing-state rollback", () => {
  beforeEach(async () => { await clearAllDeviceKeys(); await openVault("me"); });

  it("never writes, or reads below the first key, once this device accepted a key of the notebook, even after a reload", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { state, api } = server([owner, editor]);
    const ownerStore = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), ownerStore, never);
    const seen = await syncContainerKeys(api, cnt, as(editor), vault(editor), never);
    expect(writeKey(seen.container, seen.ring, provenFloor(seen.known))).toEqual({ key: seen.ring.get(2), generation: 2 });
    // The server now reports the notebook as never shared (legacy metadata).
    state.shared = 0;
    for (const who of [editor, owner]) {
      const store = who === editor ? vault(editor) : ownerStore;
      const after = await syncContainerKeys(api, cnt, as(who), store, never);
      expect(after.plan).toEqual({ kind: "rollback" });
      expect(writeKey(after.container, after.ring, provenFloor(after.known))).toBeUndefined();
      expect(readKeys(after.container, after.ring, 1, provenFloor(after.known))).toEqual([]);
    }
    // A steward is not tricked into minting a "first" key or uploading anything.
    expect(api.rotate).toHaveBeenCalledOnce();
    expect(api.wrap).not.toHaveBeenCalled();
    // Reload: only what storage kept.
    const known = await getKeyState("me", editor.member.userId, cnt);
    expect(known.mark).toBe(2);
    expect(writeKey({ id: cnt, keyGeneration: 2, sharedGeneration: 0 }, seen.ring, provenFloor(known))).toBeUndefined();
  });

  it("refuses a lowered key generation, persisted across a reload", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), store, never);
    await syncContainerKeys(api, cnt, as(editor), vault(editor), never);
    state.generation = 3; // a removal: the owner's browser mints generation 4, and this device takes its key
    await syncContainerKeys(api, cnt, as(owner), store, never);
    await syncContainerKeys(api, cnt, as(editor), vault(editor), never);
    state.generation = 2; // a colluding server rolls back to a generation a removed member holds
    const after = await syncContainerKeys(api, cnt, as(editor), vault(editor), never);
    expect(after.plan).toEqual({ kind: "rollback" });
    expect(after.ring.get(2)).toBeDefined();
    expect(writeKey(after.container, after.ring, provenFloor(after.known))).toBeUndefined();
    expect(writeKey(after.container, after.ring, provenFloor(await getKeyState("me", editor.member.userId, cnt)))).toBeUndefined();
  });

  it.each([["the real next one", 3], ["one far too high", 4_000_000_000]])("after a higher generation, %s, writes nothing under the old key until a steward makes the next one", async (_name, reported) => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { state, api } = server([owner, editor]);
    const stores = { owner: memoryStore(), editor: vault(editor) };
    clearFloors();
    /** As main.tsx: every container row passes the observer first. */
    const listed = async (who: "owner" | "editor") => observeContainer({ load: stores[who].loadKeyState, save: stores[who].saveKeyState }, await api.container(cnt));
    const sync = (who: "owner" | "editor") => syncContainerKeys({ ...api, container: () => listed(who) }, cnt, as(who === "owner" ? owner : editor), stores[who], never);
    await sync("owner");
    const seen = await sync("editor");
    expect(writeKey(seen.container, seen.ring, provenFloor(seen.known))?.generation).toBe(2);
    // The server names a higher generation and then the old one again, whose key a removed member may hold.
    state.generation = reported;
    await sync("editor");
    await listed("owner");
    state.generation = 2;
    const after = await sync("editor");
    expect(after.plan).toEqual({ kind: "idle" });
    expect(after.ring.get(2)).toBeDefined(); // still reads
    expect(writeKey(after.container, after.ring, provenFloor(after.known))).toBeUndefined();
    // The owner's browser doesn't wrap the old key either: it makes the next one, for everybody.
    const minted = await sync("owner");
    expect(minted).toMatchObject({ minted: true, container: { keyGeneration: 3 } });
    const open = await sync("editor");
    expect(writeKey(open.container, open.ring, provenFloor(open.known))).toEqual({ key: minted.ring.get(3), generation: 3 });
  });
});

describe("conflicting first pins", () => {
  beforeEach(async () => { await clearAllDeviceKeys(); await openVault("me"); });

  it("lets only one of two overlapping passes pin a recipient; the other uploads nothing", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), substitute = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    // Both passes read the (empty) pins before either stores, then see different keys for the editor.
    let arrived = 0;
    let release!: () => void;
    const together = new Promise<void>((resolve) => { release = resolve; });
    const passApi = (identity: PublicIdentity): KeyAPI => ({
      ...api,
      userIdentity: async (id) => (id === editor.member.userId ? identity : api.userIdentity(id)),
      members: async (id) => { arrived += 1; if (arrived === 2) release(); await together; return api.members(id); },
    });
    const results = await Promise.all([editor.public!, substitute.public!].map((identity) => syncContainerKeys(passApi(identity), cnt, as(owner), vault(owner), never)));
    const losers = results.filter((result) => !result.minted);
    expect(results.filter((result) => result.minted)).toHaveLength(1);
    expect(losers).toHaveLength(1);
    // It stopped at the pin, or began again and found the notebook keyed.
    expect([untrusted(editor), { kind: "idle" }]).toContainEqual(losers[0].plan);
    expect(api.rotate).toHaveBeenCalledOnce();
    expect(api.wrap).not.toHaveBeenCalled();
    // What was uploaded is sealed for the pin that won.
    const pinned = (await getPins("me", owner.member.userId))[editor.member.userId];
    const sent = vi.mocked(api.rotate).mock.calls[0][1];
    expect(sent.map((row) => row.deviceId)).toContain(editor.public!.deviceId);
    expect([editor.public!.publicKey, substitute.public!.publicKey]).toContain(pinned);
  });

  it("aborts before upload when storage already holds a different pin than the one just sealed for", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const other = base64(new Uint8Array(32).fill(5));
    const store: PinStore = {
      ...vault(owner),
      // Another pass stores its pin between this pass's read and its sealFor.
      load: async () => { const pins = await getPins("me", owner.member.userId); await storePins("me", owner.member.userId, { [editor.member.userId]: other }); return pins; },
    };
    const result = await syncContainerKeys(api, cnt, as(owner), store, never);
    expect(result.plan).toEqual(untrusted(editor));
    expect(api.stepUp).not.toHaveBeenCalled();
    expect(api.rotate).not.toHaveBeenCalled();
    expect((await getPins("me", owner.member.userId))[editor.member.userId]).toBe(other);
    // The next pass re-reads the pins and goes through the changed-key confirmation.
    const confirm = vi.fn(() => false);
    expect((await syncContainerKeys(api, cnt, as(owner), vault(owner), confirm)).plan).toEqual(untrusted(editor));
    expect(confirm).toHaveBeenCalledOnce();
  });
});

describe("keys from a refused first-contact sender", () => {
  beforeEach(async () => { await clearAllDeviceKeys(); await openVault("me"); });

  it("are never returned, remembered or accepted later when a concurrent pass pinned another key", async () => {
    const owner = user("owner", "b", "owner"), forged = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    expect(forged.public!.deviceId).toBe(owner.public!.deviceId); // the server swaps only the key
    const view = async (sender: User, key: KeyRef): Promise<KeyAPI> => {
      const envelope = (await sealFor({ ...editor.member, identity: editor.public }, cnt, 2, key, { ...sender.held!, userId: owner.member.userId }, {})).envelope;
      return {
        container: async () => ({ id: cnt, keyGeneration: 2, sharedGeneration: 2 }),
        envelopes: async () => [envelope],
        members: async () => [owner.member, editor.member],
        userIdentity: async (id) => (id === owner.member.userId ? sender.public : editor.public),
        stepUp: vi.fn(async () => {}), wrap: vi.fn(async () => {}), rotate: vi.fn(async () => ({ keyGeneration: 2 })), noteSenders: vi.fn(async () => {}),
      };
    };
    const real = newContainerKey(), substituted = newContainerKey();
    const views = [await view(owner, real), await view(forged, substituted)];
    // Both passes read the empty pins before either stores its first-contact pin.
    let arrived = 0;
    let release!: () => void;
    const together = new Promise<void>((resolve) => { release = resolve; });
    const racing = views.map((api): KeyAPI => ({ ...api, members: async (id) => { arrived += 1; if (arrived === 2) release(); await together; return api.members(id); } }));
    const results = await Promise.all(racing.map((api) => syncContainerKeys(api, cnt, as(editor), vault(editor), never)));
    const loser = results.findIndex((result) => result.plan.kind === "untrusted");
    expect(loser).toBeGreaterThanOrEqual(0);
    const winner = 1 - loser;
    const keys = [real, substituted];
    expect(results[winner].ring.get(2)).toEqual(keys[winner]);
    // The loser returns no key for the generation, so nothing could be written with it.
    expect(results[loser].ring.get(2)).toBeUndefined();
    expect(writeKey(results[loser].container, results[loser].ring, provenFloor(results[loser].known))).toBeUndefined();
    // Only the winner's key digest is remembered.
    const stored = await getKeyState("me", editor.member.userId, cnt);
    expect(stored.digests[2]).toBe(bytesToHex(sha256(keys[winner])));
    // After a reload, a fresh pass that sees the losing key again still refuses it.
    const again = await syncContainerKeys(views[loser], cnt, as(editor), vault(editor), never);
    expect(again.plan).toEqual(untrusted(owner));
    expect(again.ring.get(2)).toBeUndefined();
    expect((await getKeyState("me", editor.member.userId, cnt)).digests[2]).toBe(bytesToHex(sha256(keys[winner])));
  });
});

describe("a pass that stops on an unstored first-contact pin", () => {
  it("reports key memory unsaved when no record keeps it", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    const unkept = { ...memoryStore({}, undefined, false), saveKeyState: vi.fn(async () => false) };
    const result = await syncContainerKeys(api, cnt, as(editor), unkept, never);
    expect(result.plan).toEqual({ kind: "pins-unsaved" });
    expect(result.keyStateSaved).toBe(false);
  });

  it("returns held keys only when they match the stored digests", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const minted = await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    const real = bytesToHex(sha256(minted.ring.get(2)!));
    const store = memoryStore({}, { mark: 2, digests: { 2: real } }, false);
    const result = await syncContainerKeys(api, cnt, as(editor), store, never, new Map([[2, newContainerKey()]]));
    expect(result.plan).toEqual({ kind: "pins-unsaved" });
    expect(result.ring.has(2)).toBe(false);
    expect(result.conflicts).toEqual([2]);
  });
});

describe("a pass that fails after raising the floor", () => {
  it("never lowers a floor it merges", () => {
    expect(mergeFloor({ shared: 2, generation: 3 }, { shared: 1, generation: 4 })).toMatchObject({ shared: 2, generation: 4 });
    expect(mergeFloor(undefined, { shared: 2, generation: 2 })).toMatchObject({ shared: 2, generation: 2 });
  });

  it("hands the stored floor to memory before the envelope fetch fails, whatever the server reports", async () => {
    const editor = user("editor", "c", "editor");
    const api: KeyAPI = {
      container: async () => ({ id: cnt, keyGeneration: 9, sharedGeneration: 9 }),
      envelopes: async () => { throw new Error("offline"); },
      members: async () => [editor.member], userIdentity: async () => editor.public,
      stepUp: vi.fn(async () => {}), wrap: vi.fn(async () => {}), rotate: vi.fn(async () => ({ keyGeneration: 3 })), noteSenders: vi.fn(async () => {}),
    };
    let memory: KeyFloor = {};
    await expect(syncContainerKeys(api, cnt, as(editor), memoryStore({}, { mark: 3, digests: {} }), never, undefined, (id, floor) => { expect(id).toBe(cnt); return (memory = mergeFloor(memory, floor)); })).rejects.toThrow("offline");
    expect(memory).toEqual({ shared: 1, generation: 3 });
  });
});

describe("a person's own notes about who sealed their envelopes", () => {
  const setUp = async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), mallory = user("mallory", "d", "admin");
    const s = server([owner, editor]);
    const mine = () => s.state.envelopes.filter((row) => row.deviceId === editor.held!.deviceId);
    const ownerStore = memoryStore();
    await syncContainerKeys(s.api, cnt, as(owner), ownerStore, never);
    s.state.generation += 1;
    const { ring } = await syncContainerKeys(s.api, cnt, as(owner), ownerStore, never);
    /** Somebody was removed: the owner is gone and nobody shared the next key yet. */
    const ownerGone = () => { s.state.members = s.state.members.filter((entry) => entry !== owner); s.state.generation += 1; };
    const hosted = (store: ReturnType<typeof memoryStore>) => ({ ...as(editor, false), verify: confirmedPins(store.verified) });
    const pass = (store: ReturnType<typeof memoryStore>, confirm: (changes: PinChange[]) => boolean = never, held?: Keyring) => syncContainerKeys(s.api, cnt, hosted(store), store, confirm, held);
    return { ...s, owner, editor, mallory, mine, ring, ownerGone, pass };
  };

  it("let a new browser open them once whoever shared the keys is gone, and change no envelope", async () => {
    const { api, mine, ring, ownerGone, pass, editor } = await setUp();
    const before = mine().map((row) => row.envelope), store = memoryStore();
    const first = await pass(store);
    expect(api.noteSenders).toHaveBeenCalledOnce();
    expect(mine().map((row) => row.envelope)).toEqual(before);
    expect(mine().every((row) => row.senderNote)).toBe(true);
    expect(openedOwn(first, editor.held!.deviceId)).toBe(ownEnvelopes(await api.envelopes(cnt), editor.held!.deviceId));
    await pass(store);
    expect(api.noteSenders).toHaveBeenCalledOnce();
    ownerGone();
    const newer = memoryStore();
    // The first time, and once it knows the notebook: then only because it has accepted the very same keys.
    for (const look of [1, 2]) {
      const elsewhere = await pass(newer);
      expect([...elsewhere.ring], `look ${look}`).toEqual([...ring]);
      expect(elsewhere).toMatchObject({ changed: [], conflicts: [], fresh: [] });
      expect(newer.known()).toMatchObject({ mark: 4, holders: [] });
    }
    // Without them it has nobody to ask for the public key.
    for (const row of mine()) delete row.senderNote;
    expect((await pass(memoryStore())).ring.size).toBe(0);
  });

  it("a browser that knows the notebook asks about a false admin, whatever a deceived one of the same person noted", async () => {
    const { state, api, owner, mallory, mine, pass } = await setUp();
    const known = memoryStore();
    await pass(known);
    const before = known.known();
    expect(before).toMatchObject({ mark: 4, holders: [owner.member.userId] });
    state.members.push(mallory);
    state.generation += 1;
    await syncContainerKeys(api, cnt, as(mallory), memoryStore(), never);
    const forged = state.generation;
    // The new browser believes the server at first contact, as before. It goes on being used, again and again.
    const fooled = memoryStore();
    for (const _ of [1, 2, 3]) expect((await pass(fooled, () => true)).ring.has(forged)).toBe(true);
    expect(mine().find((row) => row.keyGeneration === forged)?.senderNote).toBeDefined();
    const asked = vi.fn((_changes: PinChange[]) => false);
    const result = await pass(known, asked);
    expect(asked.mock.calls[0][0]).toEqual([expect.objectContaining({ member: expect.objectContaining({ userId: mallory.member.userId }), holder: true })]);
    expect(result.plan).toEqual(untrusted(mallory));
    expect(result.ring.has(forged)).toBe(false);
    expect(known.known()).toEqual(before);
    // Nor once Mallory is no admin any more, or gone: nothing but the note speaks for that key.
    for (const members of [state.members.map((entry) => entry === mallory ? { ...mallory, member: { ...mallory.member, role: "editor" } } : entry), state.members.filter((entry) => entry !== mallory)]) {
      state.members = members;
      expect((await pass(known, asked)).ring.has(forged)).toBe(false);
      expect(known.known()).toEqual(before);
    }
    expect(asked).toHaveBeenCalledOnce();
  });

  it("make the notebook a known one: a new browser asks about an admin who sent a key none of the notes speaks of", async () => {
    for (const ownerLeft of [false, true]) {
      const { state, api, mallory, ownerGone, pass } = await setUp();
      await pass(memoryStore());
      if (ownerLeft) ownerGone();
      state.members.push(mallory);
      state.generation += 1;
      await syncContainerKeys(api, cnt, as(mallory), memoryStore(), never);
      const store = memoryStore(), asked = vi.fn((_changes: PinChange[]) => false);
      const result = await pass(store, asked);
      expect(asked.mock.calls[0][0]).toEqual([expect.objectContaining({ member: expect.objectContaining({ userId: mallory.member.userId }), pinned: undefined, holder: true })]);
      expect([...result.ring.keys()].sort()).toEqual([2, 4]);
    }
  });

  it("open nothing older in a browser that knows the notebook but never had that key", async () => {
    const { editor, mallory, mine, ring, owner, pass } = await setUp();
    const row = mine()[0];
    row.envelope = (await sealFor({ ...editor.member, identity: editor.public }, cnt, row.keyGeneration, newContainerKey(), { ...mallory.held!, userId: mallory.member.userId }, {})).envelope.envelope;
    row.senderNote = base64(await signSenderNote(row.alg, fromBase64(row.envelope), cnt, row.keyGeneration, { ...editor.held! }, mallory.held!.publicKey));
    expect((await pass(memoryStore())).ring.has(row.keyGeneration)).toBe(true); // a new one believes it, as it would the server
    const known = memoryStore({ [owner.member.userId]: owner.public!.publicKey }, { mark: 4, digests: { 4: bytesToHex(sha256(ring.get(4)!)) }, holders: [owner.member.userId] });
    expect([...(await pass(known)).ring.keys()]).toEqual([4]);
  });

  it("open what an owner sealed before they reset their key, and say nothing for the new one", async () => {
    const { state, owner, ring, pass } = await setUp();
    await pass(memoryStore());
    const reset = generateIdentity();
    state.members = state.members.map((entry) => entry === owner ? { ...owner, public: { ...owner.public!, publicKey: base64(reset.publicKey) } } : entry);
    const store = memoryStore(), result = await pass(store);
    expect([...result.ring].sort()).toEqual([...ring].sort());
    expect(result).toMatchObject({ changed: [], fresh: [] });
    expect(store.known().holders).toEqual([]);
  });

  it("are never written about a mere member who sent a key this browser already has", async () => {
    const { state, editor, mallory: member, mine, ring, pass } = await setUp();
    const store = memoryStore({ [member.member.userId]: member.public!.publicKey }); // pinned through another notebook
    await pass(store);
    const row = mine()[1];
    const theirs = await sealFor({ ...editor.member, identity: editor.public }, cnt, row.keyGeneration, ring.get(row.keyGeneration)!, { ...member.held!, userId: member.member.userId }, {});
    delete row.senderNote;
    row.envelope = theirs.envelope.envelope;
    for (const role of ["editor", "admin"]) {
      state.members = [...state.members.filter((entry) => entry.member.userId !== member.member.userId), { ...member, member: { ...member.member, role } }];
      expect([...(await pass(store)).ring], role).toEqual([...ring]);
      expect(row.senderNote, role).toBeUndefined();
      expect(store.known().holders).not.toContain(member.member.userId);
    }
  });

  it("open their one envelope and vouch for nobody once this person's own envelope made the notebook known", async () => {
    const { state, api, editor, mallory, mine, ring, pass } = await setUp();
    const [first, second] = mine(), me = { ...editor.held!, userId: editor.member.userId };
    delete first.senderNote;
    first.envelope = (await sealFor({ ...editor.member, identity: editor.public }, cnt, 2, ring.get(2)!, me, {})).envelope.envelope;
    const false4 = newContainerKey();
    second.envelope = (await sealFor({ ...editor.member, identity: editor.public }, cnt, 4, false4, { ...mallory.held!, userId: mallory.member.userId }, {})).envelope.envelope;
    second.senderNote = base64(await signSenderNote(second.alg, fromBase64(second.envelope), cnt, 4, editor.held!, mallory.held!.publicKey));
    state.members.push(mallory);
    const store = memoryStore(), asked = vi.fn((_changes: PinChange[]) => false);
    for (const look of [1, 2]) {
      expect([...(await pass(store, asked)).ring.values()], `look ${look}`).toEqual([ring.get(2), false4]);
      expect(store.get()).toEqual({});
      expect(store.known().holders).toEqual([]);
    }
    expect(asked).not.toHaveBeenCalled();
    // The next key from there is a stranger's.
    state.generation += 1;
    await syncContainerKeys(api, cnt, as(mallory), memoryStore({}, { mark: 4, digests: { 4: bytesToHex(sha256(false4)) } }), () => true);
    expect((await pass(store, asked)).ring.size).toBe(2);
    expect(asked.mock.calls[0][0]).toEqual([expect.objectContaining({ member: expect.objectContaining({ userId: mallory.member.userId }), holder: true })]);
  });

  it("hold for that one envelope and that one person", async () => {
    const { owner, editor, mallory, mine, ownerGone, pass } = await setUp();
    await pass(memoryStore());
    ownerGone();
    const row = mine()[0], good = { ...row };
    const opens = async () => (await pass(memoryStore())).ring.has(good.keyGeneration);
    expect(await opens()).toBe(true);
    // The owner who left seals another key for the same generation.
    row.envelope = (await sealFor({ ...editor.member, identity: editor.public }, cnt, row.keyGeneration, newContainerKey(), { ...owner.held!, userId: owner.member.userId }, {})).envelope.envelope;
    expect(await opens()).toBe(false);
    Object.assign(row, good);
    const about = (me: User, sender: User, generation = row.keyGeneration) => signSenderNote(row.alg, fromBase64(row.envelope), cnt, generation, { ...me.held!, deviceId: editor.held!.deviceId }, sender.held!.publicKey);
    for (const [name, note] of Object.entries({ "somebody else's": await about(mallory, owner), "about another sender": await about(editor, mallory), "for another generation": await about(editor, owner, 4), "cut off": fromBase64(good.senderNote!).slice(0, 100) })) {
      row.senderNote = base64(note);
      expect(await opens(), name).toBe(false);
    }
    row.senderNote = base64(await about(editor, owner));
    expect(await opens()).toBe(true);
  });

  it("are written only about keys this browser accepted: none behind a rollback, a declined key, a conflict or a pin that wasn't kept", async () => {
    const { api, owner, mine, pass } = await setUp();
    await pass(memoryStore({}, { mark: 9, digests: {} }));
    await pass(memoryStore({ [owner.member.userId]: base64(generateIdentity().publicKey) }));
    await pass(memoryStore({}, undefined, false));
    expect(api.noteSenders).not.toHaveBeenCalled();
    // This tab holds another key for generation 2 than the row now brings.
    await pass(memoryStore(), () => true, new Map([[2, newContainerKey()]]));
    expect(mine().map((row) => [row.keyGeneration, row.senderNote !== undefined])).toEqual([[2, false], [4, true]]);
  });

  it("come from the browser that knew the owner also later, when an older server refused them", async () => {
    const { api, ring, ownerGone, pass } = await setUp();
    vi.mocked(api.noteSenders).mockRejectedValueOnce(Object.assign(new Error("older server"), { code: "not_found" }));
    const store = memoryStore();
    expect([...(await pass(store)).ring]).toEqual([...ring]);
    ownerGone();
    await pass(store);
    expect([...(await pass(memoryStore())).ring]).toEqual([...ring]);
  });

  it("open a classical envelope too, which stays as it is, and say when the page is gone", async () => {
    const { api, state, owner, editor, mine, ring, ownerGone, pass } = await setUp();
    const at = state.envelopes.findIndex((row) => row.deviceId === editor.held!.deviceId && row.keyGeneration === 2);
    // Sealed the old way with the classical halves of both identities, which is what a PQ identity still opens.
    const legacy = { deviceId: editor.held!.deviceId, keyGeneration: 2, alg: AUTH_ENVELOPE_ALG, envelope: base64(await wrapEnvelopeForVector(ring.get(2)!, editor.held!.publicKey.subarray(1, 33), cnt, 2, editor.held!.deviceId, { ...owner.held!, privateKey: owner.held!.privateKey.subarray(1, 33) })) };
    state.envelopes[at] = legacy;
    vi.mocked(api.noteSenders).mockRejectedValueOnce(new PageGoneError());
    await expect(pass(memoryStore())).rejects.toThrow(PageGoneError);
    await pass(memoryStore());
    ownerGone();
    expect([...(await pass(memoryStore())).ring].sort()).toEqual([...ring].sort());
    expect(mine()[0]).toEqual({ ...legacy, senderNote: expect.any(String) });
  });
});

describe("what this browser learned while a pass ran, or couldn't store", () => {
  beforeEach(async () => { await clearAllDeviceKeys(); await openVault("me"); });
  const falseAdmin = async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), mallory = user("mallory", "d", "admin");
    const s = server([owner, editor]);
    const { ring } = await syncContainerKeys(s.api, cnt, as(owner), memoryStore(), never);
    /** What a dishonest server shows instead: Mallory as the admin, with a key of her own for the same generation. */
    const forged = { ...(await sealFor({ ...editor.member, identity: editor.public }, cnt, 2, newContainerKey(), { ...mallory.held!, userId: mallory.member.userId }, {})).envelope };
    const lying: KeyAPI = { ...s.api, envelopes: async () => [forged], members: async () => [mallory.member, editor.member], userIdentity: async (id) => (id === mallory.member.userId ? mallory.public : editor.public) };
    return { ...s, owner, editor, mallory, ring, lying };
  };

  it.each([["hosted", true], ["self-hosted", false]])("is no first contact any more for a tab whose server answered late (%s)", async (_name, strict) => {
    const { api, owner, editor, ring, lying } = await falseAdmin();
    const store = vault(editor), me = { ...as(editor, false), ...(strict ? { verify: confirmedPins(async () => ({})) } : {}) };
    let answer!: () => void, asked!: () => void;
    const late = new Promise<void>((resolve) => { answer = resolve; }), reading = new Promise<void>((resolve) => { asked = resolve; });
    // The second tab has read its empty memory and waits for the envelopes. Meanwhile the first one learns the notebook.
    const noteSenders = vi.fn(async () => {});
    const second = syncContainerKeys({ ...lying, noteSenders, envelopes: async (id) => { asked(); await late; return lying.envelopes(id); } }, cnt, me, store, never);
    await reading;
    expect([...(await syncContainerKeys(api, cnt, me, store, never)).ring]).toEqual([...ring]);
    const learned = await store.loadKeyState(cnt), pins = await store.load();
    answer();
    const result = await second;
    expect(result.ring.size).toBe(0);
    expect(noteSenders).not.toHaveBeenCalled();
    expect(await store.load()).toEqual(pins);
    expect(pins).toEqual({ [owner.member.userId]: owner.public!.publicKey });
    expect(await store.loadKeyState(cnt)).toEqual(learned);
    expect(learned).toMatchObject({ mark: 2, holders: [owner.member.userId] });
  });

  it("still makes the notebook known here, is told to no other tab, and is stored by the next pass with its digest", async () => {
    const { state, api, owner, editor, mallory, ring } = await falseAdmin();
    await storePins("me", editor.member.userId, { [owner.member.userId]: owner.public!.publicKey, [mallory.member.userId]: mallory.public!.publicKey });
    const store = vault(editor), keepPass = vi.fn(store.keepPass);
    keepPass.mockResolvedValueOnce({ ok: false, conflicts: [] });
    let floor: KeyFloor = {};
    const heard: Array<[number | undefined, boolean]> = [];
    const onFloor = (_id: string, next: KeyFloor, saved: boolean) => { heard.push([next.generation, saved]); return floor = mergeFloor(floor, next); };
    const me = { ...as(editor, false), verify: confirmedPins(async () => ({})) };
    const first = await syncContainerKeys(api, cnt, me, { ...store, keepPass }, never, undefined, onFloor);
    expect(first.keyStateSaved).toBe(false);
    expect([...first.ring]).toEqual([...ring]);
    expect(heard).toEqual([[undefined, true], [2, false]]);
    expect(api.noteSenders).not.toHaveBeenCalled();
    expect(await store.loadKeyState(cnt)).toEqual({ mark: 0, digests: {} });
    // A false admin's next key: storage knows nothing, this tab does.
    state.members.push(mallory);
    state.generation += 1;
    await syncContainerKeys(api, cnt, as(mallory), memoryStore({}, { mark: 2, digests: { 2: bytesToHex(sha256(ring.get(2)!)) } }), () => true);
    for (const held of [first.ring, undefined]) { // undefined: another tab's number alone says so
      const asked = vi.fn((_changes: PinChange[]) => false);
      const next = await syncContainerKeys(api, cnt, me, held ? { ...store, keepPass: async () => ({ ok: false, conflicts: [] }) } : store, asked, held, onFloor);
      // Without the keys, nobody is proven: the owner is asked about too.
      expect(asked.mock.calls[0][0].map((change) => [change.member.userId, change.holder])).toEqual([...(held ? [] : [[owner.member.userId, true]]), [mallory.member.userId, true]]);
      expect(next.ring.has(state.generation)).toBe(false);
    }
    await syncContainerKeys(api, cnt, me, store, never, first.ring, onFloor);
    expect(await store.loadKeyState(cnt)).toMatchObject({ mark: 2, digests: { 2: bytesToHex(sha256(ring.get(2)!)) } });
  });
});

describe("the list of whose keys a browser took in a notebook", () => {
  const joined = async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), next = user("next", "d", "admin");
    const s = server([owner, editor]);
    await syncContainerKeys(s.api, cnt, as(owner), memoryStore(), never);
    return { ...s, owner, editor, next };
  };

  it("is stored before another tab hears of the key", async () => {
    const { api, owner, editor } = await joined();
    const store = memoryStore();
    const heard: Array<string[] | undefined> = [];
    // What floors.ts does in the other tab: it stores the number it hears, and nothing else.
    const tab = (id: string, floor: KeyFloor) => { if (floor.generation) { heard.push(store.known().holders); void store.saveKeyState(id, floorState(floor)); } return floor; };
    await syncContainerKeys(api, cnt, as(editor, false), store, never, undefined, tab);
    expect(heard).toEqual([[owner.member.userId]]);
    expect(store.known()).toMatchObject({ mark: 2, holders: [owner.member.userId] });
    // The same where a key is minted: that is told before the pass ends.
    const own = memoryStore();
    heard.length = 0;
    const minting = (id: string, floor: KeyFloor) => { if (floor.generation) heard.push(own.known().holders); return floor; };
    await syncContainerKeys(server([owner, editor]).api, cnt, as(owner), own, never, undefined, minting);
    expect(heard).toEqual([[]]);
  });

  it("isn't started or added to by a pass that ends in a rollback or a refusal", async () => {
    const { api, state, owner, editor, next } = await joined();
    const store = memoryStore();
    await syncContainerKeys(api, cnt, as(editor, false), store, never);
    const { holders: _, ...older } = store.known();
    const behind = memoryStore(store.get(), { ...older, mark: 2, retired: 9 });
    expect((await syncContainerKeys(api, cnt, as(editor, false), behind, never)).plan.kind).toBe("rollback");
    expect(behind.known().holders).toBeUndefined();
    state.members.push(next);
    state.generation += 1;
    await syncContainerKeys(api, cnt, as(next), memoryStore(), never);
    const before = memoryStore(store.get(), older);
    const caller = { ...as(editor, false), verify: confirmedPins(before.verified) };
    expect((await syncContainerKeys(api, cnt, caller, before, never)).plan).toEqual(untrusted(next));
    expect(before.known().holders).toBeUndefined();
    // Once nobody is refused it starts with whoever proves it, and the one the person agreed to.
    expect((await syncContainerKeys(api, cnt, caller, before, () => true)).plan.kind).toBe("idle");
    expect(before.known().holders).toEqual([owner.member.userId, next.member.userId]);
  });
});

describe("a mint the server accepted", () => {
  const afterMint = (api: KeyAPI): KeyAPI => ({ ...api, envelopes: async (id) => { if (vi.mocked(api.rotate).mock.calls.length) throw new Error("offline"); return api.envelopes(id); } });
  const check = async (api: KeyAPI, store: ReturnType<typeof memoryStore>, owner: User, old: { id: string; keyGeneration: number; sharedGeneration: number }, generation: number) => {
    let memory: KeyFloor = provenFloor(store.known());
    const result = await syncContainerKeys(afterMint(api), cnt, as(owner), store, never, undefined, (_id, floor) => (memory = mergeFloor(memory, floor)));
    expect(result.minted).toBe(true);
    expect(store.known().mark).toBe(generation);
    expect(memory).toEqual({ shared: 1, generation });
    expect(writeKey(old, result.ring, memory)).toBeUndefined();
    // The minted key is this browser's own and stays usable without a re-fetch.
    expect(writeKey(result.container, result.ring, memory)?.generation).toBe(generation);
  };

  it("raises and publishes the floor with no post-mint fetch (first sharing)", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    await check(api, memoryStore(), owner, { id: cnt, keyGeneration: 1, sharedGeneration: 0 }, 2);
  });

  it("raises and publishes the floor with no post-mint fetch (re-mint after a removal)", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), store, never);
    state.generation += 1;
    vi.mocked(api.rotate).mockClear();
    await check(api, store, owner, { id: cnt, keyGeneration: 3, sharedGeneration: 2 }, 4);
  });
});

describe("key status from a sync", () => {
  it("reports members and the envelopes after its own writes", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), newcomer = user("newcomer", "d", "editor");
    const { state, api } = server([owner, editor]);
    const ownerStore = memoryStore();
    const minted = await syncContainerKeys(api, cnt, as(owner), ownerStore, never);
    expect(memberKeyStatus(minted.container, minted.members, minted.envelopes)).toEqual({ [owner.member.userId]: "has-key", [editor.member.userId]: "has-key" });
    state.members.push(newcomer);
    const seen = await syncContainerKeys(api, cnt, as(editor), memoryStore(), never);
    expect(memberKeyStatus(seen.container, seen.members, seen.envelopes)[newcomer.member.userId]).toBe("waiting");
    const wrapped = await syncContainerKeys(api, cnt, as(owner), ownerStore, never);
    expect(wrapped.plan.kind).toBe("wrap");
    expect(memberKeyStatus(wrapped.container, wrapped.members, wrapped.envelopes)[newcomer.member.userId]).toBe("has-key");
  });
});

describe("inviteWithKeys", () => {
  const team: ReportedContainer = { id: cnt, kind: "team", keyGeneration: 2, sharedGeneration: 2 };
  const teamKey = newContainerKey();
  const target: InviteTarget = { container: team, ring: new Map([[2, teamKey]]) as Keyring, floor: {} };
  // This device accepted teamKey at generation 2 (its stored digest).
  const known: KeyState = { mark: 2, digests: { 2: bytesToHex(sha256(teamKey)) } };
  const keyed = (pins: Pins = {}, keeps = true) => memoryStore(pins, known, keeps);
  const owner = user("owner", "e", "owner"), invitee = user("invitee", "f", "editor");
  const invited: Member = { ...invitee.member, role: "editor" };
  const inviteAPI = (visible = true, refuseKeys = false) => {
    const calls: Array<{ envelopes: InvitationEnvelope[] }> = [];
    const api: InviteAPI = {
      userIdentity: async (id) => (visible && id === invitee.member.userId ? invitee.public : undefined),
      stepUp: vi.fn(async () => {}),
      invite: vi.fn(async (_container: ReportedContainer, _id: string, _role: string, envelopes: InvitationEnvelope[]) => {
        if (refuseKeys && envelopes.length) throw conflict();
        calls.push({ envelopes });
        return { id: `inv_${"g".repeat(26)}`, token: "t".repeat(43), expiresAt: "2026-10-08T00:00:00Z" };
      }),
    };
    return { api, calls };
  };

  it("seals the team's current key for a visible invitee, pinned and stepped up first", async () => {
    const { api, calls } = inviteAPI();
    const store = keyed();
    const result = await inviteWithKeys(api, target, invited, as(owner), store, never);
    expect(result.keys).toBe("sealed");
    expect(result.recipient?.identity?.publicKey).toBe(invitee.public!.publicKey);
    expect(calls[0].envelopes.map((row) => [row.containerId, row.keyGeneration, row.deviceId])).toEqual([[team.id, 2, invitee.held!.deviceId]]);
    expect(store.get()).toEqual({ [invitee.member.userId]: invitee.public!.publicKey });
    const sent = (api.invite as Mock).mock.invocationCallOrder[0];
    expect(store.addFresh.mock.invocationCallOrder[0]).toBeLessThan(sent);
    expect((api.stepUp as Mock).mock.invocationCallOrder[0]).toBeLessThan(sent);
    // The invitee opens the key as one a current steward sent.
    const steward = { ...owner.member, identity: { deviceId: owner.public!.deviceId, publicKey: owner.public!.publicKey } };
    const opened = await openKeyring({ containerID: team.id, envelopes: calls[0].envelopes, me: { ...invitee.held!, userId: invitee.member.userId }, members: [steward], pins: {}, known: { mark: 0, digests: {} } });
    expect(opened.ring.get(team.keyGeneration)).toEqual(teamKey);
  });

  it("invites without keys when it cannot see the invitee, cannot wrap, or holds no current key", async () => {
    const cases: Array<[boolean, Caller, typeof target, InviteKeys]> = [
      [false, as(owner), target, "no-identity"],
      [true, as(owner, false), target, "cannot-wrap"],
      [true, { userId: owner.member.userId, canWrap: true, recoverable: true }, target, "cannot-wrap"],
      [true, as(owner), { container: team, ring: new Map([[1, teamKey]]), floor: {} }, "no-keys"],
      // This device accepted a key for generation 2, so an unkeyed report is an older state.
      [true, as(owner), { container: { ...team, keyGeneration: 1, sharedGeneration: 0 }, ring: new Map([[1, teamKey]]), floor: {} }, "rollback"],
      // The tab has not loaded this notebook's floor yet.
      [true, as(owner), { ...target, floor: undefined }, "no-keys"],
      // The held key is not the one this device accepted for the generation, or none was recorded.
      [true, as(owner), { ...target, ring: new Map([[2, newContainerKey()]]) }, "no-keys"],
    ];
    for (const [visible, caller, given, keys] of cases) {
      const { api, calls } = inviteAPI(visible);
      expect((await inviteWithKeys(api, given, invited, caller, keyed(), never)).keys).toBe(keys);
      expect(calls).toEqual([{ envelopes: [] }]);
      expect(api.stepUp).not.toHaveBeenCalled();
    }
    // A never-shared team has no container key, even when this device recorded one for its generation.
    const { api, calls } = inviteAPI(true);
    const recorded = memoryStore({}, { mark: 0, digests: { 1: bytesToHex(sha256(teamKey)) } });
    expect((await inviteWithKeys(api, { container: { ...team, keyGeneration: 1, sharedGeneration: 0 }, ring: new Map([[1, teamKey]]), floor: {} }, invited, as(owner), recorded, never)).keys).toBe("no-keys");
    expect(calls).toEqual([{ envelopes: [] }]);
  });

  it("sends no keys for a team this device saw at a later sharing state; relabelling it personal changes nothing", async () => {
    const { api, calls } = inviteAPI();
    // The server rolled the generation back.
    expect((await inviteWithKeys(api, { container: team, ring: target.ring, floor: {} }, invited, as(owner), memoryStore({}, { ...known, mark: 3 }), never)).keys).toBe("rollback");
    expect(calls).toEqual([{ envelopes: [] }]);
    expect(api.stepUp).not.toHaveBeenCalled();
    // Relabelled personal, no teamId, same generations: kind decides nothing, so the keys are sealed as for the team.
    const relabelled = inviteAPI();
    expect((await inviteWithKeys(relabelled.api, { container: { ...team, kind: "workbook" }, ring: target.ring, floor: {} }, invited, as(owner), memoryStore({}, { ...known, mark: 2 }), never)).keys).toBe("sealed");
  });

  it("also honours this tab's in-memory floor when storage lags behind it", async () => {
    const { api, calls } = inviteAPI();
    // The stored floor never caught up (a failed save); the tab accepted generation 3.
    expect((await inviteWithKeys(api, { ...target, floor: { shared: 2, generation: 3 } }, invited, as(owner), keyed(), never)).keys).toBe("rollback");
    // Nor does a retired key leave with an invitation, whether this tab or storage knows it.
    expect((await inviteWithKeys(api, { ...target, floor: { shared: 1, generation: 2, retired: 2 } }, invited, as(owner), keyed(), never)).keys).toBe("rollback");
    expect((await inviteWithKeys(api, target, invited, as(owner), memoryStore({}, { ...known, mark: 2, retired: 2 }), never)).keys).toBe("rollback");
    expect(calls).toEqual([{ envelopes: [] }, { envelopes: [] }, { envelopes: [] }]);
    expect(api.stepUp).not.toHaveBeenCalled();
  });

  it("sends nothing when the step-up fails", async () => {
    const { api, calls } = inviteAPI();
    (api.stepUp as Mock).mockRejectedValueOnce(new Error("step-up refused"));
    await expect(inviteWithKeys(api, target, invited, as(owner), keyed(), never)).rejects.toThrow("step-up refused");
    expect(calls).toEqual([]);
  });

  it("asks before sealing for a changed invitee key; a decline sends no keys", async () => {
    const stale = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
    const store = keyed({ [invitee.member.userId]: stale });
    const declined = inviteAPI();
    const ask = vi.fn(() => false);
    expect((await inviteWithKeys(declined.api, target, invited, as(owner), store, ask)).keys).toBe("untrusted");
    expect(ask).toHaveBeenCalledWith([{ member: expect.objectContaining({ userId: invitee.member.userId }), pinned: stale }]);
    expect(declined.calls).toEqual([{ envelopes: [] }]);
    expect(store.get()[invitee.member.userId]).toBe(stale);
    const confirmed = inviteAPI();
    expect((await inviteWithKeys(confirmed.api, target, invited, as(owner), store, () => true)).keys).toBe("sealed");
    expect(store.confirm).toHaveBeenCalledTimes(1);
    expect(store.get()[invitee.member.userId]).toBe(invitee.public!.publicKey);
    expect(confirmed.calls[0].envelopes).toHaveLength(1);
  });

  it("confirms a changed invitee key only while the pin is still the one the dialog showed", async () => {
    await clearAllDeviceKeys();
    await openVault("me");
    const me = owner.member.userId;
    const stale = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));
    const meanwhile = btoa(String.fromCharCode(...new Uint8Array(32).fill(8)));
    expect(await storePins("me", me, { [invitee.member.userId]: stale })).toEqual({ ok: true });
    expect(await storeKeyState("me", me, team.id, known)).toBe(true);
    const { api, calls } = inviteAPI();
    // Another tab re-trusts a different key while this dialog is open.
    const ask = async () => {
      const other = { ...invited, identity: { deviceId: invitee.public!.deviceId, publicKey: meanwhile } };
      expect(await storeConfirmedPin("me", me, confirmFingerprintChange(await getPins("me", me), other), stale)).toBe(true);
      return true;
    };
    expect((await inviteWithKeys(api, target, invited, as(owner), vault(owner), ask)).keys).toBe("pins-unsaved");
    expect(calls).toEqual([{ envelopes: [] }]);
    expect(api.stepUp).not.toHaveBeenCalled();
    expect((await getPins("me", me))[invitee.member.userId]).toBe(meanwhile);
  });

  it("never sends keys whose recipient pin this device could not keep", async () => {
    const { api, calls } = inviteAPI();
    expect((await inviteWithKeys(api, target, invited, as(owner), keyed({}, false), never)).keys).toBe("pins-unsaved");
    expect(calls).toEqual([{ envelopes: [] }]);
    expect(api.stepUp).not.toHaveBeenCalled();
  });

  it("sends no keys when another pass pinned a different key for the invitee first", async () => {
    const { api, calls } = inviteAPI();
    // storePins compares in its own transaction: the first-seen pin lost to a concurrent pass.
    const store = { ...keyed(), addFresh: vi.fn(async (): Promise<PinsStored> => ({ ok: false, conflicts: [invitee.member.userId] })) };
    expect((await inviteWithKeys(api, target, invited, as(owner), store, never)).keys).toBe("untrusted");
    expect(calls).toEqual([{ envelopes: [] }]);
    expect(api.stepUp).not.toHaveBeenCalled();
  });

  it("falls back to an invitation without keys when a generation moved meanwhile", async () => {
    const { api, calls } = inviteAPI(true, true);
    expect((await inviteWithKeys(api, target, invited, as(owner), keyed(), never)).keys).toBe("moved");
    expect(calls).toEqual([{ envelopes: [] }]);
  });

  it("invites without keys, and says so, when the invitee's key is malformed or the server refuses it", async () => {
    const malformed = inviteAPI();
    malformed.api.userIdentity = async () => ({ ...invitee.public!, publicKey: "AAAA" });
    expect((await inviteWithKeys(malformed.api, target, invited, as(owner), keyed(), never)).keys).toBe("invalid-identity");
    expect(malformed.calls).toEqual([{ envelopes: [] }]);
    expect(malformed.api.stepUp).not.toHaveBeenCalled();
    // The invitee's device changed between the lookup and the insert: the server answers invalid_request.
    const refused = inviteAPI();
    const invite = refused.api.invite;
    refused.api.invite = vi.fn(async (container: ReportedContainer, id: string, role: string, envelopes: InvitationEnvelope[]) => {
      if (envelopes.length) throw Object.assign(new Error("bad device"), { code: "invalid_request" });
      return invite(container, id, role, envelopes);
    });
    expect((await inviteWithKeys(refused.api, target, invited, as(owner), keyed(), never)).keys).toBe("invalid-identity");
    expect(refused.calls).toEqual([{ envelopes: [] }]);
  });

  it("proposes only the invitee's pin, so an unrelated colleague's pin never blocks it", async () => {
    const { api } = inviteAPI();
    const colleague = user("colleague", "h", "editor");
    const store = keyed({ [colleague.member.userId]: colleague.public!.publicKey });
    expect((await inviteWithKeys(api, target, invited, as(owner), store, never)).keys).toBe("sealed");
    expect(store.addFresh).toHaveBeenCalledWith({ [invitee.member.userId]: invitee.public!.publicKey });
  });
});

describe("a steward who shares only on request (single sign-on)", () => {
  it("writes nothing, reports the waiting work, and shares it when asked", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { state, api } = server([owner, editor]);
    const quiet = await syncContainerKeys(api, cnt, as(owner, false), memoryStore(), never);
    expect(quiet.deferred).toBe(true);
    expect(quiet.minted).toBe(false);
    expect(api.rotate).not.toHaveBeenCalled();
    expect(api.stepUp).not.toHaveBeenCalled();
    const asked = await syncContainerKeys(api, cnt, as(owner, true), memoryStore(), never);
    expect(asked.minted).toBe(true);
    expect(asked.deferred).toBe(false);
    expect(state.generation).toBe(2);
  });

  it("asks about a changed recipient key only when the user shares, and shares nothing if declined", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const store = memoryStore({ [editor.member.userId]: base64(new Uint8Array(32).fill(9)) });
    const confirm = vi.fn(() => false);
    const quiet = await syncContainerKeys(api, cnt, as(owner, false), store, confirm);
    expect(quiet.deferred).toBe(true);
    expect(confirm).not.toHaveBeenCalled();
    const asked = await syncContainerKeys(api, cnt, as(owner, true), store, confirm);
    expect(confirm).toHaveBeenCalledOnce();
    expect(asked.plan).toEqual(untrusted(editor));
    expect(api.rotate).not.toHaveBeenCalled();
    expect(api.stepUp).not.toHaveBeenCalled();
  });

  it("names the people the waiting work is for, and gives keys to nobody else", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), ben = user("ben", "d", "editor"), late = user("ben", "e", "editor"), keyless = user("keyless", "f", "editor", false);
    const { state, api } = server([owner, editor, keyless]);
    const store = memoryStore();
    const ids = (members: Array<{ userId: string }>) => members.map((member) => member.userId);
    const first = await syncContainerKeys(api, cnt, as(owner, false), store, never);
    expect(ids(first.waiting)).toEqual([editor.member.userId]);
    expect((await syncContainerKeys(api, cnt, as(owner), store, never)).waiting).toEqual([]);
    state.members = [owner, editor, ben];
    const shownPeople = (await syncContainerKeys(api, cnt, as(owner, false), store, never)).waiting;
    expect(ids(shownPeople)).toEqual([ben.member.userId]);
    const only = new Set(ids(shownPeople));
    // Somebody else joined after the names were shown: nobody gets a key until this person has seen them.
    state.members = [owner, editor, ben, late];
    const rows = state.envelopes.length;
    const held = await syncContainerKeys(api, cnt, { ...as(owner), only }, store, never);
    expect(held.deferred).toBe(true);
    expect(ids(held.waiting)).toEqual([ben.member.userId, late.member.userId]);
    expect(state.envelopes).toHaveLength(rows);
    const agreed = await syncContainerKeys(api, cnt, { ...as(owner), only: new Set(ids(held.waiting)) }, store, never);
    expect(agreed.deferred).toBe(false);
    expect(agreed.waiting).toEqual([]);
    expect(state.envelopes).toHaveLength(rows + 2);
  });

  it("holds a new key back too while it would reach somebody who was not named", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const held = await syncContainerKeys(api, cnt, { ...as(owner), only: new Set() }, memoryStore(), never);
    expect(held.deferred).toBe(true);
    expect(api.rotate).not.toHaveBeenCalled();
  });

  it("names the people anew when somebody joined or left while the new key was being confirmed", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), ben = user("ben", "d", "editor");
    const only = new Set([editor.member.userId, ben.member.userId]);
    /** The server's answer to a new key whose envelopes are not exactly those of the people there now. */
    const racing = (meanwhile: User[]) => {
      const { state, api } = server([owner, editor]);
      const rotate = api.rotate;
      api.stepUp = vi.fn(async () => { state.members = meanwhile; });
      api.rotate = vi.fn(async (at, rows) => {
        if (rows.length !== state.members.length) throw Object.assign(new Error("invalid request"), { code: "invalid_request" });
        return rotate(at, rows);
      });
      return { state, api };
    };
    const joined = racing([owner, editor, ben]);
    const held = await syncContainerKeys(joined.api, cnt, { ...as(owner), only: new Set([editor.member.userId]) }, memoryStore(), never);
    expect(held.deferred).toBe(true);
    expect(held.waiting.map((member) => member.userId)).toEqual([...only]);
    expect(joined.api.rotate).toHaveBeenCalledOnce();
    expect(joined.state.envelopes).toEqual([]);
    // Fewer than agreed, or a session that shares with everybody: the key goes to whoever is there.
    expect((await syncContainerKeys(racing([owner]).api, cnt, { ...as(owner), only }, memoryStore(), never)).minted).toBe(true);
    expect((await syncContainerKeys(racing([owner, editor, ben]).api, cnt, as(owner), memoryStore(), never)).minted).toBe(true);
    // Refused for any other reason, it is tried once more and then said.
    const { api } = server([owner, editor]);
    api.rotate = vi.fn(async () => { throw Object.assign(new Error("invalid request"), { code: "invalid_request" }); });
    await expect(syncContainerKeys(api, cnt, as(owner), memoryStore(), never)).rejects.toThrow("invalid request");
    expect(api.rotate).toHaveBeenCalledTimes(2);
  });

  it("says which of those waiting have a key to compare first, also while it asks nothing", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), ben = user("ben", "d", "editor");
    const { api } = server([owner, editor, ben]);
    const old = base64(new Uint8Array(32).fill(9));
    const store = memoryStore({ [editor.member.userId]: old, [ben.member.userId]: ben.public!.publicKey });
    const quiet = await syncContainerKeys(api, cnt, as(owner, false), store, never);
    expect(quiet.toCompare).toEqual([{ member: expect.objectContaining({ userId: editor.member.userId }), pinned: old }]);
    // A hosted browser also compares a key it has only seen.
    const hosted = await syncContainerKeys(api, cnt, { ...as(owner, false), verify: confirmedPins(store.verified) }, store, never);
    expect(hosted.toCompare.map((change) => change.member.userId)).toEqual([editor.member.userId, ben.member.userId]);
    // After a no, whoever waited is still known, so the next step can name them.
    const refused = await syncContainerKeys(api, cnt, as(owner), store, never);
    expect(refused.plan.kind).toBe("untrusted");
    expect(refused.waiting.map((member) => member.userId)).toEqual([editor.member.userId, ben.member.userId]);
  });

  it("names everybody the button gives keys to, also whoever was confirmed before somebody else was declined", async () => {
    const owner = user("owner", "b", "owner"), coowner = user("coowner", "c", "owner"), ben = user("ben", "d", "editor"), cleo = user("cleo", "e", "editor");
    const { state, api } = server([owner, cleo]);
    const old = base64(new Uint8Array(32).fill(9));
    const known = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), known, never);
    // The co-owner makes the next key while Cleo is away, so Cleo waits for that one, which opens here only once the co-owner is confirmed.
    state.members = [owner, coowner];
    state.generation += 1;
    await syncContainerKeys(api, cnt, as(coowner), memoryStore(), never);
    state.members = [owner, coowner, ben, cleo];
    const asked: string[][] = [];
    const store = memoryStore({ [coowner.member.userId]: old, [ben.member.userId]: old, [cleo.member.userId]: old }, known.known());
    const result = await syncContainerKeys(api, cnt, as(owner), store, (changes) => { asked.push(changes.map((change) => change.member.username!)); return asked.length === 1; });
    expect(asked).toEqual([["coowner", "ben"], ["cleo"]]);
    expect(result.plan).toEqual(untrusted(cleo));
    const notice = passNotices(result, [], true, true).join(" ");
    expect(notice).toContain(`No keys were exchanged with ${shown(cleo)}:`);
    expect(notice).toContain(`${shown(ben)}`);
    expect(notice).toContain("can't read this notebook until then either.");
  });

  it("offers nothing to share against a rolled-back server", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), late = user("late", "d", "editor");
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    await syncContainerKeys(api, cnt, as(owner), store, never);
    state.members = [owner, editor, late];
    expect((await syncContainerKeys(api, cnt, as(owner, false), store, never)).deferred).toBe(true);
    state.shared = 0;
    const after = await syncContainerKeys(api, cnt, as(owner, false), store, never);
    expect(after.plan).toEqual({ kind: "rollback" });
    expect(after.deferred).toBe(false);
  });

  it("reports no deferred work when the pass stopped", async () => {
    const owner = user("owner", "b", "owner"), coowner = user("coowner", "e", "owner"), late = user("late", "d", "editor");
    const { state, api } = server([owner, coowner]);
    await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    state.members = [owner, coowner, late];
    // The co-owner's device cannot keep the sender pin it just checked.
    const stopped = await syncContainerKeys(api, cnt, as(coowner, false), memoryStore({}, undefined, false), never);
    expect(stopped.plan).toEqual({ kind: "pins-unsaved" });
    expect(stopped.deferred).toBe(false);
  });

  it("defers a first key for a caller that may not wrap, even while a member has no identity; nothing is written", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor", false);
    const { api } = server([owner, editor]);
    const result = await syncContainerKeys(api, cnt, as(owner, false), memoryStore(), never);
    expect(result.plan).toEqual({ kind: "idle" });
    expect(result.deferred).toBe(true);
    expect(result.minted).toBe(false);
    expect(api.rotate).not.toHaveBeenCalled();
  });
});

// Owner D8, Daybreak DB-H1 and DB-H3: hosted keys move only with colleagues whose fingerprint the user compared.
describe("what is queued while a key is missing", () => {
  /** A member's browser that drains its queue: runs counts the full passes. */
  const drain = (api: KeyAPI, member: User, store: ReturnType<typeof memoryStore>, confirm: () => boolean = never) => {
    let opened: string | undefined;
    const seen = { runs: 0, ring: new Map() as Keyring };
    const pass = async () => {
      seen.runs += 1;
      const result = await syncContainerKeys(api, cnt, { ...as(member, false), verify: confirmedPins(store.verified) }, store, confirm);
      opened = openedOwn(result, member.held!.deviceId);
      seen.ring = result.ring;
      return "passed";
    };
    return { seen, pass, send: (held: () => Promise<{ deviceId: string } | undefined> = async () => member.held) => passUnlessSame("same", opened, held, () => api.envelopes(cnt), pass) };
  };
  const team = async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    return { owner, editor, api, share: () => syncContainerKeys(api, cnt, as(owner), memoryStore(), never) };
  };

  it("runs one full pass, then only looks until another key is there for this browser", async () => {
    const { editor, api, share } = await team();
    const store = memoryStore();
    const { seen, send } = drain(api, editor, store, () => true);
    expect(await send()).toBe("passed");
    expect(await send()).toBe("same");
    expect(seen.runs).toBe(1);
    await share();
    expect(await send()).toBe("passed");
    expect(seen.ring.has(2)).toBe(true);
    expect(await send()).toBe("same");
  });

  it("goes on with full passes while its key stays closed, so a verified sender lets it out", async () => {
    const { owner, editor, api, share } = await team();
    await share();
    const store = memoryStore({}, { mark: 1, digests: {} });
    // A newer key from a steward this browser never compared: the pass stops there.
    let agreed = false;
    const { seen, send } = drain(api, editor, store, () => agreed);
    await send();
    expect(seen.ring.size).toBe(0);
    await send();
    expect(seen.runs).toBe(2);
    agreed = true; // compared elsewhere: the same envelopes open now
    await send();
    expect(seen.ring.has(2)).toBe(true);
    expect(await store.verified()).toEqual({ [owner.member.userId]: owner.public!.publicKey });
    expect(await send()).toBe("same");
  });

  it("counts a pass that stopped, or left the current key closed, as one that must run again", () => {
    const row = { deviceId: "dev_me", keyGeneration: 2 } as Envelope;
    const done = { plan: { kind: "idle" } as const, ring: new Map([[2, newContainerKey()]]), envelopes: [row], container: { id: cnt, keyGeneration: 2, sharedGeneration: 2 } };
    expect(openedOwn(done, "dev_me")).toBeDefined();
    expect(openedOwn({ ...done, ring: new Map() }, "dev_me")).toBeUndefined();
    expect(openedOwn({ ...done, ring: new Map() }, "dev_other")).toBeDefined(); // nothing there for this browser
    const stops: Array<Parameters<typeof openedOwn>[0]["plan"]> = [{ kind: "untrusted", members: [], userIds: [] }, { kind: "pins-unsaved" }, { kind: "rollback" }];
    for (const plan of stops) expect(openedOwn({ ...done, plan }, "dev_me")).toBeUndefined();
  });

  it("asks for this browser's own key where it isn't at hand yet, and runs no pass without one", async () => {
    const { editor, api } = await team();
    const { seen, send } = drain(api, editor, memoryStore());
    expect(await send(async () => undefined)).toBe("same");
    expect(seen.runs).toBe(0);
    expect(await send(async () => { await Promise.resolve(); return editor.held; })).toBe("passed");
  });
});

describe("somebody who was approved", () => {
  it("is without a key where the pass stopped, held back or gave none, and not where it was shared", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), other = user("other", "d", "editor"), keyless = user("keyless", "f", "editor", false);
    const { api, state } = server([owner, keyless]);
    const store = memoryStore();
    const hosted = { ...as(owner), verify: confirmedPins(store.verified) };
    await syncContainerKeys(api, cnt, hosted, store, () => true);
    state.members = [owner, editor, other, keyless];
    const only = new Set([editor.member.userId]);
    const id = editor.member.userId;
    expect(leftWithout(await syncContainerKeys(api, cnt, { ...hosted, only }, store, () => true), id)).toBe("key"); // somebody else waits too
    state.members = [owner, editor, keyless];
    expect(leftWithout(await syncContainerKeys(api, cnt, { ...hosted, only }, store, never), id)).toBe("key"); // declined: the pass stopped
    const shared = await syncContainerKeys(api, cnt, { ...hosted, only }, store, () => true);
    expect(leftWithout(shared, id)).toBeUndefined();
    expect(leftWithout(shared, keyless.member.userId)).toBe("identity");
    expect(leftWithout(shared, other.member.userId)).toBeUndefined(); // not in this notebook
    // Has the current key and waits for older ones; or a pass that could plan nothing, so nobody waits.
    expect(leftWithout({ ...shared, waiting: [editor.member] }, id)).toBe("key");
    expect(leftWithout({ ...shared, envelopes: [] }, id)).toBe("key");
  });
});

describe("hosted verification", () => {
  const hosted = (u: User, store: ReturnType<typeof memoryStore>, canWrap = true) => ({ ...as(u, canWrap), verify: confirmedPins(store.verified) });

  it("seals for no first-contact colleague until the user verifies the fingerprint", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api, state } = server([owner, editor]);
    const store = memoryStore();
    const refused = await syncContainerKeys(api, cnt, hosted(owner, store), store, never);
    expect(refused.plan).toEqual(untrusted(editor));
    expect(api.rotate).not.toHaveBeenCalled();
    expect(state.envelopes).toEqual([]);
    const confirm = vi.fn((changes: PinChange[]) => changes.every((change) => change.pinned === undefined));
    const accepted = await syncContainerKeys(api, cnt, hosted(owner, store), store, confirm);
    expect(confirm).toHaveBeenCalledOnce();
    expect(accepted.minted).toBe(true);
    expect(state.envelopes.map((row) => row.deviceId).sort()).toEqual([owner.held!.deviceId, editor.held!.deviceId].sort());
    expect(await store.verified()).toEqual({ [editor.member.userId]: editor.public!.publicKey });
  });

  it("still asks about a colleague pinned on first sight but never verified", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor");
    const { api } = server([owner, editor]);
    const store = memoryStore({ [editor.member.userId]: editor.public!.publicKey });
    const confirm = vi.fn((_changes: PinChange[]) => false);
    expect((await syncContainerKeys(api, cnt, hosted(owner, store), store, confirm)).plan.kind).toBe("untrusted");
    expect(confirm.mock.calls[0][0]).toEqual([expect.objectContaining({ pinned: editor.public!.publicKey })]);
    expect(api.rotate).not.toHaveBeenCalled();
  });

  it("takes no new key from a steward this device never pinned once it holds keys", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), mallory = user("mallory", "d", "owner");
    const { api, state } = server([owner, editor]);
    await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    const store = memoryStore();
    // First join: the key opens with the "not verified" notice (owner D8) and raises the mark.
    const joined = await syncContainerKeys(api, cnt, hosted(editor, store, false), store, never);
    expect(joined.ring.has(2)).toBe(true);
    // A database writer adds an owner and has it mint the next generation for the editor.
    state.members = [owner, editor, mallory];
    state.generation += 1;
    await syncContainerKeys(api, cnt, as(mallory), memoryStore(), never);
    const minted = state.generation;
    const refused = await syncContainerKeys(api, cnt, hosted(editor, store, false), store, never);
    expect(refused.ring.has(minted)).toBe(false);
    expect(refused.plan).toEqual(untrusted(mallory));
    expect(store.get()[mallory.member.userId]).toBeUndefined();
    // Single-tenant first-contact rule, unchanged: the same rows are trusted on sight.
    expect((await syncContainerKeys(api, cnt, as(editor, false), memoryStore(store.get(), store.known()), never)).ring.has(minted)).toBe(true);
    const verified = await syncContainerKeys(api, cnt, hosted(editor, store, false), store, () => true);
    expect(verified.ring.has(minted)).toBe(true);
  });

  it("asks once when a colleague known from another notebook first hands out a key here", async () => {
    const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), mallory = user("mallory", "d", "admin");
    const { api, state } = server([owner, editor]);
    await syncContainerKeys(api, cnt, as(owner), memoryStore(), never);
    const store = memoryStore();
    await store.confirm(confirmFingerprintChange({}, { ...mallory.member, identity: mallory.public }), undefined); // compared elsewhere
    await syncContainerKeys(api, cnt, hosted(editor, store, false), store, never);
    expect(store.known().holders).toEqual([owner.member.userId]);
    state.members = [owner, editor, mallory];
    state.generation += 1;
    await syncContainerKeys(api, cnt, as(mallory), memoryStore(), never);
    const minted = state.generation;
    const before = state.envelopes;
    const no = vi.fn((_changes: PinChange[]) => false);
    const refused = await syncContainerKeys(api, cnt, hosted(editor, store, false), store, no);
    expect(no.mock.calls[0][0]).toEqual([expect.objectContaining({ pinned: mallory.public!.publicKey, holder: true })]);
    expect(refused.plan).toEqual(untrusted(mallory));
    expect([...refused.ring.keys()]).toEqual([2]);
    expect(store.known()).toMatchObject({ mark: 2, holders: [owner.member.userId] });
    expect(state.envelopes).toEqual(before); // and no copy of that key was signed
    expect((await syncContainerKeys(api, cnt, hosted(editor, store, false), store, () => true)).ring.has(minted)).toBe(true);
    expect(store.known()).toMatchObject({ mark: minted, holders: [owner.member.userId, mallory.member.userId] });
    expect((await syncContainerKeys(api, cnt, hosted(editor, store, false), store, no)).ring.has(minted)).toBe(true);
    expect(no).toHaveBeenCalledOnce();
  });

  it("accepts nobody's keys by giving them some", async () => {
    const owner = user("owner", "b", "owner"), admin = user("admin", "c", "admin");
    const { api } = server([owner, admin]);
    const store = memoryStore();
    await syncContainerKeys(api, cnt, hosted(owner, store), store, () => true);
    expect(store.known().holders).toEqual([]);
  });
});

describe("hosted invitations", () => {
  const team: ReportedContainer = { id: cnt, kind: "team", keyGeneration: 2, sharedGeneration: 2 };
  const teamKey = newContainerKey();
  const target: InviteTarget = { container: team, ring: new Map([[2, teamKey]]) as Keyring, floor: {} };
  const known: KeyState = { mark: 2, digests: { 2: bytesToHex(sha256(teamKey)) } };
  const owner = user("owner", "e", "owner"), invitee = user("invitee", "f", "editor");
  const api = (): InviteAPI => ({
    userIdentity: async (id) => (id === invitee.member.userId ? invitee.public : undefined),
    stepUp: vi.fn(async () => {}),
    invite: vi.fn(async () => ({ id: `inv_${"g".repeat(26)}`, token: "t".repeat(43), expiresAt: "2026-10-08T00:00:00Z" })),
  });

  it("sends keys only after the user verifies the invitee's fingerprint", async () => {
    const store = memoryStore({}, known);
    const declined = api();
    const caller = { ...as(owner), verify: confirmedPins(store.verified) };
    expect((await inviteWithKeys(declined, target, invitee.member, caller, store, never)).keys).toBe("unconfirmed");
    expect((declined.invite as Mock).mock.calls[0][3]).toEqual([]);
    const accepted = api();
    expect((await inviteWithKeys(accepted, target, invitee.member, caller, store, () => true)).keys).toBe("sealed");
    expect((accepted.invite as Mock).mock.calls[0][3]).toHaveLength(1);
  });
});

// The real outbound gate behind the pass and the invitation; what reaches fetch has left this browser.
describe("keys that changed since the pass or the dialog began", () => {
  const owner = user("owner", "b", "owner"), editor = user("editor", "c", "editor"), invitee = user("invitee", "f", "editor");
  let unregister = () => {};
  afterEach(() => { unregister(); clearFloors(); vi.unstubAllGlobals(); });

  /** The owner's tab, as main.tsx wires it, after it made key 2. sent: the bodies of its requests that carried envelopes. */
  async function workspace() {
    clearFloors();
    const { state, api } = server([owner, editor]);
    const store = memoryStore();
    const first = await syncContainerKeys(api, cnt, as(owner), store, never);
    raiseFloorIn(cnt, provenFloor(first.known));
    let ring = first.ring;
    unregister = setWriteKeySource({ stored: store.loadKeyState, writeKey: (container) => { const floor = floorOf(container.id); return floor && writeKey(container, ring, floor); } });
    const sent: Array<{ path: string; envelopes: Envelope[] }> = [];
    vi.stubGlobal("document", { cookie: "" });
    vi.stubGlobal("fetch", vi.fn(async (path: string, init: RequestInit) => {
      const body = JSON.parse(init.body as string);
      const container = { id: cnt, keyGeneration: state.generation, sharedGeneration: state.shared };
      let answer: unknown = { id: `inv_${"g".repeat(26)}`, token: "t".repeat(43), expiresAt: "2026-10-08T00:00:00Z" };
      if (path.endsWith("/key-rotations")) answer = await api.rotate({ ...container, keyGeneration: body.expectedGeneration }, body.envelopes);
      if (path.endsWith("/envelopes")) await api.wrap(container, body.envelopes);
      sent.push({ path: path.split("/").at(-1)!, envelopes: body.envelopes ?? [] });
      return new Response(JSON.stringify(answer), { status: 200 });
    }));
    const gated: KeyAPI = { ...api, wrap: sendEnvelopes, rotate: sendNextKey };
    return {
      state, store, gated, sent, held: () => ring,
      pass: async (over: Partial<KeyAPI> = {}) => {
        const result = await syncContainerKeys({ ...gated, ...over }, cnt, as(owner), store, never, ring, raiseFloorIn);
        ring = result.ring;
        return result;
      },
    };
  }
  const generations = (rows: Envelope[]) => [...new Set(rows.map((row) => row.keyGeneration))];

  it("wraps nothing for a server behind what this tab heard, though storage never kept it", async () => {
    const { state, store, sent, pass } = await workspace();
    raiseFloorIn(cnt, { shared: 1, generation: 3 }); // another tab took key 3
    expect(store.known().mark).toBe(2);
    state.members.push(invitee);
    expect((await pass()).plan).toEqual({ kind: "rollback" });
    // Nor when it only knows that 3 is retired.
    clearFloors();
    raiseFloorIn(cnt, { shared: 1, generation: 2, retired: 3 });
    expect((await pass()).plan).toEqual({ kind: "rollback" });
    expect(sent).toEqual([]);
  });

  it.each([
    ["another tab took the next key", () => { raiseFloorIn(cnt, { shared: 1, generation: 3 }); }, { kind: "rollback" }, []],
    ["the key was retired", () => { reportedTo(cnt, 3); }, { kind: "mint" }, [["key-rotations", [3]], ["envelopes", [2]]]],
  ] as const)("sends no envelope sealed before %s during the step-up, and plans anew", async (_name, happens, plan, leaves) => {
    const { state, sent, pass } = await workspace();
    state.members.push(invitee); // misses key 2
    let first = true;
    const result = await pass({ stepUp: async () => { if (first) happens(); first = false; } });
    expect(result.plan).toMatchObject(plan);
    expect(sent.map(({ path, envelopes }) => [path, generations(envelopes)])).toEqual(leaves);
  });

  it("a key it opened stays known in this tab, though the pass then fails and storage keeps nothing", async () => {
    const { state, store, pass } = await workspace();
    await pass();
    clearFloors();
    store.keepPass = async () => ({ ok: false, conflicts: [] });
    state.members.push(invitee); // misses key 2
    await expect(pass({ stepUp: async () => { throw new Error("cancelled"); } })).rejects.toThrow("cancelled");
    expect(floorOf(cnt)).toEqual({ shared: 1, generation: 2 });
  });

  it("makes no next key once a later one is known, storage alone included", async () => {
    const { state, store, sent, pass } = await workspace();
    state.generation = 3; // a removal: 3 has no key yet
    let first = true;
    const result = await pass({ stepUp: async () => { if (first) await store.saveKeyState(cnt, { mark: 4, digests: {} }); first = false; } });
    expect(result.plan).toEqual({ kind: "rollback" });
    expect(sent).toEqual([]);
  });

  it("wraps older keys for a new member while the current one is good", async () => {
    const { state, sent, pass } = await workspace();
    state.generation = 3;
    await pass();
    state.members.push(invitee);
    await pass();
    expect(sent.map(({ path, envelopes }) => [path, generations(envelopes).sort()])).toEqual([["key-rotations", [4]], ["envelopes", [2, 4]]]);
  });

  it.each([
    ["the notebook's list named a later one", () => { reportedTo(cnt, 3); }],
    ["another tab took the next one", () => { raiseFloorIn(cnt, { shared: 1, generation: 3 }); }],
    ["another tab stored that it is retired", (store: ReturnType<typeof memoryStore>) => store.saveKeyState(cnt, { mark: 2, digests: {}, retired: 2 })],
  ])("an invitation leaves without a key when, while its dialog was open, %s", async (_name, happens) => {
    const { store, gated, sent, held } = await workspace();
    const target: InviteTarget = { container: { id: cnt, kind: "team", keyGeneration: 2, sharedGeneration: 2 }, ring: held(), floor: floorOf(cnt) };
    const api: InviteAPI = { userIdentity: async () => invitee.public, stepUp: gated.stepUp, invite: sendInvitation };
    const invite = (ask: () => Promise<boolean>) => inviteWithKeys(api, target, invitee.member, { ...as(owner), verify: async () => false }, store, ask);
    expect((await invite(async () => true)).keys).toBe("sealed");
    expect((await invite(async () => { await happens(store); return true; })).keys).toBe("moved");
    expect(sent.map(({ envelopes }) => envelopes.length)).toEqual([1, 0]);
  });
});
