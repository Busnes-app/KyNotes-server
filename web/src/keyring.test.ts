import { generatePQIdentityReady as generateIdentity } from "./pqIdentity";
import { beforeAll, describe, expect, it } from "vitest";
import { asContentKey, base64, decryptNote, encryptNote, type KeyRef } from "./crypto";
import { guardContainer, keyMissing, ownEnvelopes, type Keyring, mergeFloor, memberKeyStatus, keysAllowed, NO_FLOOR, ownCopyKeys, provenFloor, newContainerKey, openFirst, openKeyring, planSweep, readKeys, sealFor, WAITING_GENERATION, waitingKey, writeKey, type Envelope, type KeyFloor, type Me, type MemberKey } from "./keyring";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { sha256 } from "@noble/hashes/sha2.js";
import vectors from "../../testdata/protocol/envelope_vectors.json";
import { AUTH_ENVELOPE_ALG, wrapEnvelopeForVector, ENVELOPE_ALG, LEGACY_ENVELOPE_ALG } from "./teamKeys";
import { confirmFingerprintChange, FingerprintChangedError, PinConfirmation } from "./pins";

const cnt = `cnt_${"a".repeat(26)}`;
const dev = (c: string) => `dev_${c.repeat(26)}`;
const person = (name: string, c: string, role = "editor") => {
  const id = generateIdentity();
  const held: Me = { ...id, deviceId: dev(c), userId: `usr_${c.repeat(26)}` };
  const member: MemberKey = { userId: held.userId, username: name, role, identity: { deviceId: dev(c), publicKey: base64(id.publicKey) } };
  return { held, member };
};
/** openKeyring with this device's stored high-water mark (generations it accepted from a current steward). */
const open = (mark: number, envelopes: Envelope[], me: Me | undefined, members: MemberKey[], pins: Record<string, string>, held?: Map<number, KeyRef>, digests: Record<number, string> = {}) =>
  openKeyring({ containerID: cnt, envelopes, me, members, pins, known: { mark, digests }, held });
/** An envelope sealed with no pins in play. */
const seal = async (member: MemberKey, generation: number, key: KeyRef, by: Me) => (await sealFor(member, cnt, generation, key, by, {})).envelope;

describe("keyring", () => {
  it("opens only this identity's envelopes, by generation, and skips rows it cannot open", async () => {
    const owner = person("owner", "b", "owner");
    const editor = person("editor", "c");
    const k2 = newContainerKey();
    const k3 = newContainerKey();
    const rows: Envelope[] = [await seal(owner.member, 2, k2, owner.held), await seal(editor.member, 2, k2, owner.held), await seal(owner.member, 3, k3, owner.held)];
    const forged = { ...(await seal(owner.member, 4, k3, owner.held)), keyGeneration: 5 }; // AAD binds the generation
    const opened = await open(3, [...rows, forged], owner.held, [owner.member, editor.member], {});
    expect([...opened.ring.keys()].sort()).toEqual([2, 3]);
    expect(opened.ring.get(3)).toEqual(k3);
    // Self-sealed envelopes need no pin and add none.
    expect(opened).toMatchObject({ pins: {}, fresh: [], changed: [] });
    expect((await open(3, rows, undefined, [owner.member], {})).ring.size).toBe(0);
  });

  it("opens stored v2 rows beside v3 ones, and neither under the other's alg", async () => {
    const v = vectors.envelopes[0];
    const me: Me = { privateKey: hexToBytes(v.recipientPrivateKey), publicKey: hexToBytes(v.recipientPublicKey), deviceId: v.recipientDeviceId, userId: `usr_${"r".repeat(26)}` };
    const owner: MemberKey = { userId: `usr_${"s".repeat(26)}`, username: "owner", role: "owner", identity: { deviceId: v.senderDeviceId, publicKey: base64(hexToBytes(v.senderPublicKey)) } };
    const self: MemberKey = { userId: me.userId, username: "me", role: "editor", identity: { deviceId: me.deviceId, publicKey: base64(me.publicKey) } };
    const v2: Envelope = { deviceId: me.deviceId, keyGeneration: v.keyGeneration, alg: LEGACY_ENVELOPE_ALG, envelope: base64(hexToBytes(v.envelope)) };
    const k3 = newContainerKey();
    const v3 = { deviceId: me.deviceId, keyGeneration: v.keyGeneration+1, alg: AUTH_ENVELOPE_ALG, envelope: base64(await wrapEnvelopeForVector(k3,me.publicKey,v.containerId,v.keyGeneration+1,me.deviceId,me)) };
    expect(v3.alg).toBe(AUTH_ENVELOPE_ALG);
    const openAll = (rows: Envelope[]) => openKeyring({ containerID: v.containerId, envelopes: rows, me, members: [self, owner], pins: {}, known: { mark: 0, digests: {} } });
    const opened = await openAll([v2, v3]);
    expect(bytesToHex(opened.ring.get(v.keyGeneration)!)).toBe(v.contentKey);
    expect(opened.ring.get(v.keyGeneration + 1)).toEqual(k3);
    expect(opened.fresh.map((member) => member.userId)).toEqual([owner.userId]);
    expect((await openAll([{ ...v2, alg: ENVELOPE_ALG }, { ...v3, alg: LEGACY_ENVELOPE_ALG }])).ring.size).toBe(0);
  });

  describe("sender authentication", () => {
    const owner = person("owner", "b", "owner");
    const admin = person("admin", "f", "admin");
    const editor = person("editor", "c");
    const k2 = newContainerKey();
    const members = [owner.member, admin.member, editor.member];
    let fromOwner: Envelope[] = [];
    beforeAll(async () => { fromOwner = [await seal(editor.member, 2, k2, owner.held)]; });

    it("accepts a current steward whose key matches its pin", async () => {
      const pins = { [owner.member.userId]: owner.member.identity!.publicKey };
      const opened = await open(2, fromOwner, editor.held, members, pins, undefined, { 2: bytesToHex(sha256(k2)) });
      expect(opened.ring.get(2)).toEqual(k2);
      expect(opened).toMatchObject({ pins, fresh: [], changed: [] });
    });

    it("pins a first-contact steward and surfaces it as a new key holder", async () => {
      const opened = await open(2, fromOwner, editor.held, members, {});
      expect(opened.ring.get(2)).toEqual(k2);
      expect(opened.pins).toEqual({ [owner.member.userId]: owner.member.identity!.publicKey });
      expect(opened.fresh).toEqual([owner.member]);
    });

    it("rejects and surfaces a steward whose key no longer matches its pin", async () => {
      const pinned = admin.member.identity!.publicKey;
      const opened = await open(2, fromOwner, editor.held, members, { [owner.member.userId]: pinned }, undefined, { 2: bytesToHex(sha256(k2)) });
      expect(opened.ring.size).toBe(0);
      expect(opened.changed).toEqual([{ member: owner.member, pinned }]);
      expect(opened.pins).toEqual({ [owner.member.userId]: pinned });
      // They never gave a key here either: that is a question of its own.
      expect((await open(2, fromOwner, editor.held, members, { [owner.member.userId]: pinned })).changed).toEqual([{ member: owner.member, pinned, holder: true }]);
    });

    it("ignores senders that are not current stewards", async () => {
      const fromEditor = [await seal(owner.member, 2, k2, editor.held)];
      expect((await open(2, fromEditor, owner.held, members, {})).ring.size).toBe(0);
      // A removed steward is no longer in the member list.
      expect((await open(2, fromOwner, editor.held, [admin.member, editor.member], {})).ring.size).toBe(0);
    });

    it("ignores an envelope forged in a steward's name and pins nothing", async () => {
      const server = generateIdentity();
      const forged = [await seal(editor.member, 2, k2, { ...server, deviceId: owner.held.deviceId, userId: owner.held.userId })];
      const opened = await open(2, forged, editor.held, members, {});
      expect(opened).toMatchObject({ pins: {}, fresh: [], changed: [] });
      expect(opened.ring.size).toBe(0);
    });

    it("ignores a steward listed under this user's ID with another identity", async () => {
      const impostor = person("editor", "g", "owner");
      const fake: MemberKey = { ...impostor.member, userId: editor.member.userId };
      const rows = [await seal(editor.member, 2, k2, impostor.held)];
      expect((await open(2, rows, editor.held, [owner.member, fake], {})).ring.size).toBe(0);
    });

    it("keeps history from a pinned former steward, but never at the current generation", async () => {
      const pins = { [owner.member.userId]: owner.member.identity!.publicKey };
      const remaining = [admin.member, editor.member]; // owner removed; this device has since accepted generation 3
      const listed = (mark: number, members: MemberKey[]) => openKeyring({ containerID: cnt, envelopes: fromOwner, me: editor.held, members, pins, known: { mark, digests: {}, holders: [owner.member.userId] } });
      const old = await listed(3, remaining);
      expect(old.ring.get(2)).toEqual(k2);
      expect(old).toMatchObject({ pins, fresh: [], changed: [] });
      // At or above this device's mark, the same sender needs to be a current steward.
      expect((await listed(2, remaining)).ring.size).toBe(0);
      // Demoted rather than removed: same rule.
      const demoted = [{ ...owner.member, role: "editor" }, editor.member];
      expect((await listed(3, demoted)).ring.get(2)).toEqual(k2);
      expect((await listed(2, demoted)).ring.size).toBe(0);
      // Unless this device accepted that very key: nobody loses reading until the next one.
      const digests = { 2: bytesToHex(sha256(k2)) };
      for (const members of [remaining, demoted]) expect((await open(2, fromOwner, editor.held, members, pins, undefined, digests)).ring.get(2)).toEqual(k2);
      expect((await open(1, fromOwner, editor.held, remaining, pins, undefined, digests)).ring.size).toBe(0);
    });

    it("ignores a pinned former steward at a generation this device never accepted from a current steward", async () => {
      const pins = { [owner.member.userId]: owner.member.identity!.publicKey };
      // The server may claim any keyGeneration; only this device's own mark counts.
      expect((await open(1, fromOwner, editor.held, [admin.member, editor.member], pins)).ring.size).toBe(0);
      expect((await open(0, fromOwner, editor.held, [admin.member, editor.member], pins)).ring.size).toBe(0);
    });

    it("raises the mark only for keys accepted from a current steward or itself, and never lowers it", async () => {
      expect((await open(0, fromOwner, editor.held, members, {})).known.mark).toBe(2);
      expect((await open(5, fromOwner, editor.held, members, {})).known.mark).toBe(5);
      const pins = { [owner.member.userId]: owner.member.identity!.publicKey };
      // Accepted only through the pinned exception: no new mark.
      expect((await open(3, fromOwner, editor.held, [admin.member, editor.member], pins)).known.mark).toBe(3);
      expect((await open(0, [await seal(owner.member, 4, k2, owner.held)], owner.held, members, {})).known.mark).toBe(4);
    });

    it("keeps the first key accepted for a generation and reports a different one as a conflict", async () => {
      const other = newContainerKey();
      const second = await seal(editor.member, 2, other, admin.held);
      const both = await open(0, [...fromOwner, second], editor.held, members, {});
      expect(both.ring.get(2)).toEqual(k2);
      expect(both.conflicts).toEqual([2]);
      expect((await open(0, [...fromOwner, ...fromOwner], editor.held, members, {})).conflicts).toEqual([]);
      // A key already held from an earlier open is never replaced.
      const held = new Map([[2, other]]);
      const later = await open(0, fromOwner, editor.held, members, {}, held);
      expect(later.ring.get(2)).toEqual(other);
      expect(later.conflicts).toEqual([2]);
      expect(held.get(2)).toEqual(other);
    });

    it("after a reload, refuses a pinned-history key that differs from the one this device accepted", async () => {
      const first = await open(0, fromOwner, editor.held, members, {});
      expect(first.known).toEqual({ mark: 2, digests: { 2: expect.stringMatching(/^[0-9a-f]{64}$/) }, holders: [owner.member.userId] });
      // Reload: nothing held. The server withholds the owner's envelope and serves a pinned
      // former steward's envelope for generation 2 with another key.
      const pins = { ...first.pins, [admin.member.userId]: admin.member.identity!.publicKey };
      const known = { mark: 3, digests: first.known.digests };
      const swapped = [await seal(editor.member, 2, newContainerKey(), admin.held)];
      const reloaded = await openKeyring({ containerID: cnt, envelopes: swapped, me: editor.held, members: [editor.member], pins, known });
      expect(reloaded.ring.size).toBe(0);
      expect(reloaded.conflicts).toEqual([2]);
      expect(reloaded.known).toEqual({ ...known, holders: [] });
      // The same key from that pinned sender is fine.
      const same = [await seal(editor.member, 2, k2, admin.held)];
      expect((await openKeyring({ containerID: cnt, envelopes: same, me: editor.held, members: [editor.member], pins, known })).ring.get(2)).toEqual(k2);
    });

    it("drops a held key that disagrees with the stored digest, even beside a matching envelope", async () => {
      const digests = (await open(0, fromOwner, editor.held, members, {})).known.digests;
      const other = newContainerKey();
      const opened = await open(2, fromOwner, editor.held, members, {}, new Map([[2, other]]), digests);
      expect(opened.ring.get(2)).toEqual(k2);
      expect(opened.conflicts).toEqual([2]);
      expect(opened.known.digests).toEqual(digests);
      // A held key with no stored digest is recorded.
      const recorded = await open(0, [], editor.held, members, {}, new Map([[5, other]]));
      expect(recorded.ring.get(5)).toEqual(other);
      expect(Object.keys(recorded.known.digests)).toEqual(["5"]);
    });

    it("never rewrites a pin from server data", async () => {
      const pinned = admin.member.identity!.publicKey;
      const pins = { [owner.member.userId]: pinned };
      const opened = await open(0, fromOwner, editor.held, members, pins);
      expect(opened.pins[owner.member.userId]).toBe(pinned);
      expect(pins).toEqual({ [owner.member.userId]: pinned });
    });

    it("ignores an unpinned non-steward even for an old generation", async () => {
      const fromEditor = [await seal(owner.member, 2, k2, editor.held)];
      expect((await open(3, fromEditor, owner.held, members, {})).ring.size).toBe(0);
      expect((await open(3, fromOwner, editor.held, [admin.member, editor.member], {})).ring.size).toBe(0);
    });
  });

  describe("whose word counts in this notebook", () => {
    const owner = person("owner", "b", "owner"), elsewhere = person("elsewhere", "f", "admin"), editor = person("editor", "c");
    const members = [owner.member, elsewhere.member, editor.member];
    // Both pinned: the owner here, the other one through a notebook they really share.
    const pins = { [owner.member.userId]: owner.member.identity!.publicKey, [elsewhere.member.userId]: elsewhere.member.identity!.publicKey };
    const k2 = newContainerKey();
    const digests = { 2: bytesToHex(sha256(k2)) };
    const known = { mark: 2, digests, holders: [owner.member.userId] };
    const take = (envelopes: Envelope[], over: Partial<Parameters<typeof openKeyring>[0]> = {}) => openKeyring({ containerID: cnt, envelopes, me: editor.held, members, pins, known, strict: true, ...over });

    it("asks about a pinned admin who never gave a key here, and takes nothing from them meanwhile", async () => {
      const next = [await seal(editor.member, 3, newContainerKey(), elsewhere.held)];
      const asked = await take(next);
      expect(asked.ring.size).toBe(0);
      expect(asked.known).toEqual(known);
      expect(asked.changed).toEqual([{ member: elsewhere.member, pinned: pins[elsewhere.member.userId], holder: true }]);
      // An older generation nothing is remembered of is the same question.
      expect((await take(next, { known: { ...known, mark: 9 } })).changed).toHaveLength(1);
      // The yes puts them on the list, where they stay.
      const yes = await take(next, { accepted: new Set([elsewhere.member.userId]) });
      expect([...yes.ring.keys()]).toEqual([3]);
      expect(yes.known).toMatchObject({ mark: 3, holders: [owner.member.userId, elsewhere.member.userId] });
      expect(await take(next, { known: yes.known })).toMatchObject({ changed: [], fresh: [] });
    });

    it("on a self-hosted server takes the key and says whose it is, once", async () => {
      const next = [await seal(editor.member, 3, newContainerKey(), elsewhere.held), await seal(editor.member, 4, newContainerKey(), elsewhere.held)];
      const taken = await take(next, { strict: false });
      expect(taken.fresh).toEqual([elsewhere.member]);
      expect(taken.known).toMatchObject({ mark: 4, holders: [owner.member.userId, elsewhere.member.userId] });
      expect((await take(next, { strict: false, known: taken.known })).fresh).toEqual([]);
    });

    it("takes a key it already knows from anybody pinned, without putting them on the list", async () => {
      for (const roles of [members, [owner.member, editor.member]]) {
        const same = await take([await seal(editor.member, 2, k2, elsewhere.held)], { members: roles, known: { ...known, mark: 3 } });
        expect(same.ring.get(2)).toEqual(k2);
        expect(same).toMatchObject({ changed: [], fresh: [], conflicts: [], known: { holders: [owner.member.userId] } });
      }
    });

    it("opens unknown history only from a holder", async () => {
      const k1 = newContainerKey();
      const from = async (by: Me) => (await take([await seal(editor.member, 1, k1, by)], { members: [editor.member] })).ring;
      expect((await from(owner.held)).get(1)).toEqual(k1);
      expect((await from(elsewhere.held)).size).toBe(0);
    });

    it("starts the list with whoever hands out the first key, and memory from before it with whoever sent a key it holds", async () => {
      const first = [await seal(editor.member, 2, k2, owner.held)];
      const empty = { mark: 0, digests: {} };
      for (const known of [{ ...pins }, {}]) expect((await take(first, { pins: known, known: empty })).known.holders).toEqual([owner.member.userId]);
      // The server's roles prove nothing: the other admin isn't on it, the owner is, also once they are gone.
      for (const roles of [members, [elsewhere.member, editor.member]]) expect((await take(first, { known: { mark: 2, digests }, members: roles })).known.holders).toEqual([owner.member.userId]);
      // Nobody can prove it: the list starts empty, and whoever sends the next key is asked about.
      const next = [await seal(editor.member, 3, newContainerKey(), elsewhere.held)];
      const asked = await take(next, { known: { mark: 2, digests } });
      expect(asked).toMatchObject({ known: { holders: [], mark: 2 }, changed: [{ member: elsewhere.member, holder: true }] });
      // The proof is found before the new key is looked at, in whatever order the rows come.
      const both = [await seal(editor.member, 3, newContainerKey(), owner.held), ...first];
      expect(await take(both, { known: { mark: 2, digests } })).toMatchObject({ changed: [], known: { mark: 3, holders: [owner.member.userId] } });
      // An envelope with another key than the one this device holds proves nothing.
      expect((await take([await seal(editor.member, 2, newContainerKey(), elsewhere.held)], { known: { mark: 2, digests } })).known.holders).toEqual([]);
      // A list that is there, also an empty one, is never filled from the server's roles again.
      expect((await take([], { known: { mark: 2, digests, holders: [] } })).known.holders).toEqual([]);
    });
  });

  it("never writes with the login key: a never-shared container has no write key, a shared one only the current key", async () => {
    const k3 = newContainerKey();
    const ring = new Map([[3, k3]]);
    expect(writeKey({ id: cnt, keyGeneration: 4, sharedGeneration: 0 }, ring, NO_FLOOR)).toBeUndefined();
    expect(writeKey({ id: cnt, keyGeneration: 3, sharedGeneration: 2 }, ring, NO_FLOOR)).toEqual({ key: k3, generation: 3 });
    // Waiting for keys: never fall back to the legacy key in a shared container.
    expect(writeKey({ id: cnt, keyGeneration: 4, sharedGeneration: 2 }, ring, NO_FLOOR)).toBeUndefined();
  });

  it("reads a keyed generation only with its own key, and nothing below the first key", async () => {
    const [k2, k3, k4] = [newContainerKey(), newContainerKey(), newContainerKey()];
    const ring = new Map([[2, k2], [4, k4], [3, k3]]);
    const shared = { sharedGeneration: 2 };
    expect(readKeys(shared, ring, 3, NO_FLOOR)).toEqual([k3]);
    for (const generation of [undefined, Number.NaN, 0, 1, 5]) expect(readKeys(shared, ring, generation, NO_FLOOR)).toEqual([]);
    for (const generation of [undefined, 0, 1, 2, 5]) expect(readKeys({ sharedGeneration: 0 }, ring, generation, NO_FLOOR)).toEqual([]);
    // A server relabelling generation-2 ciphertext as generation 3 cannot make it open.
    const old = await encryptNote(k2, cnt, "obj", { title: "L", body: "" });
    await expect(openFirst(readKeys(shared, ring, 3, NO_FLOOR), (key) => decryptNote(key, cnt, "obj", old, false))).rejects.toThrow();
  });

  it("seals an edit made while keys are missing for this device only, and reads it back only as its own copy", async () => {
    const shared = { id: cnt, keyGeneration: 3, sharedGeneration: 2 };
    const seal = waitingKey(generateIdentity());
    expect(writeKey(shared, new Map(), NO_FLOOR)).toBeUndefined();
    const waiting = { key: seal, generation: WAITING_GENERATION }; // main.tsx localKeyFor
    // Never a generation the server would accept, and never the current key's slot.
    expect(WAITING_GENERATION).toBeLessThan(1);
    const sealed = await encryptNote(waiting.key, cnt, "obj", { title: "W", body: "" });
    await expect(openFirst(ownCopyKeys(shared, new Map(), WAITING_GENERATION, NO_FLOOR, seal), (key) => decryptNote(key, cnt, "obj", sealed, false))).resolves.toEqual({ title: "W", body: "" });
    expect(readKeys(shared, new Map(), WAITING_GENERATION, NO_FLOOR)).toEqual([]);
    const k3 = newContainerKey();
    expect(writeKey(shared, new Map([[3, k3]]), NO_FLOOR)).toEqual({ key: k3, generation: 3 });
  });

  it("never opens a newer row with a removed member's older key", async () => {
    const k2 = newContainerKey();
    const removed = new Map([[2, k2]]); // keys a member held before removal re-keyed to generation 3
    const forged = await encryptNote(k2, cnt, "obj", { title: "F", body: "" });
    expect(readKeys({ sharedGeneration: 2 }, removed, 3, NO_FLOOR)).toEqual([]);
    await expect(openFirst(readKeys({ sharedGeneration: 2 }, removed, 3, NO_FLOOR), (key) => decryptNote(key, cnt, "obj", forged, false))).rejects.toThrow();
  });
});

describe("sealFor pins", () => {
  const owner = person("owner", "b", "owner");
  const editor = person("editor", "c");
  const swapped: MemberKey = { ...editor.member, identity: { ...editor.member.identity!, publicKey: base64(generateIdentity().publicKey) } };
  const k2 = newContainerKey();

  it("pins a recipient on first wrap and keeps a matching pin", async () => {
    const first = await sealFor(editor.member, cnt, 2, k2, owner.held, {});
    expect(first.pins).toEqual({ [editor.member.userId]: editor.member.identity!.publicKey });
    expect(first.fresh).toEqual([editor.member]);
    const again = await sealFor(editor.member, cnt, 2, k2, owner.held, first.pins);
    expect(again.pins).toEqual(first.pins);
    expect(again.fresh).toEqual([]);
  });

  it("refuses a changed key until the user confirms the new fingerprint", async () => {
    const pins = { [editor.member.userId]: editor.member.identity!.publicKey };
    let error: unknown;
    try { await sealFor(swapped, cnt, 2, k2, owner.held, pins); } catch (caught) { error = caught; }
    expect(error).toBeInstanceOf(FingerprintChangedError);
    expect(error).toMatchObject({ member: swapped, pinned: pins[editor.member.userId] });
    const confirmed = confirmFingerprintChange(pins, swapped);
    expect(confirmed).toBeInstanceOf(PinConfirmation);
    expect(confirmed.pins).toEqual({ [editor.member.userId]: swapped.identity!.publicKey });
    expect((await sealFor(swapped, cnt, 2, k2, owner.held, confirmed.pins)).envelope.deviceId).toBe(editor.member.identity!.deviceId);
  });

  it("wraps for this user only to this browser's own identity", async () => {
    const self: MemberKey = { ...owner.member, identity: { deviceId: dev("h"), publicKey: base64(generateIdentity().publicKey) } };
    await expect(sealFor(self, cnt, 2, k2, owner.held, {})).rejects.toThrow();
    expect((await sealFor(owner.member, cnt, 2, k2, owner.held, {})).pins).toEqual({});
  });
});

describe("planSweep", () => {
  const owner = person("owner", "b", "owner");
  const editor = person("editor", "c");
  const container = (keyGeneration: number, sharedGeneration: number) => ({ id: cnt, keyGeneration, sharedGeneration });

  it("leaves a member an administrator added out of every mint and wrap until a steward approves them", async () => {
    const added = { ...person("added", "f").member, approved: false };
    const base = { me: owner.member.userId, recoverable: true };
    expect(planSweep({ ...base, container: container(1, 0), members: [owner.member, added], envelopes: [], ring: new Map() })).toEqual({ kind: "mint", recipients: [owner.member] });
    const k2 = newContainerKey();
    const envelopes = [await seal(owner.member, 2, k2, owner.held)];
    expect(planSweep({ ...base, container: container(2, 2), members: [owner.member, added], envelopes, ring: new Map([[2, k2]]) })).toEqual({ kind: "idle" });
    expect(planSweep({ ...base, container: container(2, 2), members: [owner.member, { ...added, approved: true }], envelopes, ring: new Map([[2, k2]]) }).kind).toBe("wrap");
    expect(memberKeyStatus(container(2, 2), [owner.member, added], envelopes)).toMatchObject({ [added.userId]: "unapproved" });
  });

  it("mints the first key for every keyed member, once the caller is recoverable", async () => {
    const sso: MemberKey = { userId: `usr_${"d".repeat(26)}`, username: "sso-user", role: "editor" };
    const base = { me: owner.member.userId, envelopes: [], ring: new Map(), recoverable: true };
    // A member without an identity no longer holds the first key back: it is wrapped later by the sweep.
    expect(planSweep({ ...base, container: container(1, 0), members: [owner.member, editor.member, sso] })).toEqual({ kind: "mint", recipients: [owner.member, editor.member] });
    // A first key waits for a recoverable identity; a re-mint never does.
    expect(planSweep({ ...base, recoverable: false, container: container(1, 0), members: [owner.member, editor.member] })).toEqual({ kind: "unrecoverable" });
    expect(planSweep({ ...base, recoverable: false, container: container(3, 2), members: [owner.member, editor.member], envelopes: [] }).kind).toBe("mint");
    expect(planSweep({ ...base, container: container(1, 0), members: [owner.member, editor.member] })).toEqual({ kind: "mint", recipients: [owner.member, editor.member] });
  });

  it("never acts for a non-steward or a steward without an identity", async () => {
    const base = { container: container(1, 0), envelopes: [], ring: new Map(), recoverable: true };
    expect(planSweep({ ...base, me: editor.member.userId, members: [owner.member, editor.member] }).kind).toBe("idle");
    expect(planSweep({ ...base, me: owner.member.userId, members: [{ ...owner.member, identity: undefined }, editor.member] }).kind).toBe("idle");
  });

  it("re-mints after a removal emptied the current generation, skipping members without identities", async () => {
    const k2 = newContainerKey();
    const envelopes = [await seal(owner.member, 2, k2, owner.held), await seal(editor.member, 2, k2, owner.held)];
    const sso: MemberKey = { userId: `usr_${"d".repeat(26)}`, username: "sso-user", role: "editor" };
    expect(planSweep({ container: container(3, 2), recoverable: true, me: owner.member.userId, members: [owner.member, editor.member, sso], envelopes, ring: new Map([[2, k2]]) }))
      .toEqual({ kind: "mint", recipients: [owner.member, editor.member] });
  });

  it("re-mints, never wraps, after a self-service reset retired the generation", async () => {
    // The editor reset: the server deleted the old identity's envelopes and advanced 2 -> 3.
    const k2 = newContainerKey();
    const reset: MemberKey = { ...editor.member, identity: person("editor", "f").member.identity };
    const envelopes = [await seal(owner.member, 2, k2, owner.held)];
    const plan = planSweep({ container: container(3, 2), recoverable: true, me: owner.member.userId, members: [owner.member, reset], envelopes, ring: new Map([[2, k2]]) });
    expect(plan).toEqual({ kind: "mint", recipients: [owner.member, reset] });
    // Without the advance the same state would wrap the old key for the new identity.
    expect(planSweep({ container: container(2, 2), recoverable: true, me: owner.member.userId, members: [owner.member, reset], envelopes, ring: new Map([[2, k2]]) }).kind).toBe("wrap");
  });

  it("wraps every held generation for a member missing it, and nothing it does not hold", async () => {
    const newcomer = person("newcomer", "e");
    const [k2, k4] = [newContainerKey(), newContainerKey()];
    const envelopes = [await seal(owner.member, 2, k2, owner.held), await seal(editor.member, 2, k2, owner.held), await seal(owner.member, 4, k4, owner.held), await seal(editor.member, 4, k4, owner.held)];
    // Generation 3 was emptied by a removal and never held; generation 1 predates sharing.
    const plan = planSweep({ container: container(4, 2), recoverable: true, me: owner.member.userId, members: [owner.member, editor.member, newcomer.member], envelopes, ring: new Map([[2, k2], [4, k4]]) });
    expect(plan).toEqual({ kind: "wrap", grants: [{ member: newcomer.member, generation: 2 }, { member: newcomer.member, generation: 4 }] });
    expect(planSweep({ container: container(4, 2), recoverable: true, me: owner.member.userId, members: [owner.member, editor.member], envelopes, ring: new Map([[2, k2], [4, k4]]) }).kind).toBe("idle");
  });
});

describe("main.tsx key wiring", () => {
  const main = import.meta.glob<string>("./main.tsx", { query: "?raw", import: "default", eager: true })["./main.tsx"];

  it("never hands content crypto the login secret", async () => {
    expect(main).not.toMatch(/(?:en|de)crypt\w*\(\s*(?:auth\.)?authSecret\b/);
    // The removed login-key path; `legacy` alone is now a page's v1-child pins, never a key.
    expect(main).not.toMatch(/(?:en|de)crypt\w*\(\s*legacy\b|\blegacy(?:Key|Read|Row)|markLegacy/);
  });

  it("never seals with anything but a write key or the waiting key", async () => {
    const sources = import.meta.glob<string>(["./drain.ts", "./outbound.ts", "./keyService.ts", "./keyring.ts"], { query: "?raw", import: "default", eager: true });
    for (const [file, source] of Object.entries({ "./main.tsx": main, ...sources }))
      expect(source, file).not.toMatch(/(?:encrypt|seal)\w*\(\s*(?:legacy|login|from)\b/i);
    expect(writeKey).toHaveLength(3); // (container, ring, floor): nothing to fall back to
    const localKeyFor = main.slice(main.indexOf("  const localKeyFor"), main.indexOf("\n", main.indexOf("  const localKeyFor")));
    expect(localKeyFor).toContain("waitingRef.current");
  });

  it("uses ownCopyKeysFor only for entries this browser sealed itself", async () => {
    const own = [...main.matchAll(/ownCopyKeysFor\([^,]+, ([\w.!]+)\)/g)].map((match) => match[1]);
    expect(main.match(/ownCopyKeysFor\(/g)).toHaveLength(own.length);
    expect(own).toHaveLength(6); // actual legacy cache comparison, selected/fallback cache, another tab's draft, unsent edits, a section change queued here
    expect(new Set(own)).toEqual(new Set(["cached!.keyGeneration", "cached.keyGeneration", "item.keyGeneration"]));
    // The cache holds only ciphertext this browser just sealed from its own edit, never a server read.
    const writes = main.match(/putNote\(auth\.user\.id,[^\n]+/g)!;
    expect(writes).toHaveLength(1); // persistDraft; live page/structure saves use atomic putDraft
    for (const write of writes) expect(write).toMatch(/payload: encrypted|\.\.\.item, unsent: true/);
    expect(main).toContain("prepared = await prepareDraft({owner:auth.user.id, containerID:selected.id, note, write});");
    const drafts = import.meta.glob<string>("./drafts.ts", { query: "?raw", import: "default", eager: true })["./drafts.ts"];
    expect(drafts).toContain("await encryptNote(write.key, containerID, id, content)");
  });
});

describe("sharing-state rollback", () => {
  const k3 = newContainerKey();
  const ring = new Map([[3, k3]]);
  const seen = provenFloor({ mark: 3 });

  it("proves only what an accepted key shows: a key exists, and its generation is at least the mark", async () => {
    expect(seen).toEqual({ shared: 1, generation: 3 });
    expect(provenFloor({ mark: 0 })).toEqual({});
    // A retired generation holds without a key of our own, and claims nothing else.
    expect(provenFloor({ mark: 0, retired: 2 })).toEqual({ retired: 2 });
  });

  it("writes and hands out nothing at a retired generation, and a steward's sweep makes the next key", async () => {
    const retired = provenFloor({ mark: 3, retired: 3 }), at = { id: cnt, keyGeneration: 3, sharedGeneration: 2 };
    expect(writeKey(at, ring, seen)?.generation).toBe(3);
    expect(writeKey(at, ring, retired)).toBeUndefined();
    expect(keysAllowed(at, retired)).toBe(false);
    expect(readKeys(at, ring, 3, retired)).toEqual([k3]);
    const me = person("owner", "b", "owner"), envelopes = [await seal(me.member, 3, k3, me.held)];
    const base = { container: at, recoverable: true, me: me.member.userId, members: [me.member], envelopes, ring };
    expect(planSweep(base).kind).toBe("idle");
    expect(planSweep({ ...base, retired: 3 })).toEqual({ kind: "mint", recipients: [me.member] });
    expect(planSweep({ ...base, retired: 2 }).kind).toBe("idle");
  });

  it("refuses every write when the server reports a notebook with an accepted key as unkeyed; its key still reads", async () => {
    const unkeyed = { id: cnt, keyGeneration: 3, sharedGeneration: 0 };
    expect(guardContainer(unkeyed, seen).rollback).toBe(true);
    expect(writeKey(unkeyed, ring, seen)).toBeUndefined();
    expect(readKeys(unkeyed, ring, 3, seen)).toEqual([k3]);
    expect(readKeys(unkeyed, ring, 1, seen)).toEqual([]);
  });

  it("refuses a lowered key generation, so nothing is sealed under an older key", async () => {
    const lowered = { id: cnt, keyGeneration: 2, sharedGeneration: 2 };
    const withOld = new Map([[2, newContainerKey()], [3, k3]]);
    expect(guardContainer(lowered, seen).rollback).toBe(true);
    expect(writeKey(lowered, withOld, seen)).toBeUndefined();
    expect(writeKey({ id: cnt, keyGeneration: 3, sharedGeneration: 2 }, withOld, seen)).toEqual({ key: k3, generation: 3 });
  });
});

describe("nothing is sealed before the first key, and kind never decides keys", () => {
  const k2 = newContainerKey();
  const seen = { shared: 2, generation: 2 };

  it("gives an unkeyed notebook no write key and no read key", async () => {
    const fresh = { id: cnt, kind: "workbook", keyGeneration: 1, sharedGeneration: 0 };
    expect(writeKey(fresh, new Map([[1, k2]]), {})).toBeUndefined();
    expect(readKeys(fresh, new Map([[1, k2]]), 1, {})).toEqual([]);
  });

  it("keeps the keys of a keyed notebook the server calls personal; only a lower report pauses it", async () => {
    const personal = { id: cnt, kind: "workbook", keyGeneration: 2, sharedGeneration: 2 };
    expect(keysAllowed(personal, seen)).toBe(true);
    expect(writeKey(personal, new Map([[2, k2]]), seen)).toEqual({ key: k2, generation: 2 });
    expect(keysAllowed({ ...personal, sharedGeneration: 0 }, seen)).toBe(false);
    expect(writeKey({ ...personal, sharedGeneration: 0 }, new Map([[2, k2]]), seen)).toBeUndefined();
  });
});

describe("waiting edits (N3)", () => {
  it("seal with a key derived from the identity alone, not from the password", async () => {
    const identity = generateIdentity();
    expect(waitingKey(identity)).toEqual(waitingKey({ privateKey: identity.privateKey.slice() }));
    expect(waitingKey(identity)).toHaveLength(32);
    expect(waitingKey(identity)).not.toEqual(waitingKey(generateIdentity()));
    expect(waitingKey(identity)).not.toEqual(identity.privateKey);
  });

  it("open with the waiting key only, for generation 0 only", async () => {
    const waiting = waitingKey(generateIdentity());
    const k1 = asContentKey(new Uint8Array(32).fill(1));
    const shared = { sharedGeneration: 2 };
    expect(ownCopyKeys(shared, new Map([[0, k1]]), WAITING_GENERATION, { shared: 2 }, waiting)).toEqual([waiting]);
    expect(ownCopyKeys(shared, new Map(), 1, { shared: 2 }, waiting)).toEqual([]);
    expect(ownCopyKeys(shared, new Map(), WAITING_GENERATION, { shared: 2 })).toEqual([]);
  });
});

describe("memberKeyStatus", () => {
  const owner = person("owner", "b", "owner"), editor = person("editor", "c"), newcomer = person("newcomer", "d");
  const bare: MemberKey = { userId: `usr_${"e".repeat(26)}`, username: "sso", role: "viewer" };
  const row = (member: MemberKey, generation: number): Envelope => ({ deviceId: member.identity!.deviceId, keyGeneration: generation, alg: "x", envelope: "" });

  it("reports has key, waiting and no identity against the current generation only", async () => {
    const status = memberKeyStatus({ id: cnt, keyGeneration: 3, sharedGeneration: 2 }, [owner.member, editor.member, newcomer.member, bare], [row(owner.member, 3), row(editor.member, 3), row(newcomer.member, 2)]);
    expect(status).toEqual({ [owner.member.userId]: "has-key", [editor.member.userId]: "has-key", [newcomer.member.userId]: "waiting", [bare.userId]: "no-identity" });
  });

  it("in a never-shared notebook, names only members without an identity", async () => {
    expect(memberKeyStatus({ id: cnt, keyGeneration: 1, sharedGeneration: 0 }, [owner.member, bare], [])).toEqual({ [bare.userId]: "no-identity" });
  });
});

describe("key floors", () => {
  it("a floor carries only generations: a stored closure from an older build is dropped", async () => {
    const merged = mergeFloor({ shared: 2, generation: 3, closed: 2 } as KeyFloor, { shared: 2, generation: 4 });
    expect(merged).toEqual({ shared: 2, generation: 4 });
  });

  it("drops a stale field on either side: a merge holds only shared and generation", async () => {
    const stale = { shared: 3, generation: 5, closed: 2, reopened: true } as KeyFloor;
    for (const merged of [mergeFloor({ shared: 2, generation: 4 }, stale), mergeFloor(stale, stale), mergeFloor(undefined, stale)])
      expect(Object.keys(merged).sort()).toEqual(["generation", "shared"]);
    expect(mergeFloor({ shared: 2, generation: 4 }, stale)).toEqual({ shared: 3, generation: 5 });
  });
});

describe("key decisions read no server claim about kind", () => {
  const sources = import.meta.glob<string>(["./keyring.ts", "./keyService.ts", "./drain.ts", "./outbound.ts", "./floors.ts", "./observe.ts", "./recovery.ts", "./identity.ts"], { query: "?raw", import: "default", eager: true });
  const code = (source: string) => source.replace(/\/\*[^]*?\*\//g, "").replace(/\/\/.*$/gm, "");

  it("no key module compares kind or reads teamId", async () => {
    for (const [file, source] of Object.entries(sources)) {
      // Property reads only: ReportedContainer still declares teamId as a layout field.
      expect(code(source), file).not.toMatch(/\.teamId\b|\.kind\s*[!=]==?\s*["'](?:team|workbook|project|personal)["']/);
    }
  });

  it("main.tsx gives every notebook a key pass and decides keys without kind", async () => {
    const main = import.meta.glob<string>("./main.tsx", { query: "?raw", import: "default", eager: true })["./main.tsx"];
    expect(main).not.toMatch(/needsKeyPass/);
    for (const start of ["  const writeKeyFor", "  const readKeysFor", "  const ownCopyKeysFor", "  const localKeyFor", "  async function syncKeys(", "  async function sendable("]) {
      const from = main.indexOf(start);
      expect(from, start).toBeGreaterThan(-1);
      const rest = main.slice(from + start.length);
      // plan.kind and similar discriminants are fine; a container's kind or teamId is not.
      expect(code(start + rest.slice(0, rest.search(/\n {2}(?:async function|function|const) /))), start).not.toMatch(/\.teamId\b|\.kind\s*[!=]==?\s*["'](?:team|workbook|project|personal)["']/);
    }
  });
});

describe("what a waiting browser looks at", () => {
  const row = (deviceId: string, keyGeneration: number, envelope: string) => ({ deviceId, keyGeneration, alg: "a", envelope });

  it("sees a change only in this browser's own envelopes, in any order", () => {
    const mine = [row("me", 2, "x"), row("me", 1, "y")];
    const before = ownEnvelopes([...mine, row("other", 2, "z")], "me");
    expect(ownEnvelopes([row("other", 3, "new"), ...[...mine].reverse()], "me")).toBe(before);
    expect(ownEnvelopes([...mine, row("me", 3, "new")], "me")).not.toBe(before);
    expect(ownEnvelopes([mine[0], row("me", 1, "replaced")], "me")).not.toBe(before);
    expect(ownEnvelopes([row("other", 2, "z")], "me")).toBe("");
  });

  it("calls a key missing only for a generation this notebook has had; any other row is damaged", () => {
    const container = { sharedGeneration: 2, keyGeneration: 4 };
    const ring = new Map([[3, newContainerKey()]]) as Keyring;
    const missing = (generation: number | undefined, floor = {}) => keyMissing(container, ring, generation, floor);
    expect([2, 4].map((generation) => missing(generation))).toEqual([true, true]);
    expect([3, 1, 0, 5, 2.5, undefined].map((generation) => missing(generation))).toEqual([false, false, false, false, false, false]);
    expect(missing(2, { shared: 3 })).toBe(false);
    expect(keyMissing({ sharedGeneration: 0, keyGeneration: 1 }, new Map() as Keyring, 0, {})).toBe(false);
  });
});
