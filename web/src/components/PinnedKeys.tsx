import { useEffect, useMemo, useState } from "react";
import { userIdentity } from "../api";
import type { PublicIdentity } from "../identity";
import { loadGate } from "../loadGate";
import { base64 } from "../crypto";
import { confirmFingerprintChange, displayName, fingerprint, pinnedFingerprint, pinRows, retrustMessage, retrustTarget, safetyNumber, sameKey, type PinRow } from "../pins";
import { getIdentityKey, getPins, getVerified, storeConfirmedPin } from "../storage";

/** safety: with this browser's own key, when it holds one; verified: the user confirmed exactly the pinned key. */
type Shown = PinRow & { pinnedPrint: string; currentPrint?: string; safety?: string; verified: boolean };
const UNREADABLE = "unreadable key";
const print = (key: string) => fingerprint(key).catch(() => UNREADABLE);

/**
 * Colleagues this browser pinned, with fingerprints computed here from the keys. A changed key is
 * re-trusted only after the user confirms the exact key shown, through confirmFingerprintChange and
 * storeConfirmedPin: the same path as the wrap prompt (spec §6). Pins are never deleted here.
 * Each pin shows the shared safety number and whether the user verified it; marking one verified
 * takes the same path, for the pinned key and only while the server still shows that key.
 * names come from this session's key passes and are shown only through displayName.
 */
export function PinnedKeys({ username, userID, names }: { username: string; userID: string; names: Record<string, string> }) {
  const [rows, setRows] = useState<Shown[] | undefined>(undefined);
  const [problem, setProblem] = useState("");
  // Empty when no key pass has named this user yet: displayName then shows "(no name)" and the ID.
  const nameOf = (row: Shown) => names[row.userId] ?? "";
  // The newest load wins: a slower earlier one, or one for the previous account, writes nothing.
  const loads = useMemo(loadGate, []);
  async function load() {
    const { superseded } = loads.begin();
    try {
      const [pins, verified, own] = await Promise.all([getPins(username, userID), getVerified(username, userID), getIdentityKey(username, userID)]);
      // ponytail: one identity request per pin. Upgrade: a batch identity route.
      const seen: Record<string, PublicIdentity | undefined> = Object.fromEntries(await Promise.all(Object.keys(pins).map(async (id) => [id, await userIdentity(id).catch(() => undefined)] as const)));
      const current = Object.fromEntries(Object.entries(seen).map(([id, identity]) => [id, identity?.publicKey]));
      const shown = await Promise.all(pinRows(pins, current).map(async (row) => ({
        ...row,
        pinnedPrint: await pinnedFingerprint(row.pinned).catch(() => UNREADABLE),
        currentPrint: row.current === undefined ? undefined : await print(row.current),
        safety: own ? await safetyNumber(base64(own.publicKey), row.pinned).catch(() => undefined) : undefined,
        verified: verified[row.userId] !== undefined && sameKey(verified[row.userId], row.pinned),
      })));
      if (!superseded()) setRows(shown);
    } catch {
      if (!superseded()) setProblem("This browser could not read the colleague keys it saved.");
    }
  }
  useEffect(() => { void load(); }, [username, userID]);
  /** Pins key (the server's current one, or the pinned one to verify) as verified once the user confirms message. */
  async function accept(row: Shown, key: string, message: string) {
    // Fresh read for this user ID; it must be the key whose fingerprint is on screen.
    const target = retrustTarget(row.userId, key, await userIdentity(row.userId).catch(() => undefined));
    if (!target) {
      setProblem("That colleague's key changed again or could not be read. Check the fingerprint shown now.");
      await load();
      return;
    }
    if (!confirm(message)) return;
    try {
      const confirmation = confirmFingerprintChange(await getPins(username, userID), target);
      // Only while the stored pin is still the "Was" key shown.
      if (!(await storeConfirmedPin(username, userID, confirmation, row.pinned))) throw new Error("not stored");
    } catch {
      setProblem("The key was not saved: the saved key changed meanwhile, or this browser cannot store it. Check the keys shown now.");
      await load();
      return;
    }
    setProblem("");
    await load();
  }
  function trust(row: Shown) {
    if (row.current === undefined || row.currentPrint === undefined || row.currentPrint === UNREADABLE) return;
    void accept(row, row.current, retrustMessage({ userId: row.userId, name: nameOf(row), newPrint: row.currentPrint, oldPrint: row.pinnedPrint }));
  }
  function verify(row: Shown) {
    const who = displayName(nameOf(row), row.userId);
    void accept(row, row.pinned, `Mark ${who} as verified?\n\nSafety number: ${row.safety}\n\nOnly if ${who} read you exactly this number, in person or on a call you trust. Their Settings → Colleague keys shows it for you.`);
  }
  return (
    <section id="colleague-keys" className="config-card">
      <h2>Colleague keys</h2>
      <p className="config-muted">Keys this browser trusts when sharing team notebooks. Fingerprints are computed here, not taken from the server.</p>
      {problem && <p className="config-muted" role="alert">{problem}</p>}
      {rows?.length === 0 && <p className="config-muted">No colleague keys yet. A key is saved the first time you share a team notebook with someone.</p>}
      {rows?.map((row) => (
        <div className="pin-row" key={row.userId}>
          <strong>{displayName(nameOf(row), row.userId)}</strong>
          <code>{row.pinnedPrint}</code>
          {row.verified ? <span>Verified</span> : <span className="config-muted">Not verified</span>}
          {row.safety && <span className="config-muted">Safety number: <code data-testid="safety-number">{row.safety}</code></span>}
          {row.state === "same" && !row.verified && row.safety && <button type="button" className="secondary" onClick={() => verify(row)}>Mark as verified</button>}
          {row.state === "same" && <span className="config-muted">matches the server</span>}
          {row.state === "unseen" && <span className="config-muted">not visible now (no shared notebook, or no key yet)</span>}
          {row.state === "changed" && (
            <>
              <span className="config-muted">changed to <code>{row.currentPrint}</code></span>
              {row.currentPrint !== UNREADABLE && <button type="button" className="secondary" onClick={() => trust(row)}>Trust new key</button>}
            </>
          )}
        </div>
      ))}
    </section>
  );
}
