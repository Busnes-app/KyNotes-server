import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { acceptInvitation, APIRequestError, endServerSession, fetchShareCiphertext, HEADER_SESSION_MARK, leavePageSession, login, openSession, pageSessionHardExpiry, sessionWasEnded, pageSessionMark, pageSessionStands, putKeyringIdentity, session, cancelLinkRequest, claimLinkRequest, collectLinkRequest, createAdminTeam, createComment, createContainer, createLinkRequest, finalizeUpload, inviteMember, KEY_SCHEME, members, putDeviceOnlyIdentity, putEnvelopes, readObject, revealLinkRequest, saveObject, serverGeneration, updateContainer } from "./api";

const obj = `obj_${"a".repeat(26)}`;
const allow = async () => {};
const serve = (headers: Record<string, string>) => vi.stubGlobal("fetch", vi.fn(async () => new Response(new Uint8Array([1]), { headers })));

describe("readObject key generation", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("reads the generation the server sent", async () => {
    serve({ "X-Kynotes-Version": "3", "X-Kynotes-Key-Generation": "4" });
    expect((await readObject(obj)).keyGeneration).toBe(4);
  });

  it("reads when the server saved the version, and none from a server that does not say", async () => {
    serve({ "X-Kynotes-Saved-At": "2026-10-30T14:05:00Z" });
    expect((await readObject(obj)).savedAt).toBe("2026-10-30T14:05:00Z");
    serve({});
    expect((await readObject(obj)).savedAt).toBe("");
  });

  it("is undefined when the header is missing or malformed", async () => {
    for (const headers of [{} as Record<string, string>, { "X-Kynotes-Key-Generation": "" }, { "X-Kynotes-Key-Generation": "2x" }, { "X-Kynotes-Key-Generation": "-1" }, { "X-Kynotes-Key-Generation": "1.5" }, { "X-Kynotes-Key-Generation": "99999999999999999999" }]) {
      serve(headers);
      expect((await readObject(obj)).keyGeneration).toBeUndefined();
    }
  });

  it("says why the server refused it", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: { code: "not_found", message: "not found" } }), { status: 404 })));
    const refused = await readObject(obj).catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(APIRequestError);
    expect(refused).toMatchObject({ code: "not_found", status: 404, message: "Unable to read note (404)" });
  });
});

describe("fetchShareCiphertext", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("says why an organization's links are off, and the same of every other refusal", async () => {
    const answers = (status: number, code: string) => vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: { code, message: "the server's words" } }), { status })));
    answers(403, "public_links_off");
    await expect(fetchShareCiphertext("t")).rejects.toThrow("the server's words");
    answers(404, "not_found");
    await expect(fetchShareCiphertext("t")).rejects.toThrow("This encrypted link is invalid or expired.");
    vi.stubGlobal("fetch", vi.fn(async () => new Response("down", { status: 502 })));
    await expect(fetchShareCiphertext("t")).rejects.toThrow("This encrypted link is invalid or expired.");
  });
});

describe("serverGeneration", () => {
  it("passes non-negative safe integers and nothing else", () => {
    for (const value of [0, 1, 7, "0", "7"]) expect(serverGeneration(value)).toBe(Number(value));
    for (const value of [undefined, null, -1, 1.5, Number.NaN, "", "-1", "1.5", "0x1", true, {}, 2 ** 60]) expect(serverGeneration(value)).toBeUndefined();
  });
});

describe("inviteMember", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("sends envelopes only when it has some, so a keyless invitation needs no step-up", async () => {
    const sent: unknown[] = [];
    vi.stubGlobal("document", { cookie: "" });
    vi.stubGlobal("fetch", vi.fn(async (_path: string, init?: RequestInit) => {
      sent.push(JSON.parse(String(init?.body)));
      return Response.json({ id: "inv", token: "t", expiresAt: "e" });
    }));
    const cnt = `cnt_${"a".repeat(26)}`, usr = `usr_${"b".repeat(26)}`;
    const envelope = { containerId: cnt, deviceId: `dev_${"c".repeat(26)}`, keyGeneration: 2, alg: "x25519-hkdf-sha256-chacha20poly1305", envelope: "AA==" };
    await inviteMember(allow, cnt, usr, "editor");
    await inviteMember(allow, cnt, usr, "editor", [envelope]);
    expect(sent).toEqual([{ inviteeId: usr, role: "editor" }, { inviteeId: usr, role: "editor", envelopes: [envelope] }]);
  });
});

describe("members", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("reports approval only when the server says so, and keeps keyResetAt", async () => {
    vi.stubGlobal("document", { cookie: "" });
    vi.stubGlobal("fetch", vi.fn(async () => Response.json([{ userId: "usr_a", username: "a", role: "editor" }, { userId: "usr_b", username: "b", role: "editor", approved: true, keyResetAt: "2026-10-10T00:00:00Z" }, { userId: "usr_c", username: "c", role: "editor", approved: "true" }])));
    expect(await members(`cnt_${"a".repeat(26)}`)).toEqual([
      { userId: "usr_a", username: "a", role: "editor", approved: false },
      { userId: "usr_b", username: "b", role: "editor", approved: true, keyResetAt: "2026-10-10T00:00:00Z" },
      { userId: "usr_c", username: "c", role: "editor", approved: false },
    ]);
  });
});

describe("acceptInvitation", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("sends the token in the body only, never in the URL", async () => {
    const token = "T".repeat(43);
    const calls: Array<[string, RequestInit | undefined]> = [];
    vi.stubGlobal("document", { cookie: "" });
    vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => { calls.push([path, init]); return new Response(null, { status: 204 }); }));
    await acceptInvitation(`inv_${"a".repeat(26)}`, token);
    expect(calls).toHaveLength(1);
    expect(calls[0][0]).toBe(`/api/v1/invitations/inv_${"a".repeat(26)}/accept`);
    expect(calls[0][0]).not.toContain(token);
    expect(JSON.parse(String(calls[0][1]?.body))).toEqual({ token });
  });
});

describe("device-only identities and device links", () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it("sends device-only identities and link calls in the documented shapes", async () => {
    vi.stubGlobal("document", { cookie: "" });
    const fetches = vi.fn(async (_path: string, _init?: RequestInit) => new Response("{}", { status: 200 }));
    vi.stubGlobal("fetch", fetches);
    await putDeviceOnlyIdentity("cHVi");
    await createLinkRequest("Y29t");
    await claimLinkRequest(`lnk_${"a".repeat(26)}`, "YXBw");
    await revealLinkRequest(`lnk_${"a".repeat(26)}`, "bmV3");
    await collectLinkRequest(`lnk_${"a".repeat(26)}`);
    const bodies = fetches.mock.calls.map(([url, init]) => `${init?.method} ${url} ${init?.body}`);
    expect(bodies).toEqual([
      `PUT /api/v1/me/identity {"publicKey":"cHVi","wrapAlg":"none"}`,
      `POST /api/v1/me/link-requests {"commitment":"Y29t"}`,
      `POST /api/v1/me/link-requests/lnk_${"a".repeat(26)}/claim {"approverKey":"YXBw"}`,
      `POST /api/v1/me/link-requests/lnk_${"a".repeat(26)}/reveal {"newcomerKey":"bmV3"}`,
      `POST /api/v1/me/link-requests/lnk_${"a".repeat(26)}/collect undefined`,
    ]);
  });

  it("cancels a link request with CSRF, and with keepalive when the page is going away", async () => {
    vi.stubGlobal("document", { cookie: "csrf_token=t" });
    const fetches = vi.fn(async (_path: string, _init?: RequestInit) => new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetches);
    const id = `lnk_${"a".repeat(26)}`;
    await cancelLinkRequest(id);
    await cancelLinkRequest(id, true);
    for (const [path, init] of fetches.mock.calls) {
      expect(path).toBe(`/api/v1/me/link-requests/${id}`);
      expect(init?.method).toBe("DELETE");
      expect(new Headers(init?.headers).get("X-CSRF-Token")).toBe("t");
    }
    expect(fetches.mock.calls.map(([, init]) => init?.keepalive)).toEqual([false, true]);
  });

  it("knows the session the server says was ended, and no other 401", async () => {
    const mark = "a".repeat(32);
    for (const [status, error, ended] of [
      [401, { code: "unauthenticated", reason: "ended", sessionMark: mark }, mark],
      [401, { code: "unauthenticated" }, undefined],
      [401, { code: "unauthenticated", sessionMark: mark }, undefined],
      [401, { code: "unauthenticated", reason: "ended", sessionMark: 1 }, undefined],
      [503, { code: "unavailable", reason: "ended", sessionMark: mark }, undefined],
    ] as const) {
      vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error }), { status })));
      const refusal = await openSession().catch((refused: unknown) => refused);
      expect(refusal).toBeInstanceOf(APIRequestError);
      expect((refusal as APIRequestError).endedSession).toBe(ended);
    }
    vi.unstubAllGlobals();
  });

  it("asks as a starting page only where it acts on the answer", async () => {
    const mark = "a".repeat(32), own = { user: { id: "usr_a" }, sessionMark: "b".repeat(32) };
    const fetches = vi.fn(async (_path: string, _init?: RequestInit) => new Response(JSON.stringify(own), { status: 200 }));
    vi.stubGlobal("fetch", fetches);
    const starting = () => new Headers(fetches.mock.calls.at(-1)![1]?.headers).get("X-Kynotes-Start");
    await openSession();
    expect(starting()).toBe("1");
    await session();
    expect(starting()).toBeNull();
    fetches.mockImplementation(async () => new Response(JSON.stringify({ ...own, sessionMark: mark }), { status: 200 }));
    expect(await sessionWasEnded()).toBe("");
    expect(starting()).toBe("1");
    expect(pageSessionMark()).toBe(own.sessionMark); // a page that is done takes no other session
    for (const [status, error, ended] of [[401, { reason: "ended", sessionMark: mark }, mark], [401, {}, ""], [503, {}, ""]] as const) {
      fetches.mockImplementation(async () => new Response(JSON.stringify({ error }), { status }));
      expect(await sessionWasEnded()).toBe(ended);
    }
    fetches.mockRejectedValue(new TypeError("offline"));
    expect(await sessionWasEnded()).toBe("");
    vi.unstubAllGlobals();
  });

  it("keeps the open challenge of a step_up_pending refusal, so it can be cancelled", async () => {
    vi.stubGlobal("document", { cookie: "" });
    const challenge = `rea_${"a".repeat(26)}`;
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ error: { code: "step_up_pending", message: "finish", challenge } }), { status: 409 })));
    const refusal = await putDeviceOnlyIdentity("cHVi").catch((error: unknown) => error);
    expect(refusal).toBeInstanceOf(APIRequestError);
    expect(refusal).toMatchObject({ code: "step_up_pending", challenge, status: 409 });
  });
});

describe("writes and creation", () => {
  afterEach(() => { vi.unstubAllGlobals(); });
  const cnt = `cnt_${"a".repeat(26)}`, obj = `obj_${"a".repeat(26)}`;
  const capture = () => {
    const sent: Array<{ method: string; headers: Headers; body: unknown }> = [];
    vi.stubGlobal("document", { cookie: "" });
    vi.stubGlobal("fetch", vi.fn(async (_path: string, init?: RequestInit) => {
      sent.push({ method: String(init?.method ?? "GET"), headers: new Headers(init?.headers), body: typeof init?.body === "string" ? JSON.parse(init.body) : init?.body });
      return Response.json({ id: cnt, version: 1, metaVersion: 1, changeSeq: 1 });
    }));
    return sent;
  };

  it("every write carries the shared-v2 key scheme; reads carry none", async () => {
    const sent = capture();
    await saveObject(allow, obj, new Uint8Array([1]), 0, 2, "stable-save-key");
    await updateContainer(allow, cnt, "AA==", 0, 2);
    await createComment(allow, obj, "AA==", 2);
    await finalizeUpload(allow, "upl_x", "AA==", 2);
    await putEnvelopes(allow, cnt, []);
    await createContainer();
    await members(cnt).catch(() => undefined); // the stub's body is no member list; only the request matters here
    expect(KEY_SCHEME).toBe("shared-v2");
    for (const write of sent.filter((entry) => entry.method !== "GET")) expect(write.headers.get("X-Kynotes-Key-Scheme")).toBe("shared-v2");
    expect(sent.filter((entry) => entry.method !== "GET")).toHaveLength(6);
    expect(sent.find((entry) => entry.method === "GET")!.headers.has("X-Kynotes-Key-Scheme")).toBe(false);
  });

  it("creates a notebook without a name and an administrator's team for a named owner", async () => {
    const sent = capture();
    await createContainer("workbook", cnt);
    await createAdminTeam("usr_owner");
    expect(sent.map((entry) => entry.body)).toEqual([{ kind: "workbook", teamId: cnt }, { ownerUserId: "usr_owner" }]);
    expect(createContainer.length).toBe(0);
    expect(createAdminTeam.length).toBe(1);
  });

  it("sends a comment's mentioned user IDs", async () => {
    const sent = capture();
    await createComment(allow, obj, "AA==", 2, ["usr_bob"]);
    expect(sent[0].body).toEqual({ bodyCiphertext: "AA==", keyGeneration: 2, mentions: ["usr_bob"] });
  });
});

describe("endServerSession", () => {
  const markA = "0123456789abcdef0123456789abcdef";
  beforeEach(() => { vi.stubGlobal("document", { cookie: "csrf_token=t" }); });
  afterEach(() => { vi.unstubAllGlobals(); });
  const reply = (status: number, code?: string, body?: object) => new Response(status === 204 ? null : JSON.stringify(body ?? (code ? { error: { code, message: code } } : {})), { status, headers: { "Content-Type": "application/json" } });
  const answers = (...replies: Response[]) => {
    const fetch = vi.fn(async (path: string, _init?: RequestInit) => { const next = replies.shift(); if (!next) throw new Error(`unexpected ${path}`); return next; });
    vi.stubGlobal("fetch", fetch);
    return fetch;
  };
  const paths = (fetch: ReturnType<typeof answers>) => fetch.mock.calls.map((call) => call[0]);

  it("names the session it ends, and is done only when the server ended it", async () => {
    const fetch = answers(reply(204));
    await expect(endServerSession(markA)).resolves.toBe("done");
    expect(new Headers(fetch.mock.calls[0][1]?.headers).get(HEADER_SESSION_MARK)).toBe(markA);
  });

  it("counts a 401 as signed out only when the session read says so too", async () => {
    let fetch = answers(reply(401, "unauthenticated"), reply(401, "unauthenticated"));
    await expect(endServerSession(markA)).resolves.toBe("done");
    expect(paths(fetch)).toEqual(["/api/v1/auth/logout", "/api/v1/auth/session"]);
    fetch = answers(reply(401, "unauthenticated"), reply(200, undefined, { user: { id: "usr_a" }, sessionMark: markA }));
    await expect(endServerSession(markA)).rejects.toThrow("still works");
    answers(reply(401, "unauthenticated"), reply(200, undefined, { user: { id: "usr_a" } }));
    await expect(endServerSession(markA)).rejects.toThrow("still works");
    // The cookie now holds another sign-in (it replaced this one while the request was out): left alone.
    answers(reply(401, "unauthenticated"), reply(200, undefined, { user: { id: "usr_b" }, sessionMark: "fedcba9876543210fedcba9876543210" }));
    await expect(endServerSession(markA)).resolves.toBe("changed");
    // A page without a mark can't tell that session from its own, now named by a newer server: not ended, never "changed".
    // (its own read, before the sign-out, still found the session it opened)
    answers(reply(200, undefined, { user: { id: "usr_a" } }));
    await openSession();
    answers(reply(200, undefined, { user: { id: "usr_a" } }), reply(401, "unauthenticated"), reply(200, undefined, { user: { id: "usr_a" }, sessionMark: markA }));
    await expect(endServerSession("")).rejects.toThrow("still works");
    answers(reply(401, "unauthenticated"), reply(503, "unavailable"));
    await expect(endServerSession(markA)).rejects.toMatchObject({ status: 503 });
  });

  it("reads the session before signing out a page without a mark, and ends no other sign-in", async () => {
    const own = { user: { id: "usr_a" }, hardExpiresAt: "2026-12-23T00:00:00Z" };
    const opened = async () => { answers(reply(200, undefined, own)); await openSession(); leavePageSession(); };
    const [read, out] = ["/api/v1/auth/session", "/api/v1/auth/logout"];
    const markSent = (fetch: ReturnType<typeof answers>) => new Headers(fetch.mock.calls.at(-1)![1]?.headers).get(HEADER_SESSION_MARK);
    await opened();
    let fetch = answers(reply(200, undefined, own), reply(204));
    await expect(endServerSession("")).resolves.toBe("done");
    expect(paths(fetch)).toEqual([read, out]);
    // Another account signed in meanwhile: kept, whoever asks.
    for (const again of [false, true]) {
      fetch = answers(reply(200, undefined, { ...own, user: { id: "usr_b" }, sessionMark: markA }));
      await expect(endServerSession("", again)).resolves.toBe("changed");
      expect(paths(fetch)).toEqual([read]);
    }
    // This account's, but named now, or with another expiry: perhaps a later sign-in. Kept until the person's Try again.
    for (const [later, mark] of [[{ ...own, sessionMark: markA }, markA], [{ ...own, hardExpiresAt: "2026-12-23T00:00:01Z" }, null]] as const) {
      fetch = answers(reply(200, undefined, later));
      await expect(endServerSession("")).rejects.toThrow("can't tell");
      expect(paths(fetch)).toEqual([read]);
      fetch = answers(reply(200, undefined, later), reply(204));
      await expect(endServerSession("", true)).resolves.toBe("done");
      expect(markSent(fetch)).toBe(mark);
    }
    // No user, or no answer, can't tell either; a 401 is a sign-out.
    fetch = answers(reply(200));
    await expect(endServerSession("", true)).rejects.toThrow("can't tell");
    fetch = answers(reply(503, "unavailable"));
    await expect(endServerSession("")).rejects.toMatchObject({ status: 503 });
    fetch = answers(reply(401, "unauthenticated"));
    await expect(endServerSession("")).resolves.toBe("done");
    expect(paths(fetch)).toEqual([read]);
  });

  it("ends nothing when the browser now holds another sign-in", async () => {
    const fetch = answers(reply(409, "session_changed"));
    await expect(endServerSession(markA)).resolves.toBe("changed");
    expect(fetch).toHaveBeenCalledTimes(1);
    // Any other 409 is not that answer.
    answers(reply(409, "conflict"));
    await expect(endServerSession(markA)).rejects.toMatchObject({ status: 409 });
  });

  it("is not done while the session still works", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("offline"); }));
    await expect(endServerSession(markA)).rejects.toThrow("offline");
    answers(reply(503, "unavailable"));
    await expect(endServerSession(markA)).rejects.toMatchObject({ status: 503 });
    answers(reply(500, "internal"));
    await expect(endServerSession(markA)).rejects.toMatchObject({ status: 500 });
  });

  it("recovers a lost CSRF cookie with one session read and one retry, never skipping the check", async () => {
    let fetch = answers(reply(403, "csrf_failed"), reply(200), reply(204));
    await expect(endServerSession(markA)).resolves.toBe("done");
    expect(paths(fetch)).toEqual(["/api/v1/auth/logout", "/api/v1/auth/session", "/api/v1/auth/logout"]);
    // The retry still names the session the sign-out was for, whatever the read found.
    expect(new Headers(fetch.mock.calls[2][1]?.headers).get(HEADER_SESSION_MARK)).toBe(markA);
    fetch = answers(reply(403, "csrf_failed"), reply(200), reply(409, "session_changed"));
    await expect(endServerSession(markA)).resolves.toBe("changed");
    // The session read finds it signed out: done, nothing more to send.
    fetch = answers(reply(403, "csrf_failed"), reply(401, "unauthenticated"));
    await expect(endServerSession(markA)).resolves.toBe("done");
    expect(paths(fetch)).toEqual(["/api/v1/auth/logout", "/api/v1/auth/session"]);
    // Still refused after the retry: not done, and no third attempt.
    fetch = answers(reply(403, "csrf_failed"), reply(200), reply(403, "csrf_failed"));
    await expect(endServerSession(markA)).rejects.toMatchObject({ code: "csrf_failed" });
    expect(fetch).toHaveBeenCalledTimes(3);
    fetch = answers(reply(403, "csrf_failed"), reply(503, "unavailable"));
    await expect(endServerSession(markA)).rejects.toMatchObject({ status: 503 });
  });
});

describe("the session a page belongs to", () => {
  const markA = "0123456789abcdef0123456789abcdef";
  const markB = "fedcba9876543210fedcba9876543210";
  beforeEach(() => { vi.stubGlobal("document", { cookie: "csrf_token=t" }); });
  afterEach(() => { vi.unstubAllGlobals(); });
  const json = (status: number, body: object) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const sent: Array<{ path: string; method: string; mark: string | null }> = [];
  const serveAll = (answer: (path: string) => Response) => {
    sent.length = 0;
    vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
      sent.push({ path, method: init?.method ?? "GET", mark: new Headers(init?.headers).get(HEADER_SESSION_MARK) });
      return answer(path);
    }));
  };

  it("is named on every write, by the start-up check or a sign-in, and never moved by a later read", async () => {
    serveAll((path) => path === "/api/v1/auth/session" ? json(200, { user: { id: "usr_a" }, sessionMark: markA, hardExpiresAt: "2026-12-23T00:00:00Z" }) : path.endsWith("/members") ? json(200, []) : json(200, {}));
    await openSession();
    expect(pageSessionMark()).toBe(markA);
    expect(pageSessionHardExpiry()).toBe("2026-12-23T00:00:00Z");
    await createContainer();
    await members("cnt_1");
    expect(sent.slice(1).map((r) => [r.method, r.mark])).toEqual([["POST", markA], ["GET", null]]);
    // Another tab signed in meanwhile: a plain read must not move this page onto that session.
    serveAll(() => json(200, { user: { id: "usr_b" }, sessionMark: markB }));
    await session();
    expect(pageSessionMark()).toBe(markA);
    serveAll(() => json(200, { user: { id: "usr_b" }, sessionMark: markB, hardExpiresAt: "2026-12-23T01:00:00Z" }));
    await login("b", "secret");
    expect(pageSessionMark()).toBe(markB);
    // An older server gives no mark: no header, checked as before.
    serveAll(() => json(200, { user: { id: "usr_b" } }));
    await openSession();
    await createContainer();
    expect(sent.at(-1)).toMatchObject({ method: "POST", mark: null });
  });

  it("tells whether the browser's session is still the page's, and says so when it can't", async () => {
    const answers = (status: number, body: object) => serveAll(() => json(status, body));
    const a = { user: { id: "usr_a" } }, own = { ...a, sessionMark: markA };
    answers(200, own);
    await openSession();
    expect(await pageSessionStands()).toBe(true);
    for (const [status, body, stands] of [[200, { ...a, sessionMark: markB }, false], [200, { user: { id: "usr_b" } }, false], [200, a, undefined], [200, {}, undefined], [401, {}, undefined], [503, {}, undefined]] as const) {
      answers(status, body);
      expect(await pageSessionStands(), `${status} ${JSON.stringify(body)}`).toBe(stands);
    }
    answers(200, own);
    const asked = pageSessionStands();
    leavePageSession();
    expect(await asked).toBeUndefined();
    answers(200, a); // a page of an older server
    await openSession();
    expect(await pageSessionStands()).toBeUndefined();
    answers(200, own);
    expect(await pageSessionStands()).toBeUndefined();
  });

  it("reads the session before every write of a page without a mark, and reloads instead of writing under another sign-in", async () => {
    const reload = vi.fn();
    vi.stubGlobal("location", { reload });
    const sessionIs = (answer: object, status = 200) => serveAll((path) => path === "/api/v1/auth/session" ? json(status, answer) : json(200, {}));
    const opened = async () => { sessionIs({ user: { id: "usr_a" } }); await openSession(); sent.length = 0; }; // an older server
    const refused = { status: 409, code: "session_changed" };
    const body = { publicKey: "pk", wrapAlg: "a", wrappedPrivateKey: "w" };
    await opened();
    await createContainer(); // still this account, still no mark: written, checked as before
    expect(sent.map((r) => [r.path, r.mark])).toEqual([["/api/v1/auth/session", null], ["/api/v1/containers", null]]);
    // Another account signed in, or the session has a mark now: no write goes out, and the page reloads once.
    for (const [n, answer] of [{ user: { id: "usr_b" } }, { user: { id: "usr_b" }, sessionMark: markB }, { user: { id: "usr_a" }, sessionMark: markA }].entries())
      for (const write of [() => createContainer(), () => putKeyringIdentity(body)]) {
        await opened();
        reload.mockClear();
        sessionIs(answer);
        await expect(write(), `answer ${n}`).rejects.toMatchObject(refused);
        await expect(write()).rejects.toMatchObject(refused); // while the page is going
        expect(sent.map((r) => r.path)).toEqual(["/api/v1/auth/session"]);
        expect(reload).toHaveBeenCalledTimes(1);
        expect(pageSessionMark()).toBe("");
      }
    // An answer that can't tell writes nothing and leaves the page.
    reload.mockClear();
    for (const [answer, status, error] of [[{}, 200, refused], [{ error: { code: "unavailable" } }, 503, { status: 503 }]] as const) {
      await opened();
      sessionIs(answer, status);
      await expect(createContainer()).rejects.toMatchObject(error);
      expect(sent.map((r) => r.path)).toEqual(["/api/v1/auth/session"]);
    }
    // A page that is signing out checks its clean-up too, and never reloads: its sign-out goes on.
    await opened();
    leavePageSession();
    sessionIs({ user: { id: "usr_a" } });
    await createContainer();
    expect(sent.map((r) => r.path)).toEqual(["/api/v1/auth/session", "/api/v1/containers"]);
    sessionIs({ user: { id: "usr_b" }, sessionMark: markB });
    await expect(createContainer()).rejects.toMatchObject(refused);
    expect(sent.map((r) => r.path)).toEqual(["/api/v1/auth/session"]);
    // Nor is a sign-in, which opens another session on purpose.
    await opened();
    await login("b", "secret");
    expect(sent.map((r) => r.path)).toEqual(["/api/v1/auth/login"]);
    expect(reload).not.toHaveBeenCalled();
  });

  it("sends no write whose page signed out, or in, while its session check was out", async () => {
    for (const leave of [async () => leavePageSession(), async () => { await login("b", "secret"); }]) {
      serveAll(() => json(200, { user: { id: "usr_a" } }));
      await openSession();
      let answer!: () => void;
      const held = new Promise<void>((resolve) => { answer = resolve; });
      sent.length = 0;
      vi.stubGlobal("fetch", vi.fn(async (path: string, init?: RequestInit) => {
        sent.push({ path, method: init?.method ?? "GET", mark: null });
        if (path === "/api/v1/auth/session") await held;
        return json(200, { user: { id: "usr_a" } });
      }));
      const writes = [createContainer(), putKeyringIdentity({ publicKey: "pk", wrapAlg: "a", wrappedPrivateKey: "w" })];
      await leave();
      answer();
      for (const write of await Promise.allSettled(writes)) expect(write).toMatchObject({ status: "rejected", reason: { status: 409, code: "session_changed" } });
      expect(sent.filter((r) => r.path === "/api/v1/containers" || r.path === "/api/v1/me/identity")).toEqual([]);
    }
  });

  it("keeps an edit whose write the server refused as another sign-in's", async () => {
    serveAll(() => json(200, { user: { id: "usr_a" }, sessionMark: markA }));
    await openSession();
    serveAll(() => json(409, { error: { code: "session_changed", message: "this page belongs to another sign-in; nothing was changed" } }));
    await expect(createContainer()).rejects.toMatchObject({ status: 409, code: "session_changed" });
  });

  it("reads a first identity write's 409 as an existing identity only when it is not another sign-in's", async () => {
    serveAll(() => json(200, { user: { id: "usr_a" }, sessionMark: markA }));
    await openSession();
    const body = { publicKey: "pk", wrapAlg: "a", wrappedPrivateKey: "w" };
    serveAll(() => json(409, { error: { code: "already_exists" } }));
    await expect(putKeyringIdentity(body)).resolves.toBe("exists");
    expect(sent[0]).toMatchObject({ method: "PUT", mark: markA });
    serveAll(() => json(409, { error: { code: "session_changed" } }));
    await expect(putKeyringIdentity(body)).rejects.toMatchObject({ status: 409, code: "session_changed" });
  });
});
