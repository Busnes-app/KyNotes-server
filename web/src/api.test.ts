import { afterEach, describe, expect, it, vi } from "vitest";
import { acceptInvitation, APIRequestError, cancelLinkRequest, cancelReadRetries, containers, request, claimLinkRequest, collectLinkRequest, createAdminTeam, createComment, createContainer, createLinkRequest, finalizeUpload, inviteMember, KEY_SCHEME, members, putDeviceOnlyIdentity, putEnvelopes, readObject, revealLinkRequest, saveObject, serverGeneration, updateContainer } from "./api";

const obj = `obj_${"a".repeat(26)}`;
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
    await inviteMember(cnt, usr, "editor");
    await inviteMember(cnt, usr, "editor", [envelope]);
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
    await saveObject(obj, new Uint8Array([1]), 0, 2, "stable-save-key");
    await updateContainer(cnt, "AA==", 0, 2);
    await createComment(obj, "AA==", 2);
    await finalizeUpload("upl_x", "AA==", 2);
    await putEnvelopes(cnt, []);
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
    await createComment(obj, "AA==", 2, ["usr_bob"]);
    expect(sent[0].body).toEqual({ bodyCiphertext: "AA==", keyGeneration: 2, mentions: ["usr_bob"] });
  });
});

describe("busy read retry", () => {
  const busy = () => new Response(JSON.stringify({ error: { code: "temporarily_unavailable", message: "service busy; retry shortly" } }), { status: 503, headers: { "Retry-After": "1", "Content-Type": "application/json" } });
  const ok = () => new Response(JSON.stringify([{ id: "ctr_1" }]), { status: 200, headers: { "Content-Type": "application/json" } });
  const stub = (...responses: (() => Response)[]) => {
    const fetcher = vi.fn(async () => (responses.length > 1 ? responses.shift()! : responses[0])());
    vi.stubGlobal("fetch", fetcher);
    return fetcher;
  };
  afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

  it("retries a busy read after Retry-After and returns the answer", async () => {
    vi.useFakeTimers();
    const fetcher = stub(busy, ok);
    const result = containers();
    await vi.advanceTimersByTimeAsync(1500);
    await expect(result).resolves.toEqual([{ id: "ctr_1" }]);
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("waits at least Retry-After, jittered by up to half again", async () => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(0.999);
    const fetcher = stub(busy, ok);
    const result = containers();
    await vi.advanceTimersByTimeAsync(1400);
    expect(fetcher).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(100);
    await expect(result).resolves.toEqual([{ id: "ctr_1" }]);
    vi.restoreAllMocks();
  });

  it("gives up after two retries with the busy error", async () => {
    vi.useFakeTimers();
    const fetcher = stub(busy);
    const result = containers();
    const settled = expect(result).rejects.toMatchObject({ status: 503, code: "temporarily_unavailable" });
    await vi.advanceTimersByTimeAsync(10_000);
    await settled;
    expect(fetcher).toHaveBeenCalledTimes(3);
  });

  it("never retries a write", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("document", { cookie: "" });
    const fetcher = stub(busy, ok);
    const result = createContainer();
    const settled = expect(result).rejects.toMatchObject({ status: 503 });
    await vi.advanceTimersByTimeAsync(10_000);
    await settled;
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("does not retry other errors or a 503 without Retry-After", async () => {
    vi.useFakeTimers();
    const unready = () => new Response(JSON.stringify({ error: { code: "temporarily_unavailable" } }), { status: 503 });
    const sso = () => new Response(JSON.stringify({ error: { code: "sso_disabled" } }), { status: 503, headers: { "Retry-After": "1" } });
    for (const refusal of [unready, sso]) {
      const fetcher = stub(refusal, ok);
      const settled = expect(containers()).rejects.toMatchObject({ status: 503 });
      await vi.advanceTimersByTimeAsync(10_000);
      await settled;
      expect(fetcher).toHaveBeenCalledTimes(1);
    }
  });

  it("stops waiting on sign-out", async () => {
    vi.useFakeTimers();
    const fetcher = stub(busy, ok);
    const result = containers();
    const settled = expect(result).rejects.toMatchObject({ status: 503 });
    await vi.advanceTimersByTimeAsync(10);
    cancelReadRetries();
    await settled;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(fetcher).toHaveBeenCalledTimes(1);
    const next = stub(busy, ok);
    const later = containers();
    await vi.advanceTimersByTimeAsync(1500);
    await expect(later).resolves.toEqual([{ id: "ctr_1" }]);
    expect(next).toHaveBeenCalledTimes(2);
  });

  it("stops waiting when the person navigates Back or leaves the page", async () => {
    vi.useFakeTimers();
    for (const event of ["popstate", "pagehide"]) {
      const page = new EventTarget();
      vi.stubGlobal("window", page);
      vi.resetModules();
      const fresh = await import("./api");
      const fetcher = stub(busy, ok);
      const settled = expect(fresh.containers()).rejects.toMatchObject({ status: 503 });
      await vi.advanceTimersByTimeAsync(10);
      page.dispatchEvent(new Event(event));
      await settled;
      await vi.advanceTimersByTimeAsync(10_000);
      expect(fetcher).toHaveBeenCalledTimes(1);
    }
  });

  it("aborts the retry fetch itself on sign-out or an account change", async () => {
    vi.useFakeTimers();
    let retrySignal: AbortSignal | undefined;
    const fetcher = vi.fn(async (_path: string, init?: RequestInit) => {
      if (fetcher.mock.calls.length === 1) return busy();
      retrySignal = init?.signal ?? undefined;
      return new Promise<Response>((_resolve, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal!.reason)));
    });
    vi.stubGlobal("fetch", fetcher);
    const settled = expect(containers()).rejects.toMatchObject({ name: "AbortError" });
    await vi.advanceTimersByTimeAsync(1500);
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(retrySignal?.aborted).toBe(false);
    cancelReadRetries();
    await settled;
    expect(retrySignal?.aborted).toBe(true);
  });

  it("drops a retried answer that arrives after the account changed", async () => {
    vi.useFakeTimers();
    let answer: (response: Response) => void = () => {};
    const fetcher = vi.fn(async () => fetcher.mock.calls.length === 1 ? busy() : new Promise<Response>((resolve) => { answer = resolve; }));
    vi.stubGlobal("fetch", fetcher);
    const settled = expect(containers()).rejects.toMatchObject({ name: "AbortError" });
    await vi.advanceTimersByTimeAsync(1500);
    cancelReadRetries();
    answer(ok()); // a fetch that ignores the abort still must not hand back the old account's data
    await settled;
  });

  it("stops waiting when the caller aborts", async () => {
    vi.useFakeTimers();
    const fetcher = stub(busy, ok);
    const abort = new AbortController();
    const result = request("/api/v1/containers", { signal: abort.signal });
    const settled = expect(result).rejects.toMatchObject({ status: 503 });
    await vi.advanceTimersByTimeAsync(10);
    abort.abort();
    await settled;
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
});
