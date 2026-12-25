/** Something an export leaves out: what it is, in words the person knows it by where there are any, and why. */
export type Missing = { what: string; id?: string; reason: string };

export const NO_KEY = "this browser does not have the key it was encrypted with";

/** reason: why an item is not in the export; itemName: its name, where that much could be read. */
export class ExportError extends Error {
  constructor(readonly reason: string, readonly itemName?: string) {
    super(reason);
    this.name = "ExportError";
  }
}

/** Why reading one item failed. A server's answer and a lost connection say so; what is left did not open. */
export function exportReason(error: unknown): string {
  if (error instanceof ExportError) return error.reason;
  const { name, status } = (error ?? {}) as { name?: unknown; status?: unknown };
  if (name === "APIRequestError" && typeof status === "number") return `the server did not give it out (${status})`;
  if (error instanceof TypeError || name === "AbortError" || name === "TimeoutError") return "it could not be loaded; check the connection and export again";
  return "it could not be decrypted";
}
