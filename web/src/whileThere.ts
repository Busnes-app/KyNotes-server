/** The page that started this is gone (signed out, or its workspace was closed): nothing more is asked, kept or sent for it. */
export class PageGoneError extends Error {
  constructor() {
    super("This page is closed.");
    this.name = "PageGoneError";
  }
}

/** target, whose functions refuse once gone() is true. What was already on its way isn't taken back. */
export function whileThere<T extends { [name in keyof T]: (...args: never[]) => Promise<unknown> }>(target: T, gone: () => boolean): T {
  return Object.fromEntries(Object.entries(target).map(([name, run]) => [name, async (...args: never[]) => {
    if (gone()) throw new PageGoneError();
    return (run as (...args: never[]) => Promise<unknown>)(...args);
  }])) as T;
}
