/** The page that started this is gone (signed out, or its workspace was closed): nothing more is asked, kept or sent for it. */
export class PageGoneError extends Error {
  constructor() {
    super("This page is closed.");
    this.name = "PageGoneError";
  }
}

/** target, whose functions refuse once gone() is true, also where it became so while they ran. What was already on its way isn't taken back. */
export function whileThere<T extends { [name in keyof T]: (...args: never[]) => Promise<unknown> }>(target: T, gone: () => boolean): T {
  return Object.fromEntries(Object.entries(target).map(([name, run]) => [name, async (...args: never[]) => {
    const stay = () => { if (gone()) throw new PageGoneError(); };
    stay();
    try {
      return await (run as (...args: never[]) => Promise<unknown>)(...args);
    } finally {
      stay();
    }
  }])) as T;
}
