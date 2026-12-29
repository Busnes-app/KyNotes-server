import { APIRequestError, type FoundPerson } from "./api";
import { names } from "./brand";
import { shortName, wholeAddress } from "./pins";

/** An account to invite; name is what the list showed, or "" when only the ID is known. */
export type Chosen = { userId: string; name: string };

const PAUSE = 300, LONGEST = 64; // characters the server takes: enough of a long address to find it
const isID = (typed: string) => /^usr_/i.test(typed);

export const element = <K extends keyof HTMLElementTagNameMap>(tag: K, text = "") => { const made = document.createElement(tag); made.textContent = text; return made; };

export const LOOKUP_FAILED = "Names can't be looked up right now. The person's user ID works too; their Settings shows it.";
const NOBODY_FOUND = `Nobody found. Only people of your organization who may use ${names.notes} are listed.`;

/**
 * Asks whom to invite; undefined when cancelled. search finds people by the start of a name or
 * address; a typed user ID works too, and is the only way without search. members are the accounts that are in the notebook already.
 */
export function choosePerson({ search, members }: { search?: (typed: string) => Promise<FoundPerson[]>; members: ReadonlySet<string> }): Promise<Chosen | undefined> {
  const dialog = element("dialog");
  dialog.className = "ky-dialog";
  const form = element("form");
  const title = element("h2", "Add a person");
  title.id = "choose-person";
  dialog.setAttribute("aria-labelledby", title.id);
  const label = element("label", search ? "Name, email address or user ID" : "User ID (the person finds it in their Settings)");
  const input = element("input");
  input.type = "text";
  input.autocomplete = "off";
  input.spellcheck = false;
  label.append(input);
  const message = element("p");
  message.setAttribute("role", "status");
  const list = element("ul");
  list.className = "people-found";
  const cancel = element("button", "Cancel");
  cancel.type = "button";
  cancel.className = "secondary";
  const invite = element("button", "Invite");
  invite.hidden = search !== undefined; // for a typed user ID only: anybody else is chosen from the list
  const actions = element("div");
  actions.className = "dialog-actions";
  actions.append(cancel, invite);
  form.append(title, label, message, list, actions);
  dialog.append(form);
  document.body.append(dialog);
  return new Promise((resolve) => {
    let asked = 0, timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (chosen?: Chosen) => { asked++; clearTimeout(timer); dialog.remove(); resolve(chosen); };
    const row = (person: FoundPerson) => {
      const item = element("li");
      const who = shortName(person.name, person.email), address = wholeAddress(person.email);
      if (!person.userId || members.has(person.userId)) {
        item.append(element("p", `${who} (${address}) ${person.userId ? "is in this notebook already." : `has to open ${names.notes} once first.`}`));
        return item;
      }
      const choose = element("button");
      choose.type = "button";
      choose.className = "secondary";
      choose.append(element("span", who), element("small", address));
      choose.onclick = () => finish({ userId: person.userId, name: person.name || person.email });
      item.append(choose);
      return item;
    };
    const look = async () => {
      const typed = input.value.trim(), mine = ++asked;
      clearTimeout(timer);
      list.replaceChildren(); // whom an earlier search found can't be chosen by mistake while this one runs
      message.textContent = search || !typed || isID(typed) ? "" : "A user ID starts with usr_.";
      if (!search || typed.length < 2 || isID(typed)) return;
      let found: FoundPerson[] = [], text: string;
      try {
        found = (await search([...typed].slice(0, LONGEST).join(""))).sort((a, b) => Number(!a.userId) - Number(!b.userId)); // whom one can choose, first
        text = found.length ? `${found.length} found. If the person is missing, type more of the name.` : NOBODY_FOUND;
      } catch (error) {
        text = error instanceof APIRequestError && error.status === 429 ? "Too many searches. Wait a minute." : LOOKUP_FAILED;
      }
      if (mine !== asked) return; // typed on, or closed
      message.textContent = text;
      list.replaceChildren(...found.map(row));
    };
    input.oninput = () => {
      asked++;
      clearTimeout(timer);
      list.replaceChildren();
      message.textContent = "";
      if (!search) return;
      invite.hidden = !isID(input.value.trim());
      timer = setTimeout(() => void look(), PAUSE);
    };
    dialog.addEventListener("cancel", (event) => { event.preventDefault(); finish(); });
    cancel.onclick = () => finish();
    form.onsubmit = (event) => {
      event.preventDefault();
      const typed = input.value.trim();
      if (isID(typed)) finish({ userId: typed, name: "" });
      else void look();
    };
    dialog.showModal();
  });
}
