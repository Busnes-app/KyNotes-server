import { element } from "./choosePerson";

/** Shows a text to pass on to somebody, with a button that copies it; ends when the person closes it. */
export function showToSend({ title, lines, label, text }: { title: string; lines: string[]; label: string; text: string }): Promise<void> {
  const dialog = element("dialog");
  dialog.className = "ky-dialog";
  const form = element("form");
  const heading = element("h2", title);
  heading.id = "to-send";
  dialog.setAttribute("aria-labelledby", heading.id);
  const field = element("label", label);
  const box = element("textarea");
  box.readOnly = true;
  box.rows = 4;
  box.value = text;
  box.onfocus = () => box.select();
  field.append(box);
  const message = element("p");
  message.setAttribute("role", "status");
  const done = element("button", "Done");
  done.type = "button";
  done.className = "secondary";
  const copy = element("button", "Copy");
  copy.autofocus = true;
  const actions = element("div");
  actions.className = "dialog-actions";
  actions.append(done, copy);
  form.append(heading, ...lines.map((line) => element("p", line)), field, message, actions);
  dialog.append(form);
  document.body.append(dialog);
  return new Promise((resolve) => {
    const finish = () => { dialog.remove(); resolve(); };
    dialog.addEventListener("cancel", (event) => { event.preventDefault(); finish(); });
    done.onclick = finish;
    form.onsubmit = (event) => {
      event.preventDefault();
      // Without the clipboard (refused, or no secure page) the text is selected, to copy by hand.
      Promise.resolve().then(() => navigator.clipboard.writeText(text)).then(
        () => { message.textContent = "Copied."; },
        () => { box.focus(); box.select(); message.textContent = "This browser didn't allow copying. The text is selected: copy it yourself."; },
      );
    };
    dialog.showModal();
  });
}
