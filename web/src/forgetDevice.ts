import { KEY_WIPE_MS, within } from "./signOut";
import { releaseIdentityKey } from "./storage";

const UNSENT = "Unsent edits stay on this browser until they are sent, or until you discard them under Unsent edits.";
export const HOSTED_FORGET_DEVICE = `Forget this device and sign out? This browser's copy of your encryption key and your colleague key pins are removed. Your key comes back here the next time you sign in. ${UNSENT}`;
export const FORGETS_ONLY_COPY = "This browser may hold the only copy of an encryption key of yours. If you forget this device, what only that key opens can't be read any more, unless another browser or your recovery code still has it.";

/**
 * Asks before a hosted account's "Forget this device", which removes every key of theirs here whatever its fate is
 * (clearDeviceKey). Only when the next sign-in brings them back does it say so; a fate that can't be read counts as
 * the only copy, and that warning is a dialog, so that Enter doesn't forget anything.
 */
export async function askForgetDevice(username: string, userID: string, ask = (text: string) => confirm(text), warn = warned): Promise<boolean> {
  const fate = await within(releaseIdentityKey(username, userID, false), KEY_WIPE_MS);
  return fate && fate !== "only-copy" ? ask(HOSTED_FORGET_DEVICE) : warn();
}

function warned(): Promise<boolean> {
  const dialog = document.createElement("dialog");
  dialog.className = "ky-dialog";
  const title = document.createElement("h2");
  title.id = "forget-device-warning";
  title.textContent = "Forget this device?";
  const warning = document.createElement("p");
  warning.id = "forget-device-only-copy";
  warning.textContent = FORGETS_ONLY_COPY;
  dialog.setAttribute("aria-labelledby", title.id);
  dialog.setAttribute("aria-describedby", warning.id);
  const rest = document.createElement("p");
  rest.textContent = `You are signed out, and your colleague key pins are removed too. ${UNSENT}`;
  const button = (text: string, className: string) => Object.assign(document.createElement("button"), { type: "button", textContent: text, className });
  const cancel = button("Cancel", "secondary"), forget = button("Forget anyway", "secondary danger");
  cancel.autofocus = true;
  const actions = document.createElement("div");
  actions.className = "dialog-actions";
  actions.append(cancel, forget);
  const form = document.createElement("form"); // for its layout: both buttons only answer
  form.append(title, warning, rest, actions);
  dialog.append(form);
  document.body.append(dialog);
  return new Promise((resolve) => {
    const close = (answer: boolean) => { dialog.remove(); resolve(answer); };
    dialog.addEventListener("cancel", (event) => { event.preventDefault(); close(false); });
    cancel.onclick = () => close(false);
    forget.onclick = () => close(true);
    dialog.showModal();
  });
}
