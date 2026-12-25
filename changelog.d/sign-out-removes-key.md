Changed

- **On hosted servers, "Sign out" removes your encryption key from the browser.** It comes back at the next sign-in. The key stays, and KyNotes says so before you sign out and on the signed-out page, while edits or uploads that were not sent need it, or when this browser may hold the only copy. Self-hosted servers keep the key as before; "Forget this device" removes it there. On hosted servers "Forget this device" removes the key in any case, and first warns when this browser may hold the only copy.
- After "Sign out" with single sign-on, no tab signs in again by itself: the signed-out page waits for the click on "Sign in", for up to 15 minutes. Other open tabs close their notes at once, also when the server is slow.
- The question at sign-out no longer says that a page in conflict with another version is sent at the next sign-in: it waits until you choose.
