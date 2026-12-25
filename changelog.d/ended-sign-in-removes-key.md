Changed

- **On hosted servers, a sign-in that is ended elsewhere now removes your encryption key from the browser too**, for example when you sign out of your account, change its password, or an administrator disables it. Phones are unchanged. The browser does so the next time Notes is opened there, within 30 days. The key comes back at the next sign-in. It stays while edits or uploads that were not sent need it, or when this browser may hold the only copy, and the page says so. A sign-in that only ran out, or an outage, removes nothing. Self-hosted servers are unchanged.
