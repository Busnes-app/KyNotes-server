Changed

- On the hosted service, public links to a page work from 7 days after your organization's first payment. Until then KyNotes doesn't make new ones, links you already made don't open, and Settings → Share links says why. You can revoke a link at any time. Self-hosted servers are unchanged.

  Database migration 0054 adds two columns to the list of organizations. A server of the previous version can run beside the new one, and going back needs no step. Links stay closed for every organization until KyIdentity sends the payment state to KyNotes, so update KyIdentity first. No configuration change.
