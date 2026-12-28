Fixed

- Saving a page again after a conflict, with the same `Idempotency-Key`, now answers `409` as JSON like the first
  time. Before, the repeated answer said it was plain text, and an app could take it for an outage. No
  configuration or schema change.
