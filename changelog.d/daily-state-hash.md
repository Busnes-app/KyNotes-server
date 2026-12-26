Changed

- Hosted servers name rate limits and lockouts by a hash whose secret key changes every day and is in no backup. Locks and limits carry on when the key changes. A count of wrong passwords that never became a lock ends after at most two days.
