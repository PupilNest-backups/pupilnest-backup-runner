# Encrypted database backup runner

This runner uses a read-only PostgreSQL snapshot. It encrypts the dump and
recovery metadata before uploading either, verifies the remote archive and
keeps the latest 14 verified daily archives. The archive limit is 100 MiB.

Set up the `backup-production` environment with a deployment branch policy
allowing only the `main` branch. Keep write access limited to maintainers and
require review when more than one maintainer is available. The workflow
accepts manual dispatch on main, with scheduled runs gated by the
`BACKUP_SCHEDULE_ENABLED` repository variable.
Leave the dispatch input `preflight_only` enabled for the credential-free
runner check.

Supply deployment-specific configuration through environment secrets. Supply
the pinned SHA-256 digest of the decoded recovery profile separately as a
repository variable. Review each profile and recipient key before updating
their pins. Keep the private recovery key offline. Do not add real archives,
recovery profiles, or raw command diagnostics to this repository.

Use a dedicated private B2 EU Central bucket, with no lifecycle rules,
and an application key restricted to that bucket and the `stage-b/`
prefix. Grant only `listBuckets`, `listFiles`, `readFiles`, `writeFiles`
and `deleteFiles`. Keep manual archives outside the managed prefix.

The runner reads back and hashes each new encrypted upload before writing
a verification marker and pruning an older, exact version. A failed or
ambiguous upload is never retried blindly. An older unverified object
requires operator review. Running the workflow manually defaults to the
credential-free preflight.

Run `node --test b2.test.mjs` for offline storage and retention tests.
