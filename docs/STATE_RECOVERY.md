# Local state backup and recovery drill

Create a private operator-owned directory outside analyzed repositories
(0700 on POSIX, equivalent restricted ACL on Windows). Run
`veriops state-backup --database /local/state.sqlite --destination /private/backup.sqlite`.
The command never overwrites a destination. It uses the SQLite online backup
API, verifies database integrity, stored payload digests and the audit hash
chain, and prints the snapshot digest and counts, not source or metadata.
Keep the digest independently protected and encrypt the backup volume.
Run `veriops state-recovery-drill --backup /private/backup.sqlite --sha256 FULL_DIGEST`.
The drill verifies the digest, restores into a temporary directory, checks
metadata and removes the temporary database. It never replaces live state
or resumes jobs. Active job/operation counts are reported for reconciliation.

This is a metadata-only local recovery control. Run artifacts, source
repositories, credentials, PostgreSQL and object storage require separate
backups. For a production recovery exercise, quiesce mutations, back up all
components, verify an isolated restore with approved credentials and measure
RPO/RTO against agreed SLOs. Do not replay interrupted mutations automatically.
No encryption, remote replication, retention policy or production restore
is claimed by this command.
