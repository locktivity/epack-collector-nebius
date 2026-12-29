# Collection levels

The `level` config key sets how much detail the collector writes. Each level includes everything from the level below it.

| Level | What the collector writes |
|-------|---------------------------|
| `trust` (the default) | `artifacts/nebius.access-posture.json` and `artifacts/nebius.cloud-posture.json`, with flags and percentages only: whether SSO is configured, the share of members who sign in through SSO, the share who are admins, whether there are local members and local admins, and how many service account keys never expire, are overdue for rotation, are unused, can write or are unrestricted, as shares of all active keys. The unused share is left out when the tenant has access keys, which report no last use. For each listed project in the order of `project_ids`, without its ID: whether Audit Logs is on in every region, the shares of buckets that refuse anonymous access, of security groups open to the world on SSH and RDP, and of PostgreSQL clusters without a public address, and the shortest PostgreSQL backup retention. They have no IDs, counts, rows or names. |
| `audit` | Adds the count behind each share in both files and each project's ID, and writes `artifacts/nebius.details.json`. That file holds the tenant's ID, each federation, each member with their name, email address, state, whether they have accepted their invitation, whether they sign in through SSO, whether they are an admin, and the roles they hold with the group that gives each one, each group with the roles it holds and its member count, a row for each active key, each region's Audit Logs answer, and for each listed project its buckets, security groups, PostgreSQL clusters with their backups, Kubernetes clusters and disks, by ID and name. |
| `internal` | The same as `audit`. |

The level the collector ran at is `run.level` in `artifacts/nebius.collector-result.json`.

Every level needs the same two roles. The collector asks Nebius for members' names and email addresses from the `audit` level, and makes the same API calls otherwise.
