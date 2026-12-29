# Changelog

## v0.1.2

- At the `audit` level, the details file lists each person in the tenant with their name, email address, state, whether they sign in through SSO, whether they are an admin, and the roles they hold with the group that gives each one. The service account needs no new roles.
- People who have not accepted their invitation to the tenant are not counted as members. An open invitation no longer leaves the member and admin values out.
- The `auditlogs.audit-event-streamer` role, which Nebius added, is recognized. It counts as write access and not as admin.
- The collector is built on epack v0.14.3.

## v0.1.1

- The collector is built on Go 1.27.5.
- The collector is built with Go 1.27.5, which fixes GO-2026-7038 in encoding/json and GO-2026-7049, GO-2026-7051 and GO-2026-7052 in net/http.

## v0.1.0

- The first release. See [docs/overview.md](docs/overview.md) for what the collector reads and [docs/configuration.md](docs/configuration.md) for the service account, group and roles it needs.
