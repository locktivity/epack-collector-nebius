epack-collector-nebius collects evidence of how a Nebius AI Cloud tenant is secured. It covers who can sign in to the tenant and how, who holds admin, how old and how powerful the service account keys are, whether Audit Logs answers in every region the tenant uses, and, in each project you list, how buckets, security groups, Managed PostgreSQL clusters, Kubernetes control planes and disks are set up.

## What it collects

The collector signs in as a service account with an authorized key and reads the Nebius API at `api.nebius.cloud`. It only makes read requests. It reads identity and access across the whole tenant, and the resources only in the projects listed in `project_ids`.

### Sign-in and members

- Whether SSO is configured: the tenant has a SAML federation of its own whose state is active.
- The tenant's members: its tenant user accounts in the active state, apart from people who have not accepted their invitation. A member signs in through SSO when their account names one of the tenant's own federations. Every other member is local, including one who signs in with a Google, GitHub or Microsoft account, which Nebius runs as a federation of its own.
- At the `audit` level, each federation with its ID, name and whether it is active, and each person with an account in the tenant: their name, email address, state, whether they sign in through SSO, whether they are an admin, and the roles they hold with the group that gives each one. Inactive, blocked and invited accounts are listed too, but are not counted as members.

### Admins and groups

- The admins: members of any group that holds the `admin` role on the tenant or on a project, counted once. Nebius grants roles to groups through access permits, and the collector reads every group's permits, so a custom group that holds `admin` makes its members admins too.
- How many admins are local.
- At the `audit` level, each group in the tenant and its projects, with the roles it holds, what it holds them on, and how many members it has.

A role the collector doesn't recognize, held by a member who is not otherwise known to be an admin, leaves the admin values out with a `not_read` gap, since it could grant more than the collector knows. Held by a service account with an active key, it leaves the credential values out the same way.

### Service account keys

The collector reads the authorized keys and access keys of the service accounts in every project of the tenant, and counts the active ones:

- A key never expires when Nebius reports no expiry for it.
- A key is overdue for rotation when it was made more than 90 days before the run.
- A key is unused when it was never used, or last used more than 90 days before the run. Nebius reports when an authorized key was last used, but not an access key, so when the tenant has an access key the unused count is left out with an `unsupported` gap.
- A key has write access when its service account belongs to a group that holds a role that can change something, such as `editor`, `admin` or `storage.editor`.
- A key is unrestricted when its service account belongs to a group that holds `admin` on the tenant. Nebius keys carry no address limit, so the account's roles are the key's reach.

At the `audit` level the collector adds a row for each active key with its ID, kind, service account, and when it was made, expires and was last used.

When the tenant holds static keys, the credential values are left out with a `not_read` gap, since the collector doesn't yet read their fields.

### Audit Logs

Nebius records Audit Logs for every tenant, and they can't be turned off. For each region where the tenant has a project, the collector asks for the first Audit Logs event of the last day. Audit logging is reported as on in every region when each region answers. At the `audit` level each region is listed with whether it held an event that day.

### Buckets

For each bucket in a listed project, the collector reports whether it gives anonymous users access, and at the `audit` level its name, its versioning policy and whether object-level audit logging is on.

### Security groups

For each security group in a listed project, the collector reports whether it lets a TCP connection in on port 22 (SSH) or port 3389 (RDP) from any address. A rule with no source, or a source of `0.0.0.0/0` or `::/0`, counts as any address.

Nebius makes a default security group with each network, and that group lets every connection in from any address. It can't be changed, so every project with a network reports at least one group open on SSH and RDP.

A security group with a DENY ingress rule leaves the project's network values out with a `not_read` gap, since the collector doesn't yet weigh rules against each other.

### Managed PostgreSQL

For each cluster in a listed project, the collector reports whether it has a public address, how many hosts it runs, how many days it keeps backups, how many backups it holds and when the last one was taken. The shortest backup retention among the project's clusters is the project's backup retention.

### Availability

At the `audit` level, the collector lists each Managed Kubernetes cluster in a listed project with the size of its etcd cluster, and each disk with its type, how many snapshots it has and when the last one was taken.

## Not Collected

Nebius offers the following through its API, and the collector does not read them.

- **Virtual machines, networks and AI services.** Virtual machines, GPU clusters, shared filesystems, networks, subnets, routes, public addresses, DNS, container registries, Kubernetes node groups, and AI and MLflow services. In each project the collector reads buckets, security groups, Managed PostgreSQL clusters, Kubernetes control planes, and disks with their snapshots.
- **Encryption keys, secrets and workload identity.** Keys in Key Management Service, secrets in MysteryBox and SecretStash, federated credentials that let a workload outside Nebius act as a service account, and the signing certificates of each SAML federation. The collector reads each service account's authorized and access keys, and whether the tenant has an active federation.
- **Invitations, log streams and audit log exports.** Invitations, logging streams and log exports, and exports and streams of Audit Logs. Listing them takes a role that can also change things or read the logs' contents, and the collector asks for no such role. It reads Audit Logs itself in each region the tenant uses.
- **Service accounts with no key.** The list of service accounts. The collector reads each service account's keys and the groups it belongs to, so an account with no key is not counted.

The coverage reference lists what the collector reads of the Nebius API, and everything else the API offers with why it is left out, checked against Nebius's published API description: https://github.com/locktivity/epack-collector-nebius/blob/main/docs/coverage.md

## What it never collects

- Private keys, access key secrets and static key tokens. The collector never calls the operations that return them.
- Secret payloads, federation certificates and bucket objects.
- The contents of Audit Logs events beyond whether a region held one.
- Members' phone numbers and pictures, which Nebius sends with their names.
- PostgreSQL connection strings and passwords.

IDs, members' names and email addresses, bucket names, group names and federation names are written only from the `audit` level.

## Token Factory

Nebius Token Factory has its own API, which the collector doesn't read. Its Zero Data Retention setting is a switch in the Token Factory console with no API, so record it as a manual control.

## Access posture

`artifacts/nebius.access-posture.json` has the tenant's members, admins and service account keys in the `evidencepack/access-posture@v1` format. The tenant is one system, so the file has no scopes.

- A Nebius tenant has no root account, so the root values are reported as none.
- The credentials are the active authorized and access keys described above.

## Cloud posture

`artifacts/nebius.cloud-posture.json` has one account per listed project in the `evidencepack/cloud-posture@v1` format, with provider `other`, since the schema has no Nebius value.

- Audit Logs covers the whole tenant, so each account reports the tenant's Audit Logs values, in both the audit log and CloudTrail fields.
- `all_accounts_collected` is false only when a listed project isn't one of the tenant's.

## Values Nebius does not report

The two normalized files leave out these values, each with an `unsupported` gap:

- Whether SSO or MFA is required, and members' MFA. Nebius has no such setting and leaves MFA to the identity provider or the social login.
- Whether SCIM provisions members. A Nebius federation creates users at their first sign-in, which is not SCIM.
- Members from outside the organization. Nebius has no guest kind of tenant user.
- Connected apps. Nebius has no third-party app grants.
- Encryption of buckets and PostgreSQL clusters. Nebius encrypts buckets and network SSDs at the platform, as its docs say, and reports no encryption setting on either.
- Network restrictions on buckets. Every bucket answers at the region's public storage endpoint.
- Databases in more than one zone. Nebius documents no availability zones, and a cluster reports only its host count.
- Threat detection. Nebius has no threat detection service.

## Values the collector does not read

These are left out with a `not_read` gap, which does not make the run partial:

- Inactive members. Audit Logs holds each member's activity, but a single day of it can run to thousands of events across regions, so the collector doesn't read 90 days of it.

## Artifacts

- `artifacts/nebius.details.json`, described by [docs/schema/v1.0.0.json](schema/v1.0.0.json). It is written only from the `audit` level.
- `artifacts/nebius.access-posture.json` and `artifacts/nebius.cloud-posture.json`, described by epack's `evidencepack/access-posture@v1` and `evidencepack/cloud-posture@v1` schemas, with the collector's methods from [docs/schema/methods.json](schema/methods.json).
- `artifacts/nebius.collector-result.json`, which records each value that was left out and why, the run's steps, and its API calls.

See [configuration.md](configuration.md) to set up access, [levels.md](levels.md) for what each collection level adds and [examples.md](examples.md) for sample output.
