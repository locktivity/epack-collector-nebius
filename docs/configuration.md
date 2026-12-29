## Configuration

Add to your `epack.yaml`:

```yaml
collectors:
  nebius:
    source: locktivity/epack-collector-nebius@^0.1
    config:
      tenant_id: tenant-e00abc123
      project_ids:
        - project-e00abc123
        - project-e01abc456
    secrets:
      - NEBIUS_SERVICE_ACCOUNT_ID
      - NEBIUS_PUBLIC_KEY_ID
      - NEBIUS_PRIVATE_KEY
```

## Options

| Option | Type | Required | Description |
|--------|------|----------|-------------|
| `tenant_id` | string | Yes | The tenant to collect from, such as `tenant-e00abc123`. The collector reads members, groups, keys and Audit Logs across the whole tenant. |
| `project_ids` | list of strings | Yes | The tenant's projects to read buckets, security groups, PostgreSQL clusters, Kubernetes clusters and disks in, by ID. The cloud-posture file has one account per project, in this order. A project that isn't the tenant's is reported as not collected. |
| `level` | string | No | `trust` (the default), `audit`, or `internal`. See [levels.md](levels.md). |

## Environment variables

| Variable | Description |
|----------|-------------|
| `NEBIUS_SERVICE_ACCOUNT_ID` | The ID of the service account the collector signs in as, such as `serviceaccount-e00abc123`. |
| `NEBIUS_PUBLIC_KEY_ID` | The ID of the service account's authorized key, such as `publickey-e00abc123`. |
| `NEBIUS_PRIVATE_KEY` | The authorized key's private key, in PEM. |

The collector sends the key's credentials only to these hosts:

- `auth.eu.nebius.com`, to exchange a token signed with the private key for an access token
- `api.nebius.cloud`, to read

The collector signs the token where it runs and sends only the token, never the private key.

## Set up access

The collector reads as a service account in a group that holds two read-only roles on the tenant: `security-auditor`, which reads configuration across the tenant, and `auditlogs.audit-event-viewer`, which reads Audit Logs. Neither can change anything.

These steps use the [Nebius CLI](https://docs.nebius.com/cli/install), signed in as a tenant admin.

### 1. Create the service account

Create the service account in a project you keep for security tooling. Its keys and its group membership are what give it access, so the project it lives in doesn't limit what it reads:

```bash
nebius iam service-account create --parent-id PROJECT_ID --name epack-collector
```

Note the ID it returns, which starts with `serviceaccount-`.

### 2. Create a group and grant the roles

Create a group in the tenant, grant it both roles on the tenant, and add the service account:

```bash
nebius iam group create --parent-id TENANT_ID --name epack-collector

nebius iam access-permit create --parent-id GROUP_ID --resource-id TENANT_ID --role security-auditor
nebius iam access-permit create --parent-id GROUP_ID --resource-id TENANT_ID --role auditlogs.audit-event-viewer

nebius iam group-membership create --parent-id GROUP_ID --member-id SERVICE_ACCOUNT_ID
```

A grant on the tenant reaches every project in it. The collector needs that for identity and access, since members, groups and keys are spread across the tenant's projects.

### 3. Create the authorized key

Nebius accepts only RSA keys of 4,096 bits. Make one, upload its public half, and give it an expiry:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out private.pem
openssl pkey -in private.pem -pubout -out public.pem

nebius iam auth-public-key create --parent-id PROJECT_ID --name epack-collector \
  --account-service-account-id SERVICE_ACCOUNT_ID \
  --data "$(cat public.pem)" --expires-at 2027-12-31T00:00:00Z
```

Note the ID it returns, which starts with `publickey-`. Store the contents of `private.pem` as `NEBIUS_PRIVATE_KEY` in your secret store, such as a GitHub Actions secret, and delete the file.

The collector counts its own key among the tenant's credentials. A key with no expiry is reported as never expiring, and one made more than 90 days before a run as overdue for rotation, so replace the key before then.

## What the collector can't read with these roles

Nebius has no read-only role for invitations, logging streams, or exports and streams of Audit Logs. Listing them takes `admin`, `viewer`, `auditlogs.audit-event-exporter` or `auditlogs.audit-event-streamer`, which can also change things or read the logs' contents, so the collector doesn't read them and this setup doesn't ask for them. [overview.md](overview.md) lists what else the collector leaves out.
