## Basic usage

```yaml
collectors:
  nebius:
    source: locktivity/epack-collector-nebius@^0.1
    config:
      tenant_id: tenant-e00abc123
      project_ids:
        - project-e00abc123
    secrets:
      - NEBIUS_SERVICE_ACCOUNT_ID
      - NEBIUS_PUBLIC_KEY_ID
      - NEBIUS_PRIVATE_KEY
```

## With counts and the details file

```yaml
collectors:
  nebius:
    source: locktivity/epack-collector-nebius@^0.1
    config:
      tenant_id: tenant-e00abc123
      project_ids:
        - project-e00abc123
        - project-e01abc456
      level: audit
    secrets:
      - NEBIUS_SERVICE_ACCOUNT_ID
      - NEBIUS_PUBLIC_KEY_ID
      - NEBIUS_PRIVATE_KEY
```

## Example output

This is the collector's output at the `audit` level for a test tenant with one member, who signs in with a Google account and is the one admin, a SAML federation no one signs in through, and six active service account keys.

`artifacts/nebius.access-posture.json`:

```json
{
  "schema_version": "1.0.0",
  "collected_at": "2026-12-08T20:14:46Z",
  "provider": "nebius",
  "system_type": "cloud",
  "members": {
    "members_present": true,
    "member_count": 1,
    "sso_member_count": 0,
    "sso_coverage_pct": 0,
    "local_members_present": true,
    "local_member_count": 1
  },
  "admins": {
    "admins_present": true,
    "admin_count": 1,
    "admin_share_pct": 100,
    "local_admins_present": true,
    "local_admin_count": 1
  },
  "sign_in": {
    "sso_configured": true
  },
  "root": {
    "root_accounts_present": false,
    "root_account_count": 0,
    "root_mfa_account_count": 0,
    "root_mfa_coverage_pct": null,
    "root_access_keys_present": false
  },
  "credentials": {
    "credentials_present": true,
    "credential_count": 6,
    "never_expiring_credential_count": 2,
    "never_expiring_pct": 34,
    "rotation_overdue_credential_count": 0,
    "rotation_overdue_pct": 0,
    "write_access_credential_count": 4,
    "write_access_pct": 67,
    "unrestricted_credential_count": 1,
    "unrestricted_pct": 17
  }
}
```

`artifacts/nebius.cloud-posture.json`, with the first of its two projects:

```json
{
  "schema_version": "1.0.0",
  "collected_at": "2026-12-08T20:14:46Z",
  "provider": "other",
  "accounts_expected": 2,
  "all_accounts_collected": true,
  "accounts": [
    {
      "account_id": "project-e00kitkitkitkitmain0",
      "storage": {
        "storage_resources_present": true,
        "storage_resource_count": 2,
        "public_access_blocked_storage_resource_count": 1,
        "public_access_blocked_pct": 50
      },
      "logging": {
        "audit_log_enabled": true,
        "audit_log_all_regions": true,
        "cloudtrail_enabled": true,
        "cloudtrail_multiregion": true
      },
      "network": {
        "security_groups_present": true,
        "security_group_count": 5,
        "ssh_open_security_group_count": 2,
        "rdp_open_security_group_count": 2,
        "ssh_open_to_world_pct": 40,
        "rdp_open_to_world_pct": 40
      },
      "database": {
        "databases_present": true,
        "database_count": 2,
        "public_access_blocked_database_count": 1,
        "public_access_blocked_pct": 50
      },
      "backup": {
        "retention_days_min": 7
      }
    }
  ]
}
```

At the `trust` level both files keep their flags and percentages and leave out the counts and the project ID, and `artifacts/nebius.details.json` is not written.

The access-posture file has no `unused_pct` here, because the tenant has access keys, which report no last use. `artifacts/nebius.collector-result.json` records a gap for it, and for each other value the collector left out, with the reason.
