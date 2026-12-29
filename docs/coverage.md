# Nebius API coverage

What the collector reads of the Nebius API, and what it leaves out, checked against the Nebius API description at revision info.version "version not set", fetched 2026-12-29 UTC: https://api.nebius.cloud, openapi.json.

| | Operations |
|---|---|
| In the description | 700 |
| Read operations in scope | 449 |
| Called by the collector | 20 |
| Not collected | 260, in 15 items |
| Left out as irrelevant | 169 |

## What the collector reads

- **audit:** `AuditEventService_List` (GET /audit/v2/audit-events)
- **compute:** `DiskSnapshotService_List` (GET /compute/v1/disk-snapshots); `DiskService_List` (GET /compute/v1/disks)
- **iam:** `AccessPermitService_List` (GET /iam/v1/access-permits); `AuthPublicKeyService_List` (GET /iam/v1/auth-public-keys); `FederationService_List` (GET /iam/v1/federations); `GroupMembershipService_ListMembers` (GET /iam/v1/group-memberships/list-members); `GroupService_List` (GET /iam/v1/groups); `StaticKeyService_List` (GET /iam/v1/static-keys); `TenantUserAccountWithAttributesService_List` (GET /iam/v1/tenant-user-account-with-attributes); `TenantUserAccountService_List` (GET /iam/v1/tenant-user-accounts); `TenantService_Get` (GET /iam/v1/tenants/{id}); `AccessKeyService_List` (GET /iam/v2/access-keys); `ProjectService_List` (GET /iam/v2/projects)
- **mk8s:** `ClusterService_List` (GET /mk8s/v1/clusters)
- **msp:** `BackupService_ListByCluster` (GET /msp/postgresql/v1alpha1/backups/list-by-cluster); `ClusterService_List` (GET /msp/postgresql/v1alpha1/clusters)
- **storage:** `BucketService_List` (GET /storage/v1/buckets)
- **vpc:** `SecurityGroupService_List` (GET /vpc/v1/security-groups); `SecurityRuleService_List` (GET /vpc/v1/security-rules)

## Not collected

### Virtual machines, GPU clusters and filesystems

Compute instances and their settings, such as a public address or the service account a machine runs as, GPU clusters, NVLink instance groups, shared filesystems, and custom images.

- `FilesystemService_List` (GET /compute/v1/filesystems)
- `FilesystemService_GetByName` (GET /compute/v1/filesystems/get-by-name)
- `FilesystemService_ListAggregated` (GET /compute/v1/filesystems/list-aggregated)
- `FilesystemService_ListOperationsByParent` (GET /compute/v1/filesystems/list-operations-by-parent)
- `nebius_compute_v1_FilesystemService_OperationService_List` (GET /compute/v1/filesystems/operations)
- `nebius_compute_v1_FilesystemService_OperationService_Get` (GET /compute/v1/filesystems/operations/{id})
- `FilesystemService_Get` (GET /compute/v1/filesystems/{id})
- `GpuClusterService_List` (GET /compute/v1/gpu-clusters)
- `GpuClusterService_GetByName` (GET /compute/v1/gpu-clusters/get-by-name)
- `GpuClusterService_ListAggregated` (GET /compute/v1/gpu-clusters/list-aggregated)
- `GpuClusterService_ListOperationsByParent` (GET /compute/v1/gpu-clusters/list-operations-by-parent)
- `nebius_compute_v1_GpuClusterService_OperationService_List` (GET /compute/v1/gpu-clusters/operations)
- `nebius_compute_v1_GpuClusterService_OperationService_Get` (GET /compute/v1/gpu-clusters/operations/{id})
- `GpuClusterService_Get` (GET /compute/v1/gpu-clusters/{id})
- `ImageService_List` (GET /compute/v1/images)
- `ImageService_GetByName` (GET /compute/v1/images/get-by-name)
- `ImageService_ListAggregated` (GET /compute/v1/images/list-aggregated)
- `ImageService_ListOperationsByParent` (GET /compute/v1/images/list-operations-by-parent)
- `nebius_compute_v1_ImageService_OperationService_List` (GET /compute/v1/images/operations)
- `nebius_compute_v1_ImageService_OperationService_Get` (GET /compute/v1/images/operations/{id})
- `ImageService_Get` (GET /compute/v1/images/{id})
- `InstanceService_List` (GET /compute/v1/instances)
- `InstanceService_BatchGet` (GET /compute/v1/instances/batch-get)
- `InstanceService_GetByName` (GET /compute/v1/instances/get-by-name)
- `InstanceService_ListAggregated` (GET /compute/v1/instances/list-aggregated)
- `InstanceService_ListInstancesByNVLInstanceGroup` (GET /compute/v1/instances/list-instances-by-nvl-instance-group)
- `InstanceService_ListOperationsByParent` (GET /compute/v1/instances/list-operations-by-parent)
- `nebius_compute_v1_InstanceService_OperationService_List` (GET /compute/v1/instances/operations)
- `nebius_compute_v1_InstanceService_OperationService_Get` (GET /compute/v1/instances/operations/{id})
- `InstanceService_Get` (GET /compute/v1/instances/{id})
- `NVLInstanceGroupService_List` (GET /compute/v1/nvl-instance-groups)
- `NVLInstanceGroupService_GetByName` (GET /compute/v1/nvl-instance-groups/get-by-name)
- `NVLInstanceGroupService_ListAggregated` (GET /compute/v1/nvl-instance-groups/list-aggregated)
- `nebius_compute_v1_NVLInstanceGroupService_OperationService_List` (GET /compute/v1/nvl-instance-groups/operations)
- `nebius_compute_v1_NVLInstanceGroupService_OperationService_Get` (GET /compute/v1/nvl-instance-groups/operations/{id})
- `NVLInstanceGroupService_Get` (GET /compute/v1/nvl-instance-groups/{id})

### Networks, addresses and routes

Networks, subnets, route tables and routes, address pools and the public and private addresses allocated from them, load balancer target groups, and tunnels.

- `TunnelService_List` (GET /tunnel/v1/tunnels)
- `TunnelService_ListAggregated` (GET /tunnel/v1/tunnels/list-aggregated)
- `nebius_tunnel_v1_TunnelService_OperationService_List` (GET /tunnel/v1/tunnels/operations)
- `nebius_tunnel_v1_TunnelService_OperationService_Get` (GET /tunnel/v1/tunnels/operations/{id})
- `TunnelService_Get` (GET /tunnel/v1/tunnels/{id})
- `AllocationService_List` (GET /vpc/v1/allocations)
- `AllocationService_GetByName` (GET /vpc/v1/allocations/get-by-name)
- `AllocationService_ListAggregated` (GET /vpc/v1/allocations/list-aggregated)
- `AllocationService_ListByPool` (GET /vpc/v1/allocations/list-by-pool)
- `AllocationService_ListBySubnet` (GET /vpc/v1/allocations/list-by-subnet)
- `nebius_vpc_v1_AllocationService_OperationService_List` (GET /vpc/v1/allocations/operations)
- `nebius_vpc_v1_AllocationService_OperationService_Get` (GET /vpc/v1/allocations/operations/{id})
- `AllocationService_Get` (GET /vpc/v1/allocations/{id})
- `NetworkService_List` (GET /vpc/v1/networks)
- `NetworkService_GetByName` (GET /vpc/v1/networks/get-by-name)
- `NetworkService_GetDefault` (GET /vpc/v1/networks/get-default)
- `NetworkService_ListAggregated` (GET /vpc/v1/networks/list-aggregated)
- `nebius_vpc_v1_NetworkService_OperationService_List` (GET /vpc/v1/networks/operations)
- `nebius_vpc_v1_NetworkService_OperationService_Get` (GET /vpc/v1/networks/operations/{id})
- `NetworkService_Get` (GET /vpc/v1/networks/{id})
- `PoolService_List` (GET /vpc/v1/pools)
- `PoolService_GetByName` (GET /vpc/v1/pools/get-by-name)
- `PoolService_ListAggregated` (GET /vpc/v1/pools/list-aggregated)
- `PoolService_ListBySourcePool` (GET /vpc/v1/pools/list-by-source-pool)
- `nebius_vpc_v1_PoolService_OperationService_List` (GET /vpc/v1/pools/operations)
- `nebius_vpc_v1_PoolService_OperationService_Get` (GET /vpc/v1/pools/operations/{id})
- `PoolService_Get` (GET /vpc/v1/pools/{id})
- `RouteTableService_List` (GET /vpc/v1/route-tables)
- `RouteTableService_GetByName` (GET /vpc/v1/route-tables/get-by-name)
- `RouteTableService_ListAggregated` (GET /vpc/v1/route-tables/list-aggregated)
- `RouteTableService_ListByNetwork` (GET /vpc/v1/route-tables/list-by-network)
- `nebius_vpc_v1_RouteTableService_OperationService_List` (GET /vpc/v1/route-tables/operations)
- `nebius_vpc_v1_RouteTableService_OperationService_Get` (GET /vpc/v1/route-tables/operations/{id})
- `RouteTableService_Get` (GET /vpc/v1/route-tables/{id})
- `RouteService_List` (GET /vpc/v1/routes)
- `RouteService_GetByName` (GET /vpc/v1/routes/get-by-name)
- `nebius_vpc_v1_RouteService_OperationService_List` (GET /vpc/v1/routes/operations)
- `nebius_vpc_v1_RouteService_OperationService_Get` (GET /vpc/v1/routes/operations/{id})
- `RouteService_Get` (GET /vpc/v1/routes/{id})
- `SubnetService_List` (GET /vpc/v1/subnets)
- `SubnetService_GetByName` (GET /vpc/v1/subnets/get-by-name)
- `SubnetService_ListAggregated` (GET /vpc/v1/subnets/list-aggregated)
- `SubnetService_ListByNetwork` (GET /vpc/v1/subnets/list-by-network)
- `nebius_vpc_v1_SubnetService_OperationService_List` (GET /vpc/v1/subnets/operations)
- `nebius_vpc_v1_SubnetService_OperationService_Get` (GET /vpc/v1/subnets/operations/{id})
- `SubnetService_Get` (GET /vpc/v1/subnets/{id})
- `nebius_vpc_v1_TargetGroupService_OperationService_List` (GET /vpc/v1/target-groups/operations)
- `nebius_vpc_v1_TargetGroupService_OperationService_Get` (GET /vpc/v1/target-groups/operations/{id})
- `TargetGroupService_Get` (GET /vpc/v1/target-groups/{id})
- `AllocationService_List` (GET /vpc/v1alpha1/allocations)
- `AllocationService_GetByName` (GET /vpc/v1alpha1/allocations/get-by-name)
- `nebius_vpc_v1alpha1_AllocationService_OperationService_List` (GET /vpc/v1alpha1/allocations/operations)
- `nebius_vpc_v1alpha1_AllocationService_OperationService_Get` (GET /vpc/v1alpha1/allocations/operations/{id})
- `AllocationService_Get` (GET /vpc/v1alpha1/allocations/{id})
- `NetworkService_List` (GET /vpc/v1alpha1/networks)
- `NetworkService_GetByName` (GET /vpc/v1alpha1/networks/get-by-name)
- `NetworkService_GetDefault` (GET /vpc/v1alpha1/networks/get-default)
- `NetworkService_Get` (GET /vpc/v1alpha1/networks/{id})
- `PoolService_List` (GET /vpc/v1alpha1/pools)
- `PoolService_GetByName` (GET /vpc/v1alpha1/pools/get-by-name)
- `PoolService_Get` (GET /vpc/v1alpha1/pools/{id})
- `ScopeService_List` (GET /vpc/v1alpha1/scopes)
- `ScopeService_GetByName` (GET /vpc/v1alpha1/scopes/get-by-name)
- `ScopeService_Get` (GET /vpc/v1alpha1/scopes/{id})
- `SubnetService_List` (GET /vpc/v1alpha1/subnets)
- `SubnetService_GetByName` (GET /vpc/v1alpha1/subnets/get-by-name)
- `SubnetService_ListByNetwork` (GET /vpc/v1alpha1/subnets/list-by-network)
- `SubnetService_Get` (GET /vpc/v1alpha1/subnets/{id})

### Kubernetes node groups and versions

Managed Kubernetes node groups, and the upgrade checks that show whether a cluster's version is still supported.

- `ClusterService_GetUpgradeChecks` (GET /mk8s/v1/clusters/get-upgrade-checks)
- `NodeGroupService_List` (GET /mk8s/v1/node-groups)
- `NodeGroupService_GetByName` (GET /mk8s/v1/node-groups/get-by-name)
- `nebius_mk8s_v1_NodeGroupService_OperationService_List` (GET /mk8s/v1/node-groups/operations)
- `nebius_mk8s_v1_NodeGroupService_OperationService_Get` (GET /mk8s/v1/node-groups/operations/{id})
- `NodeGroupService_Get` (GET /mk8s/v1/node-groups/{id})
- `NodeGroupService_List` (GET /mk8s/v1alpha1/node-groups)
- `NodeGroupService_GetByName` (GET /mk8s/v1alpha1/node-groups/get-by-name)
- `nebius_mk8s_v1alpha1_NodeGroupService_OperationService_List` (GET /mk8s/v1alpha1/node-groups/operations)
- `nebius_mk8s_v1alpha1_NodeGroupService_OperationService_Get` (GET /mk8s/v1alpha1/node-groups/operations/{id})
- `NodeGroupService_Get` (GET /mk8s/v1alpha1/node-groups/{id})

### DNS

DNS zones and their records.

- `RecordService_List` (GET /dns/v1/records)
- `RecordService_GetByName` (GET /dns/v1/records/get-by-name)
- `nebius_dns_v1_RecordService_OperationService_List` (GET /dns/v1/records/operations)
- `nebius_dns_v1_RecordService_OperationService_Get` (GET /dns/v1/records/operations/{id})
- `RecordService_Get` (GET /dns/v1/records/{id})
- `ZoneService_List` (GET /dns/v1/zones)
- `ZoneService_GetByName` (GET /dns/v1/zones/get-by-name)
- `ZoneService_ListAggregated` (GET /dns/v1/zones/list-aggregated)
- `ZoneService_ListByNetwork` (GET /dns/v1/zones/list-by-network)
- `nebius_dns_v1_ZoneService_OperationService_List` (GET /dns/v1/zones/operations)
- `nebius_dns_v1_ZoneService_OperationService_Get` (GET /dns/v1/zones/operations/{id})
- `ZoneService_Get` (GET /dns/v1/zones/{id})

### Container registries

Container registries and the images stored in them.

- `ArtifactService_List` (GET /registry/v1/artifacts)
- `nebius_registry_v1_ArtifactService_OperationService_List` (GET /registry/v1/artifacts/operations)
- `nebius_registry_v1_ArtifactService_OperationService_Get` (GET /registry/v1/artifacts/operations/{id})
- `ArtifactService_Get` (GET /registry/v1/artifacts/{id})
- `RegistryService_List` (GET /registry/v1/registries)
- `RegistryService_GetByName` (GET /registry/v1/registries/get-by-name)
- `RegistryService_ListAggregated` (GET /registry/v1/registries/list-aggregated)
- `nebius_registry_v1_RegistryService_OperationService_List` (GET /registry/v1/registries/operations)
- `nebius_registry_v1_RegistryService_OperationService_Get` (GET /registry/v1/registries/operations/{id})
- `RegistryService_Get` (GET /registry/v1/registries/{id})

### AI services and MLflow

AI endpoints, jobs and dev labs, Managed MLflow clusters, and applications deployed from Nebius's catalog.

- `DevlabService_List` (GET /ai/v1/devlabs)
- `DevlabService_GetByName` (GET /ai/v1/devlabs/get-by-name)
- `DevlabService_ListAggregated` (GET /ai/v1/devlabs/list-aggregated)
- `nebius_ai_v1_DevlabService_OperationService_List` (GET /ai/v1/devlabs/operations)
- `nebius_ai_v1_DevlabService_OperationService_Get` (GET /ai/v1/devlabs/operations/{id})
- `DevlabService_Get` (GET /ai/v1/devlabs/{id})
- `EndpointService_List` (GET /ai/v1/endpoints)
- `EndpointService_GetByName` (GET /ai/v1/endpoints/get-by-name)
- `EndpointService_ListAggregated` (GET /ai/v1/endpoints/list-aggregated)
- `nebius_ai_v1_EndpointService_OperationService_List` (GET /ai/v1/endpoints/operations)
- `nebius_ai_v1_EndpointService_OperationService_Get` (GET /ai/v1/endpoints/operations/{id})
- `EndpointService_Get` (GET /ai/v1/endpoints/{id})
- `JobService_List` (GET /ai/v1/jobs)
- `JobService_GetByName` (GET /ai/v1/jobs/get-by-name)
- `JobService_ListAggregated` (GET /ai/v1/jobs/list-aggregated)
- `nebius_ai_v1_JobService_OperationService_List` (GET /ai/v1/jobs/operations)
- `nebius_ai_v1_JobService_OperationService_Get` (GET /ai/v1/jobs/operations/{id})
- `JobService_Get` (GET /ai/v1/jobs/{id})
- `K8sReleaseService_List` (GET /applications/v1alpha1/k8s-releases)
- `nebius_applications_v1alpha1_K8sReleaseService_OperationService_List` (GET /applications/v1alpha1/k8s-releases/operations)
- `nebius_applications_v1alpha1_K8sReleaseService_OperationService_Get` (GET /applications/v1alpha1/k8s-releases/operations/{id})
- `K8sReleaseService_Get` (GET /applications/v1alpha1/k8s-releases/{id})
- `VmAppTemplateService_List` (GET /applications/v1alpha1/vm-app-templates)
- `VmAppTemplateService_Get` (GET /applications/v1alpha1/vm-app-templates/{id})
- `ClusterService_List` (GET /msp/mlflow/v1alpha1/clusters)
- `ClusterService_GetByName` (GET /msp/mlflow/v1alpha1/clusters/get-by-name)
- `ClusterService_ListAggregated` (GET /msp/mlflow/v1alpha1/clusters/list-aggregated)
- `nebius_msp_mlflow_v1alpha1_ClusterService_OperationService_List` (GET /msp/mlflow/v1alpha1/clusters/operations)
- `nebius_msp_mlflow_v1alpha1_ClusterService_OperationService_Get` (GET /msp/mlflow/v1alpha1/clusters/operations/{id})
- `ClusterService_Get` (GET /msp/mlflow/v1alpha1/clusters/{id})

### Bucket inventories, transfers and caches

Inventory reports of a bucket's objects, jobs that copy data into or between buckets, and smart caches.

- `InventoryService_List` (GET /storage/v1/inventories)
- `InventoryService_GetByName` (GET /storage/v1/inventories/get-by-name)
- `nebius_storage_v1_InventoryService_OperationService_List` (GET /storage/v1/inventories/operations)
- `nebius_storage_v1_InventoryService_OperationService_Get` (GET /storage/v1/inventories/operations/{id})
- `InventoryService_Get` (GET /storage/v1/inventories/{id})
- `SmartCacheService_List` (GET /storage/v1/smart-caches)
- `SmartCacheService_GetByName` (GET /storage/v1/smart-caches/get-by-name)
- `nebius_storage_v1_SmartCacheService_OperationService_List` (GET /storage/v1/smart-caches/operations)
- `nebius_storage_v1_SmartCacheService_OperationService_Get` (GET /storage/v1/smart-caches/operations/{id})
- `SmartCacheService_Get` (GET /storage/v1/smart-caches/{id})
- `TransferService_List` (GET /storage/v1/transfers)
- `TransferService_GetByName` (GET /storage/v1/transfers/get-by-name)
- `TransferService_GetIterationHistory` (GET /storage/v1/transfers/get-iteration-history)
- `TransferService_ListAggregated` (GET /storage/v1/transfers/list-aggregated)
- `nebius_storage_v1_TransferService_OperationService_List` (GET /storage/v1/transfers/operations)
- `nebius_storage_v1_TransferService_OperationService_Get` (GET /storage/v1/transfers/operations/{id})
- `TransferService_Get` (GET /storage/v1/transfers/{id})
- `TransferService_List` (GET /storage/v1alpha1/transfers)
- `TransferService_GetByName` (GET /storage/v1alpha1/transfers/get-by-name)
- `TransferService_GetIterationHistory` (GET /storage/v1alpha1/transfers/get-iteration-history)
- `nebius_storage_v1alpha1_TransferService_OperationService_List` (GET /storage/v1alpha1/transfers/operations)
- `nebius_storage_v1alpha1_TransferService_OperationService_Get` (GET /storage/v1alpha1/transfers/operations/{id})
- `TransferService_Get` (GET /storage/v1alpha1/transfers/{id})

### Encryption keys

Symmetric and asymmetric keys in Key Management Service, and their rotation settings.

- `AsymmetricCryptoService_GetPublicKey` (GET /kms/v1/asymmetric-crypto/get-public-key)
- `AsymmetricKeyService_List` (GET /kms/v1/asymmetric-keys)
- `AsymmetricKeyService_GetByName` (GET /kms/v1/asymmetric-keys/get-by-name)
- `AsymmetricKeyService_ListAggregated` (GET /kms/v1/asymmetric-keys/list-aggregated)
- `nebius_kms_v1_AsymmetricKeyService_OperationService_List` (GET /kms/v1/asymmetric-keys/operations)
- `nebius_kms_v1_AsymmetricKeyService_OperationService_Get` (GET /kms/v1/asymmetric-keys/operations/{id})
- `AsymmetricKeyService_Get` (GET /kms/v1/asymmetric-keys/{id})
- `SymmetricKeyService_List` (GET /kms/v1/symmetric-keys)
- `SymmetricKeyService_GetByName` (GET /kms/v1/symmetric-keys/get-by-name)
- `SymmetricKeyService_ListAggregated` (GET /kms/v1/symmetric-keys/list-aggregated)
- `nebius_kms_v1_SymmetricKeyService_OperationService_List` (GET /kms/v1/symmetric-keys/operations)
- `nebius_kms_v1_SymmetricKeyService_OperationService_Get` (GET /kms/v1/symmetric-keys/operations/{id})
- `SymmetricKeyService_Get` (GET /kms/v1/symmetric-keys/{id})

### Secrets

Secrets in MysteryBox and SecretStash, and their versions.

- `SecretVersionService_List` (GET /mysterybox/v1/secret-versions)
- `nebius_mysterybox_v1_SecretVersionService_OperationService_List` (GET /mysterybox/v1/secret-versions/operations)
- `nebius_mysterybox_v1_SecretVersionService_OperationService_Get` (GET /mysterybox/v1/secret-versions/operations/{id})
- `SecretVersionService_Get` (GET /mysterybox/v1/secret-versions/{id})
- `SecretService_List` (GET /mysterybox/v1/secrets)
- `SecretService_GetByName` (GET /mysterybox/v1/secrets/get-by-name)
- `SecretService_ListAggregated` (GET /mysterybox/v1/secrets/list-aggregated)
- `nebius_mysterybox_v1_SecretService_OperationService_List` (GET /mysterybox/v1/secrets/operations)
- `nebius_mysterybox_v1_SecretService_OperationService_Get` (GET /mysterybox/v1/secrets/operations/{id})
- `SecretService_Get` (GET /mysterybox/v1/secrets/{id})
- `SecretVersionService_List` (GET /secretstash/v1/secret-versions)
- `nebius_secretstash_v1_SecretVersionService_OperationService_List` (GET /secretstash/v1/secret-versions/operations)
- `nebius_secretstash_v1_SecretVersionService_OperationService_Get` (GET /secretstash/v1/secret-versions/operations/{id})
- `SecretVersionService_Get` (GET /secretstash/v1/secret-versions/{id})
- `SecretService_List` (GET /secretstash/v1/secrets)
- `SecretService_GetByName` (GET /secretstash/v1/secrets/get-by-name)
- `SecretService_ListAggregated` (GET /secretstash/v1/secrets/list-aggregated)
- `nebius_secretstash_v1_SecretService_OperationService_List` (GET /secretstash/v1/secrets/operations)
- `nebius_secretstash_v1_SecretService_OperationService_Get` (GET /secretstash/v1/secrets/operations/{id})
- `SecretService_Get` (GET /secretstash/v1/secrets/{id})

### Federated credentials

Federated credentials, which let a workload outside Nebius, such as a CI job, act as a service account without a key.

- `FederatedCredentialsService_List` (GET /iam/v1/federated-credentials)
- `FederatedCredentialsService_GetByName` (GET /iam/v1/federated-credentials/get-by-name)
- `nebius_iam_v1_FederatedCredentialsService_OperationService_List` (GET /iam/v1/federated-credentials/operations)
- `nebius_iam_v1_FederatedCredentialsService_OperationService_Get` (GET /iam/v1/federated-credentials/operations/{id})
- `FederatedCredentialsService_Get` (GET /iam/v1/federated-credentials/{id})

### Federation certificates

The signing certificates of each SAML federation, and when they expire.

- `FederationCertificateService_ListByFederation` (GET /iam/v1/federation-certificates/list-by-federation)
- `nebius_iam_v1_FederationCertificateService_OperationService_List` (GET /iam/v1/federation-certificates/operations)
- `nebius_iam_v1_FederationCertificateService_OperationService_Get` (GET /iam/v1/federation-certificates/operations/{id})
- `FederationCertificateService_Get` (GET /iam/v1/federation-certificates/{id})

### Invitations

Invitations to the tenant. Nebius lets only the admin role list them. The collector still lists the account of a person who has not accepted their invitation.

- `InvitationService_List` (GET /iam/v1/invitations)
- `nebius_iam_v1_InvitationService_OperationService_List` (GET /iam/v1/invitations/operations)
- `nebius_iam_v1_InvitationService_OperationService_Get` (GET /iam/v1/invitations/operations/{id})
- `InvitationService_Get` (GET /iam/v1/invitations/{id})

### Logging streams and log exports

Logging streams and log exports. Listing streams takes the viewer role, which can also read the logs' contents.

- `LogExportService_GetExportInfo` (GET /logging/v1/log-exports/get-export-info)
- `LogExportService_ListExports` (GET /logging/v1/log-exports/list-exports)
- `LogExportService_ListExportsAggregated` (GET /logging/v1/log-exports/list-exports-aggregated)
- `nebius_logging_v1_LogExportService_OperationService_List` (GET /logging/v1/log-exports/operations)
- `nebius_logging_v1_LogExportService_OperationService_Get` (GET /logging/v1/log-exports/operations/{id})
- `StreamService_List` (GET /logging/v1/streams)
- `StreamService_GetByName` (GET /logging/v1/streams/get-by-name)
- `nebius_logging_v1_StreamService_OperationService_List` (GET /logging/v1/streams/operations)
- `nebius_logging_v1_StreamService_OperationService_Get` (GET /logging/v1/streams/operations/{id})
- `StreamService_Get` (GET /logging/v1/streams/{id})

### Audit log exports and streams

Exports of Audit Logs to a bucket, and streams that deliver events to Audit Logs or a bucket as they happen. Listing exports takes the auditlogs.audit-event-exporter role, which can also start and cancel them. Listing streams takes the auditlogs.audit-event-streamer role, which can also create and delete them.

- `AuditEventExportService_List` (GET /audit/v2/audit-event-exports)
- `nebius_audit_v2_AuditEventExportService_OperationService_List` (GET /audit/v2/audit-event-exports/operations)
- `nebius_audit_v2_AuditEventExportService_OperationService_Get` (GET /audit/v2/audit-event-exports/operations/{id})
- `AuditEventExportService_Get` (GET /audit/v2/audit-event-exports/{id})
- `AuditEventStreamService_List` (GET /audit/v2/audit-event-streams)
- `AuditEventStreamService_GetByName` (GET /audit/v2/audit-event-streams/get-by-name)
- `nebius_audit_v2_AuditEventStreamService_OperationService_List` (GET /audit/v2/audit-event-streams/operations)
- `nebius_audit_v2_AuditEventStreamService_OperationService_Get` (GET /audit/v2/audit-event-streams/operations/{id})
- `AuditEventStreamService_Get` (GET /audit/v2/audit-event-streams/{id})

### Service accounts

The list of service accounts in each project. The collector finds a service account through its keys and group memberships.

- `ServiceAccountService_List` (GET /iam/v1/service-accounts)
- `ServiceAccountService_GetByName` (GET /iam/v1/service-accounts/get-by-name)
- `nebius_iam_v1_ServiceAccountService_OperationService_List` (GET /iam/v1/service-accounts/operations)
- `nebius_iam_v1_ServiceAccountService_OperationService_Get` (GET /iam/v1/service-accounts/operations/{id})
- `ServiceAccountService_Get` (GET /iam/v1/service-accounts/{id})

## Left out as irrelevant

- **Another read of what the collector lists: one item by ID or name, the same list in another API version or by another parent, or the status of a change in progress.** `DiskSnapshotService_GetByName`, `DiskSnapshotService_ListAggregated`, `DiskSnapshotService_ListByDisk`, `nebius_compute_v1_DiskSnapshotService_OperationService_List`, `nebius_compute_v1_DiskSnapshotService_OperationService_Get`, `DiskSnapshotService_Get`, `DiskService_GetByName`, `DiskService_ListAggregated`, `DiskService_ListOperationsByParent`, `nebius_compute_v1_DiskService_OperationService_List`, `nebius_compute_v1_DiskService_OperationService_Get`, `DiskService_Get`, `AccessKeyService_List`, `AccessKeyService_GetByAwsId`, `AccessKeyService_GetById`, `AccessKeyService_ListByAccount`, `nebius_iam_v1_AccessKeyService_OperationService_List`, `nebius_iam_v1_AccessKeyService_OperationService_Get`, `nebius_iam_v1_AccessPermitService_OperationService_List`, `nebius_iam_v1_AccessPermitService_OperationService_Get`, `AccessPermitService_Get`, `AuthPublicKeyService_GetByName`, `AuthPublicKeyService_ListByAccount`, `nebius_iam_v1_AuthPublicKeyService_OperationService_List`, `nebius_iam_v1_AuthPublicKeyService_OperationService_Get`, `AuthPublicKeyService_Get`, `nebius_iam_v1_FederationUserService_OperationService_List`, `nebius_iam_v1_FederationUserService_OperationService_Get`, `FederationService_GetByName`, `nebius_iam_v1_FederationService_OperationService_List`, `nebius_iam_v1_FederationService_OperationService_Get`, `FederationService_Get`, `GroupMembershipService_ListMemberOf`, `nebius_iam_v1_GroupMembershipService_OperationService_List`, `nebius_iam_v1_GroupMembershipService_OperationService_Get`, `GroupMembershipService_Get`, `GroupService_GetByName`, `nebius_iam_v1_GroupService_OperationService_List`, `nebius_iam_v1_GroupService_OperationService_Get`, `GroupService_Get`, `ProjectService_List`, `ProjectService_GetByName`, `nebius_iam_v1_ProjectService_OperationService_List`, `nebius_iam_v1_ProjectService_OperationService_Get`, `ProjectService_Get`, `StaticKeyService_GetByName`, `nebius_iam_v1_StaticKeyService_OperationService_List`, `nebius_iam_v1_StaticKeyService_OperationService_Get`, `StaticKeyService_Get`, `nebius_iam_v1_TenantUserAccountService_OperationService_List`, `nebius_iam_v1_TenantUserAccountService_OperationService_Get`, `TenantUserAccountService_Get`, `TenantService_List`, `AccessKeyService_GetByAwsId`, `AccessKeyService_GetByName`, `AccessKeyService_ListByAccount`, `nebius_iam_v2_AccessKeyService_OperationService_List`, `nebius_iam_v2_AccessKeyService_OperationService_Get`, `AccessKeyService_Get`, `ProjectService_GetByName`, `nebius_iam_v2_ProjectService_OperationService_List`, `nebius_iam_v2_ProjectService_OperationService_Get`, `ProjectService_Get`, `TenantService_List`, `TenantService_GetByName`, `nebius_iam_v2_TenantService_OperationService_List`, `nebius_iam_v2_TenantService_OperationService_Get`, `TenantService_Get`, `ClusterService_GetByName`, `ClusterService_ListAggregated`, `nebius_mk8s_v1_ClusterService_OperationService_List`, `nebius_mk8s_v1_ClusterService_OperationService_Get`, `ClusterService_Get`, `ClusterService_List`, `ClusterService_GetByName`, `ClusterService_ListControlPlaneVersions`, `nebius_mk8s_v1alpha1_ClusterService_OperationService_List`, `nebius_mk8s_v1alpha1_ClusterService_OperationService_Get`, `ClusterService_Get`, `BackupService_List`, `BackupService_Get`, `BackupService_ListAggregated`, `nebius_msp_postgresql_v1alpha1_BackupService_OperationService_List`, `nebius_msp_postgresql_v1alpha1_BackupService_OperationService_Get`, `ClusterService_GetByName`, `ClusterService_GetForBackup`, `ClusterService_ListAggregated`, `nebius_msp_postgresql_v1alpha1_ClusterService_OperationService_List`, `nebius_msp_postgresql_v1alpha1_ClusterService_OperationService_Get`, `ClusterService_Get`, `BucketService_GetByName`, `BucketService_ListAggregated`, `BucketService_ListWithFilter`, `BucketService_ListWithFilterAggregated`, `nebius_storage_v1_BucketService_OperationService_List`, `nebius_storage_v1_BucketService_OperationService_Get`, `BucketService_Get`, `SecurityGroupService_GetByName`, `SecurityGroupService_ListAggregated`, `SecurityGroupService_ListByNetwork`, `nebius_vpc_v1_SecurityGroupService_OperationService_List`, `nebius_vpc_v1_SecurityGroupService_OperationService_Get`, `SecurityGroupService_Get`, `SecurityRuleService_GetByName`, `nebius_vpc_v1_SecurityRuleService_OperationService_List`, `nebius_vpc_v1_SecurityRuleService_OperationService_Get`, `SecurityRuleService_Get`
- **Secret values: an access key's secret and a secret's payload, which the collector never reads.** `AccessKeyService_GetSecretOnce`, `AccessKeyService_GetSecret`, `PayloadService_Get`, `PayloadService_GetByKey`, `PayloadService_Get`, `PayloadService_GetByKey`
- **Names and email addresses the collector already reads from the tenant's list of users.** `GroupMembershipService_GetWithAttributes`, `GroupMembershipService_ListMembersWithAttributes`, `TenantUserAccountWithAttributesService_Get`
- **The signed-in caller's own profile.** `ProfileService_Get`
- **Billing, prices, capacity and quotas.** `PricingPolicyService_List`, `PricingPolicyService_GetByName`, `nebius_billing_v1_PricingPolicyService_OperationService_List`, `nebius_billing_v1_PricingPolicyService_OperationService_Get`, `PricingPolicyService_Get`, `OneTimeExportService_List`, `nebius_billing_v1alpha1_OneTimeExportService_OperationService_List`, `nebius_billing_v1alpha1_OneTimeExportService_OperationService_Get`, `OneTimeExportService_Get`, `SpotPriceService_List`, `SpotPriceService_ListSeries`, `CapacityAllowanceService_List`, `CapacityAllowanceService_GetByParentAndCapacityBlockGroup`, `CapacityAllowanceService_ListByCapacityBlockGroup`, `nebius_capacity_v1_CapacityAllowanceService_OperationService_List`, `nebius_capacity_v1_CapacityAllowanceService_OperationService_Get`, `CapacityAllowanceService_Get`, `CapacityBlockGroupService_List`, `CapacityBlockGroupService_GetByResourceAffinity`, `CapacityBlockGroupService_ListResources`, `CapacityBlockGroupService_Get`, `CapacityIntervalService_List`, `CapacityIntervalService_Get`, `ResourceAdviceService_List`, `QuotaAllowanceService_List`, `QuotaAllowanceService_GetByName`, `nebius_quotas_v1_QuotaAllowanceService_OperationService_List`, `nebius_quotas_v1_QuotaAllowanceService_OperationService_Get`, `QuotaAllowanceService_Get`
- **Nebius's catalogs: hardware platforms, public images, Kubernetes versions and logging agent versions.** `HardwareService_List`, `ImageService_GetLatestByFamily`, `ImageService_ListPublic`, `PlatformService_List`, `PlatformService_GetByName`, `PlatformService_ListAggregated`, `VersionService_GetVersion`, `ClusterService_ListControlPlaneVersions`, `NodeGroupService_GetCompatibilityMatrix`
- **Maintenance that Nebius schedules on its own hardware.** `MaintenanceService_GetByInstance`, `MaintenanceService_ListActive`, `MaintenanceService_ListActiveAggregated`, `MaintenanceService_List`, `MaintenanceService_GetByResource`, `MaintenanceService_ListActive`, `MaintenanceService_ListActiveByResource`, `MaintenanceService_ListByResource`, `MaintenanceService_Get`, `InfrastructureMaintenanceService_List`, `InfrastructureMaintenanceService_Get`, `InfrastructureMaintenanceService_History`, `MaintenanceService_List`, `MaintenanceService_Get`

## Outside the description

- nebius.token.exchange (POST /oauth2/token/exchange): The sign-in: the collector exchanges a JWT signed with the service account's key for an access token at auth.eu.nebius.com, which the API description does not cover

Generated by `epack sdk surface` from `docs/surface.yaml` and the collector's recordings. Edit the verdicts there, then run `epack sdk surface --write`.
