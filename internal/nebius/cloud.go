package nebius

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"
)

// Bucket is an Object Storage bucket. Nebius leaves
// status.anonymousAccessEnabled out unless it is true, as the recording
// shows, so a missing field means anonymous access is off.
type Bucket struct {
	ID                 string
	Name               string
	AnonymousAccess    bool
	VersioningPolicy   string
	ObjectAuditLogging string
}

// ListBuckets lists project's buckets.
func (c *Client) ListBuckets(ctx context.Context, project string) ([]Bucket, error) {
	buckets, _, err := listOf(ctx, c, OpListBuckets, url.Values{"parentId": {project}}, func(item Resource) (Bucket, error) {
		var spec struct {
			VersioningPolicy   string `json:"versioningPolicy"`
			ObjectAuditLogging string `json:"objectAuditLogging"`
		}
		var status struct {
			AnonymousAccessEnabled *bool `json:"anonymousAccessEnabled"`
		}
		if item.Metadata.ID == "" || json.Unmarshal(item.Spec, &spec) != nil || json.Unmarshal(item.Status, &status) != nil {
			return Bucket{}, invalidResponse(OpListBuckets, "lists a bucket with no metadata.id, spec or status")
		}
		return Bucket{ID: item.Metadata.ID, Name: item.Metadata.Name, AnonymousAccess: status.AnonymousAccessEnabled != nil && *status.AnonymousAccessEnabled,
			VersioningPolicy: spec.VersioningPolicy, ObjectAuditLogging: spec.ObjectAuditLogging}, nil
	})
	return buckets, err
}

// SecurityGroup is a VPC security group with its rules.
type SecurityGroup struct {
	ID      string
	Name    string
	Default bool
	Rules   []Rule
}

// Rule is a security rule as Nebius applies it, read from its status.
type Rule struct {
	Direction string
	Access    string
	Protocol  string
	// Ports is empty when the rule covers every port.
	Ports []int
	// SourceCIDRs and SourceGroup are both empty when the rule admits any
	// source, which Nebius sends as "source": {}.
	SourceCIDRs []string
	SourceGroup string
	Priority    int
}

// A rule's direction, access and protocol, as Nebius names them.
const (
	RuleIngress = "INGRESS"
	RuleEgress  = "EGRESS"

	RuleAllow = "ALLOW"
	RuleDeny  = "DENY"

	RuleTCP  = "TCP"
	RuleUDP  = "UDP"
	RuleICMP = "ICMP"
	RuleAny  = "ANY"
)

// ListSecurityGroups lists project's security groups, with each group's
// rules read by a call of its own.
func (c *Client) ListSecurityGroups(ctx context.Context, project string) ([]SecurityGroup, error) {
	groups, _, err := listOf(ctx, c, OpListSecurityGroups, url.Values{"parentId": {project}}, func(item Resource) (SecurityGroup, error) {
		var status struct {
			Default bool `json:"default"`
		}
		if item.Metadata.ID == "" || json.Unmarshal(item.Status, &status) != nil {
			return SecurityGroup{}, invalidResponse(OpListSecurityGroups, "lists a security group with no metadata.id or status")
		}
		return SecurityGroup{ID: item.Metadata.ID, Name: item.Metadata.Name, Default: status.Default}, nil
	})
	if err != nil {
		return nil, err
	}
	for i := range groups {
		if groups[i].Rules, _, err = listOf(ctx, c, OpListSecurityRules, url.Values{"parentId": {groups[i].ID}}, parseRule); err != nil {
			return nil, err
		}
	}
	return groups, nil
}

func parseRule(item Resource) (Rule, error) {
	var spec struct {
		Access   string `json:"access"`
		Protocol string `json:"protocol"`
	}
	var status struct {
		Direction string `json:"direction"`
		Source    *struct {
			CIDRs         []string `json:"cidrs"`
			SecurityGroup string   `json:"securityGroupId"`
		} `json:"source"`
		Destination *struct {
			Ports []int `json:"ports"`
		} `json:"destination"`
		EffectivePriority *int `json:"effectivePriority"`
	}
	if json.Unmarshal(item.Spec, &spec) != nil || json.Unmarshal(item.Status, &status) != nil ||
		spec.Access == "" || spec.Protocol == "" || status.Direction == "" || status.EffectivePriority == nil {
		return Rule{}, invalidResponse(OpListSecurityRules, "lists a rule with no spec.access, spec.protocol, status.direction or status.effectivePriority")
	}
	rule := Rule{Direction: status.Direction, Access: spec.Access, Protocol: spec.Protocol, Priority: *status.EffectivePriority}
	if status.Direction == RuleIngress {
		if status.Source == nil {
			return Rule{}, invalidResponse(OpListSecurityRules, "lists an ingress rule with no status.source")
		}
		rule.SourceCIDRs, rule.SourceGroup = status.Source.CIDRs, status.Source.SecurityGroup
	}
	if status.Destination != nil {
		rule.Ports = status.Destination.Ports
	}
	return rule, nil
}

// PostgresCluster is a Managed PostgreSQL cluster. Nebius leaves
// spec.config.publicAccess out unless it is true, as the recording shows.
type PostgresCluster struct {
	ID            string
	Name          string
	PublicAccess  bool
	Hosts         int
	RetentionDays int
	Backups       int
	LastBackupAt  time.Time
}

// ListPostgresClusters lists project's PostgreSQL clusters, each with its
// backups read by a call of its own.
func (c *Client) ListPostgresClusters(ctx context.Context, project string) ([]PostgresCluster, error) {
	clusters, _, err := listOf(ctx, c, OpListPostgresClusters, url.Values{"parentId": {project}}, parsePostgresCluster)
	if err != nil {
		return nil, err
	}
	for i := range clusters {
		backups, err := c.listBackups(ctx, clusters[i].ID)
		if err != nil {
			return nil, err
		}
		clusters[i].Backups = len(backups)
		for _, b := range backups {
			if b.After(clusters[i].LastBackupAt) {
				clusters[i].LastBackupAt = b
			}
		}
	}
	return clusters, nil
}

func parsePostgresCluster(item Resource) (PostgresCluster, error) {
	var spec struct {
		Backup struct {
			RetentionPolicy string `json:"retentionPolicy"`
		} `json:"backup"`
		Config struct {
			PublicAccess *bool `json:"publicAccess"`
			Template     struct {
				Hosts struct {
					Count json.Number `json:"count"`
				} `json:"hosts"`
			} `json:"template"`
		} `json:"config"`
	}
	if item.Metadata.ID == "" || json.Unmarshal(item.Spec, &spec) != nil {
		return PostgresCluster{}, invalidResponse(OpListPostgresClusters, "lists a cluster with no metadata.id or spec")
	}
	hosts, err := strconv.Atoi(spec.Config.Template.Hosts.Count.String())
	if err != nil {
		return PostgresCluster{}, invalidResponse(OpListPostgresClusters, "lists a cluster with no spec.config.template.hosts.count")
	}
	policy := spec.Backup.RetentionPolicy
	if policy == "" {
		return PostgresCluster{}, invalidResponse(OpListPostgresClusters, "lists a cluster with no spec.backup.retentionPolicy")
	}
	days, ok := strings.CutSuffix(policy, "d")
	n, err := strconv.Atoi(days)
	if !ok || err != nil {
		return PostgresCluster{}, notRead("%s: a retention policy is %q, which the collector doesn't read as days", OpListPostgresClusters, policy)
	}
	return PostgresCluster{ID: item.Metadata.ID, Name: item.Metadata.Name, Hosts: hosts, RetentionDays: n,
		PublicAccess: spec.Config.PublicAccess != nil && *spec.Config.PublicAccess}, nil
}

// listBackups lists when each of cluster's backups finished. A backup has
// no metadata, so it is read from the list's raw items.
func (c *Client) listBackups(ctx context.Context, cluster string) ([]time.Time, error) {
	answer, resp, err := c.listRaw(ctx, OpListPostgresBackups, url.Values{"clusterId": {cluster}})
	if err != nil {
		return nil, err
	}
	finished := make([]time.Time, len(answer))
	for i, raw := range answer {
		var b struct {
			CreationFinish string `json:"creationFinish"`
		}
		var perr error
		if perr = json.Unmarshal(raw, &b); perr == nil {
			finished[i], perr = time.Parse(time.RFC3339Nano, b.CreationFinish)
		}
		if perr != nil {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListPostgresBackups, "lists a backup with no creationFinish"))
		}
	}
	return finished, nil
}

// K8sCluster is a Managed Kubernetes cluster's control plane.
type K8sCluster struct {
	ID       string
	Name     string
	EtcdSize int
}

// ListK8sClusters lists project's Managed Kubernetes clusters.
func (c *Client) ListK8sClusters(ctx context.Context, project string) ([]K8sCluster, error) {
	clusters, _, err := listOf(ctx, c, OpListK8sClusters, url.Values{"parentId": {project}}, func(item Resource) (K8sCluster, error) {
		var status struct {
			ControlPlane struct {
				EtcdClusterSize json.Number `json:"etcdClusterSize"`
			} `json:"controlPlane"`
		}
		if item.Metadata.ID == "" || json.Unmarshal(item.Status, &status) != nil {
			return K8sCluster{}, invalidResponse(OpListK8sClusters, "lists a cluster with no metadata.id or status")
		}
		size, err := strconv.Atoi(status.ControlPlane.EtcdClusterSize.String())
		if err != nil {
			return K8sCluster{}, invalidResponse(OpListK8sClusters, "lists a cluster with no status.controlPlane.etcdClusterSize")
		}
		return K8sCluster{ID: item.Metadata.ID, Name: item.Metadata.Name, EtcdSize: size}, nil
	})
	return clusters, err
}

// Disk is a Compute disk with the snapshots taken of it.
type Disk struct {
	ID             string
	Name           string
	Type           string
	Snapshots      int
	LastSnapshotAt time.Time
}

// snapshot is a disk snapshot: the disk it was taken of, and when.
type snapshot struct {
	diskID  string
	created time.Time
}

// ListDisks lists project's disks and matches each project snapshot to the
// disk it was taken of.
func (c *Client) ListDisks(ctx context.Context, project string) ([]Disk, error) {
	disks, _, err := listOf(ctx, c, OpListDisks, url.Values{"parentId": {project}}, func(item Resource) (Disk, error) {
		var spec struct {
			Type string `json:"type"`
		}
		if item.Metadata.ID == "" || json.Unmarshal(item.Spec, &spec) != nil || spec.Type == "" {
			return Disk{}, invalidResponse(OpListDisks, "lists a disk with no metadata.id or spec.type")
		}
		return Disk{ID: item.Metadata.ID, Name: item.Metadata.Name, Type: spec.Type}, nil
	})
	if err != nil {
		return nil, err
	}
	snapshots, _, err := listOf(ctx, c, OpListDiskSnapshots, url.Values{"parentId": {project}}, func(item Resource) (snapshot, error) {
		var spec struct {
			SourceDiskID string `json:"sourceDiskId"`
		}
		created, perr := time.Parse(time.RFC3339Nano, item.Metadata.CreatedAt)
		if json.Unmarshal(item.Spec, &spec) != nil || spec.SourceDiskID == "" || perr != nil {
			return snapshot{}, invalidResponse(OpListDiskSnapshots, "lists a snapshot with no spec.sourceDiskId or metadata.createdAt")
		}
		return snapshot{diskID: spec.SourceDiskID, created: created}, nil
	})
	if err != nil {
		return nil, err
	}
	index := make(map[string]int, len(disks))
	for i, d := range disks {
		index[d.ID] = i
	}
	for _, s := range snapshots {
		if i, ok := index[s.diskID]; ok {
			disks[i].Snapshots++
			if s.created.After(disks[i].LastSnapshotAt) {
				disks[i].LastSnapshotAt = s.created
			}
		}
	}
	return disks, nil
}

// AuditEventsAnswer reports whether Audit Logs holds an event of the last
// day in region, reading only the first. The read succeeding shows the key
// can read the region's events.
func (c *Client) AuditEventsAnswer(ctx context.Context, tenant, region string, now time.Time) (bool, error) {
	return c.anyItem(ctx, OpListAuditEvents, url.Values{
		"parentId": {tenant},
		"region":   {region},
		"start":    {now.Add(-24 * time.Hour).Format(time.RFC3339)},
		"end":      {now.Format(time.RFC3339)},
	})
}
