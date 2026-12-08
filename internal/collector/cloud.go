package collector

import (
	"fmt"
	"slices"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-nebius/internal/nebius"
)

// Logging says whether Audit Logs answers in each region the tenant's
// projects are in. Nebius's Audit Logs can't be turned off, so a region that
// answers is logged; a region with no event in the last day still answers.
type Logging struct {
	// AuditLogEnabled is left out, with a gap, when no region answers.
	AuditLogEnabled *bool `json:"audit_log_enabled,omitempty"`
	// AuditLogAllRegions is left out, with a partial gap, when some region's
	// read fails.
	AuditLogAllRegions *bool       `json:"audit_log_all_regions,omitempty"`
	Regions            []RegionRow `json:"regions"`
}

// RegionRow is one region's answer. EventsFound is left out, with a gap,
// when the region's read fails.
type RegionRow struct {
	Region      string `json:"region"`
	EventsFound *bool  `json:"events_found,omitempty"`
}

// ProjectRow is one configured project and what it holds.
type ProjectRow struct {
	ID string `json:"id"`
	// Region is left out, with a gap, when the projects could not be listed.
	Region   string    `json:"region,omitempty"`
	Storage  *Storage  `json:"storage,omitempty"`
	Network  *Network  `json:"network,omitempty"`
	Database *Database `json:"database,omitempty"`
	// Kubernetes and Disks are availability details with no rollup.
	Kubernetes []K8sRow  `json:"kubernetes_clusters,omitzero"`
	Disks      []DiskRow `json:"disks,omitzero"`
}

// Storage rolls up a project's buckets.
type Storage struct {
	BucketCount          int         `json:"bucket_count"`
	AnonymousAccessCount int         `json:"anonymous_access_count"`
	Buckets              []BucketRow `json:"buckets"`
}

// BucketRow is one bucket.
type BucketRow struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	AnonymousAccess    bool   `json:"anonymous_access"`
	VersioningPolicy   string `json:"versioning_policy"`
	ObjectAuditLogging string `json:"object_audit_logging"`
}

// Network rolls up a project's security groups.
type Network struct {
	SecurityGroupCount int                `json:"security_group_count"`
	SSHOpenCount       int                `json:"ssh_open_count"`
	RDPOpenCount       int                `json:"rdp_open_count"`
	SecurityGroups     []SecurityGroupRow `json:"security_groups"`
}

// SecurityGroupRow is one security group.
type SecurityGroupRow struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Default bool   `json:"default"`
	SSHOpen bool   `json:"ssh_open"`
	RDPOpen bool   `json:"rdp_open"`
}

// Database rolls up a project's Managed PostgreSQL clusters.
type Database struct {
	ClusterCount      int          `json:"cluster_count"`
	PublicAccessCount int          `json:"public_access_count"`
	RetentionDaysMin  *int         `json:"retention_days_min"`
	Clusters          []ClusterRow `json:"clusters"`
}

// ClusterRow is one PostgreSQL cluster.
type ClusterRow struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	PublicAccess  bool    `json:"public_access"`
	Hosts         int     `json:"hosts"`
	RetentionDays int     `json:"retention_days"`
	Backups       int     `json:"backups"`
	LastBackupAt  *string `json:"last_backup_at"`
}

// K8sRow is one Managed Kubernetes control plane.
type K8sRow struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	EtcdClusterSize int    `json:"etcd_cluster_size"`
}

// DiskRow is one disk and its snapshots.
type DiskRow struct {
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Type           string  `json:"type"`
	Snapshots      int     `json:"snapshots"`
	LastSnapshotAt *string `json:"last_snapshot_at"`
}

// readLogging asks Audit Logs for one event in each region. A region whose
// read fails has its row's events_found left out and leaves
// audit_log_all_regions out, and when none answers, audit_log_enabled too.
func readLogging(ctx componentsdk.CollectorContext, client *nebius.Client, gaps gapLog, tenant string, projects []nebius.Project, now time.Time) *Logging {
	var regions []string
	for _, p := range projects {
		if !slices.Contains(regions, p.Region) {
			regions = append(regions, p.Region)
		}
	}
	slices.Sort(regions)
	out := &Logging{Regions: []RegionRow{}}
	answered := 0
	var firstErr error
	for i, region := range regions {
		row := RegionRow{Region: region}
		found, err := client.AuditEventsAnswer(ctx.Context(), tenant, region, now)
		if err != nil {
			gaps.notCollected(err, fmt.Sprintf("/logging/regions/%d/events_found", i))
			if firstErr == nil {
				firstErr = err
			}
		} else {
			answered++
			row.EventsFound = &found
		}
		out.Regions = append(out.Regions, row)
	}
	if firstErr != nil {
		if answered == 0 {
			gaps.notCollected(firstErr, "/logging/audit_log_enabled")
			gaps.partial(len(regions), firstErr, "/logging/audit_log_all_regions")
			return out
		}
		gaps.partial(len(regions)-answered, firstErr, "/logging/audit_log_all_regions")
		enabled := true
		out.AuditLogEnabled = &enabled
		return out
	}
	out.AuditLogEnabled, out.AuditLogAllRegions = new(true), new(true)
	return out
}

// readProject reads one configured project's buckets, security groups,
// PostgreSQL clusters, Kubernetes clusters and disks. Each part left out has
// a gap of its own.
func readProject(ctx componentsdk.CollectorContext, client *nebius.Client, gaps gapLog, index int, project nebius.Project) ProjectRow {
	row := ProjectRow{ID: project.ID, Region: project.Region}
	at := func(part string) string { return fmt.Sprintf("/projects/%d/%s", index, part) }

	if buckets, err := client.ListBuckets(ctx.Context(), project.ID); err != nil {
		gaps.notCollected(err, at("storage"))
	} else {
		row.Storage = storage(buckets)
	}
	if groups, err := client.ListSecurityGroups(ctx.Context(), project.ID); err != nil {
		gaps.notCollected(err, at("network"))
	} else if net, err := network(groups); err != nil {
		gaps.notCollected(err, at("network"))
	} else {
		row.Network = net
	}
	if clusters, err := client.ListPostgresClusters(ctx.Context(), project.ID); err != nil {
		gaps.notCollected(err, at("database"))
	} else {
		row.Database = database(clusters)
	}
	if clusters, err := client.ListK8sClusters(ctx.Context(), project.ID); err != nil {
		gaps.notCollected(err, at("kubernetes_clusters"))
	} else {
		row.Kubernetes = make([]K8sRow, len(clusters))
		for i, c := range clusters {
			row.Kubernetes[i] = K8sRow{ID: c.ID, Name: c.Name, EtcdClusterSize: c.EtcdSize}
		}
	}
	if disks, err := client.ListDisks(ctx.Context(), project.ID); err != nil {
		gaps.notCollected(err, at("disks"))
	} else {
		row.Disks = make([]DiskRow, len(disks))
		for i, d := range disks {
			row.Disks[i] = DiskRow{ID: d.ID, Name: d.Name, Type: d.Type, Snapshots: d.Snapshots, LastSnapshotAt: timeOrNil(d.LastSnapshotAt)}
		}
	}
	return row
}

func storage(buckets []nebius.Bucket) *Storage {
	out := &Storage{BucketCount: len(buckets), Buckets: make([]BucketRow, len(buckets))}
	for i, b := range buckets {
		if b.AnonymousAccess {
			out.AnonymousAccessCount++
		}
		out.Buckets[i] = BucketRow{ID: b.ID, Name: b.Name, AnonymousAccess: b.AnonymousAccess, VersioningPolicy: b.VersioningPolicy, ObjectAuditLogging: b.ObjectAuditLogging}
	}
	return out
}

func database(clusters []nebius.PostgresCluster) *Database {
	out := &Database{ClusterCount: len(clusters), Clusters: make([]ClusterRow, len(clusters))}
	for i, c := range clusters {
		if c.PublicAccess {
			out.PublicAccessCount++
		}
		if out.RetentionDaysMin == nil || c.RetentionDays < *out.RetentionDaysMin {
			days := c.RetentionDays
			out.RetentionDaysMin = &days
		}
		out.Clusters[i] = ClusterRow{ID: c.ID, Name: c.Name, PublicAccess: c.PublicAccess, Hosts: c.Hosts, RetentionDays: c.RetentionDays, Backups: c.Backups, LastBackupAt: timeOrNil(c.LastBackupAt)}
	}
	return out
}

// The ports and source ranges a security group is open to the world on.
const (
	sshPort = 22
	rdpPort = 3389
	anyIPv4 = "0.0.0.0/0"
	anyIPv6 = "::/0"
)

// network counts the security groups open to SSH and RDP from any address.
func network(groups []nebius.SecurityGroup) (*Network, error) {
	out := &Network{SecurityGroupCount: len(groups), SecurityGroups: make([]SecurityGroupRow, len(groups))}
	for i, g := range groups {
		ssh, err := openToWorld(g, sshPort)
		if err != nil {
			return nil, err
		}
		rdp, err := openToWorld(g, rdpPort)
		if err != nil {
			return nil, err
		}
		if ssh {
			out.SSHOpenCount++
		}
		if rdp {
			out.RDPOpenCount++
		}
		out.SecurityGroups[i] = SecurityGroupRow{ID: g.ID, Name: g.Name, Default: g.Default, SSHOpen: ssh, RDPOpen: rdp}
	}
	return out, nil
}

// openToWorld reports whether g lets TCP traffic to port in from any
// address: an ALLOW ingress rule for TCP or any protocol, covering the port
// or every port, from no source at all, which Nebius reads as any address,
// or from 0.0.0.0/0 or ::/0. The sandbox holds no DENY ingress rule, so how
// Nebius weighs one against an ALLOW is unrecorded, and a group with one is
// left out rather than guessed.
func openToWorld(g nebius.SecurityGroup, port int) (bool, error) {
	open := false
	for _, r := range g.Rules {
		switch r.Direction {
		case nebius.RuleEgress:
			continue
		case nebius.RuleIngress:
		default:
			return false, notRead("a security rule's direction is %q, which the collector doesn't recognize", r.Direction)
		}
		switch r.Access {
		case nebius.RuleAllow:
		case nebius.RuleDeny:
			return false, notRead("a security group holds a DENY ingress rule, which the collector can't weigh yet")
		default:
			return false, notRead("a security rule's access is %q, which the collector doesn't recognize", r.Access)
		}
		switch r.Protocol {
		case nebius.RuleTCP, nebius.RuleAny:
		case nebius.RuleUDP, nebius.RuleICMP:
			continue
		default:
			return false, notRead("a security rule's protocol is %q, which the collector doesn't recognize", r.Protocol)
		}
		if len(r.Ports) > 0 && !slices.Contains(r.Ports, port) {
			continue
		}
		anySource := len(r.SourceCIDRs) == 0 && r.SourceGroup == ""
		if anySource || slices.Contains(r.SourceCIDRs, anyIPv4) || slices.Contains(r.SourceCIDRs, anyIPv6) {
			open = true
		}
	}
	return open, nil
}

func timeOrNil(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.Format(time.RFC3339)
	return &s
}
