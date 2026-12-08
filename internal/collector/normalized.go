package collector

import (
	"encoding/json"
	"fmt"

	"github.com/locktivity/epack/componentsdk"
)

// The normalized files' schema IDs and paths, the ones
// componentsdk.ArtifactPath gives. The paths are constants, since epack sdk
// map finds the code behind an artifact only from a constant path.
const (
	accessSchema = "evidencepack/access-posture@v1"
	accessPath   = "artifacts/nebius.access-posture.json"
	cloudSchema  = "evidencepack/cloud-posture@v1"
	cloudPath    = "artifacts/nebius.cloud-posture.json"
	// accessProvider names Nebius in access-posture, which takes any name;
	// cloud-posture lists its providers, and Nebius is other.
	accessProvider = "nebius"
	cloudProvider  = "other"
)

// pct is a percentage that is either read, holding a value or null for an
// empty population, or not read, and then left out with a gap.
type pct struct {
	Value *int
	Read  bool
}

func (p pct) IsZero() bool                 { return !p.Read }
func (p pct) MarshalJSON() ([]byte, error) { return json.Marshal(p.Value) }

func percent(n, total int, rounding componentsdk.Rounding) pct {
	return pct{Value: componentsdk.Percent(n, total, rounding), Read: true}
}

// The reasons a normalized value is left out because Nebius doesn't report
// it.
const (
	noSignInSetting = "Nebius has no setting that requires SSO or MFA, and leaves MFA to the identity provider or the social login."
	noSCIM          = "A Nebius federation creates users at their first sign-in, which is not SCIM provisioning."
	noGuests        = "Nebius has no guest or outside-collaborator kind of tenant user."
	noMFA           = "Nebius reports no member's MFA: it leaves MFA to the identity provider or the social login."
	noApps          = "Nebius has no third-party app grants."
	noEncryption    = "Nebius encrypts buckets and network SSDs at the platform, as its docs say, and reports no encryption setting on a bucket or a PostgreSQL cluster."
	noNetworkLimit  = "Nebius reports no network restriction on a bucket: every bucket answers at the region's public storage endpoint."
	noZones         = "Nebius documents no availability zones, and a PostgreSQL cluster reports only its host count."
	noThreats       = "Nebius has no threat detection service."
	noSignIns       = "Audit Logs holds each member's activity, but a day of it ran to thousands of events across ten regions, so the collector doesn't read 90 days of it."
)

// AccessPosture is the evidencepack/access-posture@v1 file: who can reach
// the tenant and how. Counts are copied from the detailed artifact at the
// audit level; shares and presence flags are computed from them.
type AccessPosture struct {
	SchemaVersion string             `json:"schema_version"`
	CollectedAt   string             `json:"collected_at"`
	Provider      string             `json:"provider"`
	SystemType    string             `json:"system_type"`
	Members       *AccessMembers     `json:"members,omitempty"`
	Admins        *AccessAdmins      `json:"admins,omitempty"`
	SignIn        *AccessSignIn      `json:"sign_in,omitempty"`
	Root          *AccessRoot        `json:"root"`
	Credentials   *AccessCredentials `json:"credentials,omitempty"`
}

type AccessSignIn struct {
	SSOConfigured *bool `json:"sso_configured,omitempty"`
}

type AccessMembers struct {
	MembersPresent      *bool `json:"members_present,omitempty"`
	MemberCount         *int  `json:"member_count,omitempty"`
	SSOMemberCount      *int  `json:"sso_member_count,omitempty"`
	SSOCoveragePct      pct   `json:"sso_coverage_pct,omitzero"`
	LocalMembersPresent *bool `json:"local_members_present,omitempty"`
	LocalMemberCount    *int  `json:"local_member_count,omitempty"`
}

type AccessAdmins struct {
	AdminsPresent      *bool `json:"admins_present,omitempty"`
	AdminCount         *int  `json:"admin_count,omitempty"`
	AdminSharePct      pct   `json:"admin_share_pct,omitzero"`
	LocalAdminsPresent *bool `json:"local_admins_present,omitempty"`
	LocalAdminCount    *int  `json:"local_admin_count,omitempty"`
}

// AccessRoot says Nebius has no built-in root account: the account that
// creates a tenant is an ordinary member of its admins group.
type AccessRoot struct {
	RootAccountsPresent   bool `json:"root_accounts_present"`
	RootAccountCount      *int `json:"root_account_count,omitempty"`
	RootMFAAccountCount   *int `json:"root_mfa_account_count,omitempty"`
	RootMFACoveragePct    pct  `json:"root_mfa_coverage_pct"`
	RootAccessKeysPresent bool `json:"root_access_keys_present"`
}

type AccessCredentials struct {
	CredentialsPresent             *bool `json:"credentials_present,omitempty"`
	CredentialCount                *int  `json:"credential_count,omitempty"`
	NeverExpiringCredentialCount   *int  `json:"never_expiring_credential_count,omitempty"`
	NeverExpiringPct               pct   `json:"never_expiring_pct,omitzero"`
	RotationOverdueCredentialCount *int  `json:"rotation_overdue_credential_count,omitempty"`
	RotationOverduePct             pct   `json:"rotation_overdue_pct,omitzero"`
	WriteAccessCredentialCount     *int  `json:"write_access_credential_count,omitempty"`
	WriteAccessPct                 pct   `json:"write_access_pct,omitzero"`
	UnrestrictedCredentialCount    *int  `json:"unrestricted_credential_count,omitempty"`
	UnrestrictedPct                pct   `json:"unrestricted_pct,omitzero"`
	UnusedCredentialCount          *int  `json:"unused_credential_count,omitempty"`
	UnusedPct                      pct   `json:"unused_pct,omitzero"`
}

// normalizedSchemaVersion is the version of epack's access-posture and
// cloud-posture schemas the collector writes.
const normalizedSchemaVersion = "1.0.0"

// accessPosture builds the access-posture file from the detailed artifact.
func accessPosture(gaps gapLog, level componentsdk.Level, out *Output) *AccessPosture {
	audit := level.AtLeast(componentsdk.LevelAudit)
	rec := gaps.rec
	p := &AccessPosture{SchemaVersion: normalizedSchemaVersion, CollectedAt: out.CollectedAt, Provider: accessProvider, SystemType: "cloud", Root: noRoot(audit)}
	leaveOut := func(code componentsdk.Code, why string, pointers ...string) {
		leaveOutAt(rec, accessLocation, code, why, pointers...)
	}
	leaveOutAudit := func(code componentsdk.Code, why string, pointers ...string) {
		if audit {
			leaveOut(code, why, pointers...)
		}
	}

	leaveOut(componentsdk.CodeUnsupported, noSignInSetting, "/sign_in/sso_required", "/sign_in/mfa_required")
	leaveOut(componentsdk.CodeUnsupported, noSCIM, "/sign_in/scim_enabled")
	leaveOut(componentsdk.CodeUnsupported, noMFA, "/members/local_mfa_coverage_pct", "/admins/local_admin_mfa_coverage_pct")
	leaveOutAudit(componentsdk.CodeUnsupported, noMFA, "/members/local_mfa_member_count", "/admins/local_mfa_admin_count")
	leaveOut(componentsdk.CodeUnsupported, noGuests, "/members/external_members_present")
	leaveOutAudit(componentsdk.CodeUnsupported, noGuests, "/members/external_member_count")
	leaveOut(componentsdk.CodeNotRead, noSignIns, "/members/inactive_pct")
	leaveOutAudit(componentsdk.CodeNotRead, noSignIns, "/members/inactive_member_count")
	leaveOut(componentsdk.CodeUnsupported, noApps, "/connected_apps")

	if out.SignIn != nil {
		p.SignIn = &AccessSignIn{SSOConfigured: &out.SignIn.SSOConfigured}
	}
	accessMirror(rec, "/sign_in/sso_configured", "/sign_in/sso_configured")
	p.Members = accessMembers(gaps, audit, out.Members)
	p.Admins = accessAdmins(gaps, audit, out.Admins, out.Members)
	p.Credentials = accessCredentials(gaps, audit, out.Credentials)
	return p
}

// accessMembers builds the members section. Its shares are left out with
// the gap that left out what they are computed from.
func accessMembers(gaps gapLog, audit bool, m *Members) *AccessMembers {
	rec := gaps.rec
	if audit {
		accessMirror(rec, "/members/member_count", "/members/member_count")
		accessMirror(rec, "/members/sso_member_count", "/members/sso_member_count")
		accessMirror(rec, "/members/local_member_count", "/members/local_member_count")
	}
	if m == nil {
		err := gaps.errAt("/members")
		for _, f := range []string{"/members/members_present", "/members/sso_coverage_pct", "/members/local_members_present"} {
			rec.NotCollected(accessLocation(f), err)
		}
		return nil
	}
	out := &AccessMembers{MembersPresent: new(m.MemberCount > 0)}
	if m.SSOMemberCount != nil {
		out.SSOCoveragePct = percent(*m.SSOMemberCount, m.MemberCount, componentsdk.RoundDown)
		out.LocalMembersPresent = new(*m.LocalMemberCount > 0)
	} else {
		err := gaps.errAt("/members/sso_member_count")
		rec.NotCollected(accessLocation("/members/sso_coverage_pct"), err)
		rec.NotCollected(accessLocation("/members/local_members_present"), err)
	}
	if audit {
		out.MemberCount = &m.MemberCount
		out.SSOMemberCount, out.LocalMemberCount = m.SSOMemberCount, m.LocalMemberCount
	}
	return out
}

// accessAdmins builds the admins section. The admin share needs the member
// count as well.
func accessAdmins(gaps gapLog, audit bool, a *Admins, members *Members) *AccessAdmins {
	rec := gaps.rec
	if audit {
		accessMirror(rec, "/admins/admin_count", "/admins/admin_count")
		accessMirror(rec, "/admins/local_admin_count", "/admins/local_admin_count")
	}
	if a == nil {
		err := gaps.errAt("/admins")
		for _, f := range []string{"/admins/admins_present", "/admins/admin_share_pct", "/admins/local_admins_present"} {
			rec.NotCollected(accessLocation(f), err)
		}
		return nil
	}
	out := &AccessAdmins{AdminsPresent: new(a.AdminCount > 0)}
	if members != nil {
		out.AdminSharePct = percent(a.AdminCount, members.MemberCount, componentsdk.RoundUp)
	} else {
		rec.NotCollected(accessLocation("/admins/admin_share_pct"), gaps.errAt("/members"))
	}
	if a.LocalAdminCount != nil {
		out.LocalAdminsPresent = new(*a.LocalAdminCount > 0)
	} else {
		rec.NotCollected(accessLocation("/admins/local_admins_present"), gaps.errAt("/admins/local_admin_count"))
	}
	if audit {
		out.AdminCount = &a.AdminCount
		out.LocalAdminCount = a.LocalAdminCount
	}
	return out
}

func accessCredentials(gaps gapLog, audit bool, c *Credentials) *AccessCredentials {
	rec := gaps.rec
	if audit {
		for _, pair := range [][2]string{
			{"credential_count", "credential_count"},
			{"never_expiring_count", "never_expiring_credential_count"},
			{"rotation_overdue_count", "rotation_overdue_credential_count"},
			{"write_access_count", "write_access_credential_count"},
			{"unrestricted_count", "unrestricted_credential_count"},
			{"unused_count", "unused_credential_count"},
		} {
			accessMirror(rec, "/credentials/"+pair[0], "/credentials/"+pair[1])
		}
	}
	if c == nil {
		err := gaps.errAt("/credentials")
		for _, f := range []string{"credentials_present", "never_expiring_pct", "rotation_overdue_pct", "write_access_pct", "unrestricted_pct", "unused_pct"} {
			rec.NotCollected(accessLocation("/credentials/"+f), err)
		}
		return nil
	}
	n := c.CredentialCount
	out := &AccessCredentials{
		CredentialsPresent: new(n > 0),
		NeverExpiringPct:   percent(c.NeverExpiringCount, n, componentsdk.RoundUp),
		RotationOverduePct: percent(c.RotationOverdueCount, n, componentsdk.RoundUp),
		WriteAccessPct:     percent(c.WriteAccessCount, n, componentsdk.RoundUp),
		UnrestrictedPct:    percent(c.UnrestrictedCount, n, componentsdk.RoundUp),
	}
	if c.UnusedCount != nil {
		out.UnusedPct = percent(*c.UnusedCount, n, componentsdk.RoundUp)
	} else {
		rec.NotCollected(accessLocation("/credentials/unused_pct"), gaps.errAt("/credentials/unused_count"))
	}
	if audit {
		out.CredentialCount = &c.CredentialCount
		out.NeverExpiringCredentialCount = &c.NeverExpiringCount
		out.RotationOverdueCredentialCount = &c.RotationOverdueCount
		out.WriteAccessCredentialCount = &c.WriteAccessCount
		out.UnrestrictedCredentialCount = &c.UnrestrictedCount
		out.UnusedCredentialCount = c.UnusedCount
	}
	return out
}

// noRoot is the root section of a system with no built-in root account.
func noRoot(audit bool) *AccessRoot {
	r := &AccessRoot{RootMFACoveragePct: pct{Read: true}}
	if audit {
		r.RootAccountCount, r.RootMFAAccountCount = new(0), new(0)
	}
	return r
}

// CloudPosture is the evidencepack/cloud-posture@v1 file: one account per
// configured project, in the order project_ids lists them.
type CloudPosture struct {
	SchemaVersion        string         `json:"schema_version"`
	CollectedAt          string         `json:"collected_at"`
	Provider             string         `json:"provider"`
	AccountsExpected     *int           `json:"accounts_expected,omitempty"`
	AllAccountsCollected *bool          `json:"all_accounts_collected,omitempty"`
	Accounts             []CloudAccount `json:"accounts"`
}

type CloudAccount struct {
	AccountID string         `json:"account_id,omitempty"`
	Storage   *CloudStorage  `json:"storage,omitempty"`
	Logging   *CloudLogging  `json:"logging,omitempty"`
	Network   *CloudNetwork  `json:"network,omitempty"`
	Database  *CloudDatabase `json:"database,omitempty"`
	Backup    *CloudBackup   `json:"backup,omitempty"`
}

type CloudStorage struct {
	StorageResourcesPresent                 *bool `json:"storage_resources_present,omitempty"`
	StorageResourceCount                    *int  `json:"storage_resource_count,omitempty"`
	PublicAccessBlockedStorageResourceCount *int  `json:"public_access_blocked_storage_resource_count,omitempty"`
	PublicAccessBlockedPct                  pct   `json:"public_access_blocked_pct,omitzero"`
}

type CloudDatabase struct {
	DatabasesPresent                 *bool `json:"databases_present,omitempty"`
	DatabaseCount                    *int  `json:"database_count,omitempty"`
	PublicAccessBlockedDatabaseCount *int  `json:"public_access_blocked_database_count,omitempty"`
	PublicAccessBlockedPct           pct   `json:"public_access_blocked_pct,omitzero"`
}

type CloudNetwork struct {
	SecurityGroupsPresent     *bool `json:"security_groups_present,omitempty"`
	SecurityGroupCount        *int  `json:"security_group_count,omitempty"`
	SSHOpenSecurityGroupCount *int  `json:"ssh_open_security_group_count,omitempty"`
	RDPOpenSecurityGroupCount *int  `json:"rdp_open_security_group_count,omitempty"`
	SSHOpenToWorldPct         pct   `json:"ssh_open_to_world_pct,omitzero"`
	RDPOpenToWorldPct         pct   `json:"rdp_open_to_world_pct,omitzero"`
}

// CloudLogging copies the tenant's Audit Logs values to each project, since
// Audit Logs covers the whole tenant. The cloudtrail names are the schema's
// deprecated aliases.
type CloudLogging struct {
	AuditLogEnabled       *bool `json:"audit_log_enabled,omitempty"`
	AuditLogAllRegions    *bool `json:"audit_log_all_regions,omitempty"`
	CloudtrailEnabled     *bool `json:"cloudtrail_enabled,omitempty"`
	CloudtrailMultiregion *bool `json:"cloudtrail_multiregion,omitempty"`
}

type CloudBackup struct {
	RetentionDaysMin *int `json:"retention_days_min"`
}

// cloudPosture builds the cloud-posture file from the detailed artifact.
func cloudPosture(gaps gapLog, level componentsdk.Level, out *Output) *CloudPosture {
	audit := level.AtLeast(componentsdk.LevelAudit)
	p := &CloudPosture{SchemaVersion: normalizedSchemaVersion, CollectedAt: out.CollectedAt, Provider: cloudProvider, Accounts: make([]CloudAccount, len(out.Projects))}
	// Every configured project answers when it is one of the tenant's: a
	// project that isn't makes this false, and a failed project list leaves
	// it unknown.
	all := true
	var unknown error
	for i, row := range out.Projects {
		refs := accountRefs{gaps: gaps, base: fmt.Sprintf("/accounts/%d", i), from: fmt.Sprintf("/projects/%d", i)}
		acct := &p.Accounts[i]
		if audit {
			acct.AccountID = row.ID
		}
		if err := gaps.errAt(refs.from + "/region"); err != nil {
			if componentsdk.Classify(err) == componentsdk.CodeConfigInvalid {
				all = false
			} else if unknown == nil {
				unknown = err
			}
		}

		refs.leaveOut(componentsdk.CodeUnsupported, noEncryption, "/storage/encryption_pct", "/database/encryption_pct")
		refs.leaveOut(componentsdk.CodeUnsupported, noNetworkLimit, "/storage/network_restricted_pct")
		refs.leaveOut(componentsdk.CodeUnsupported, noThreats, "/threat_detection/enabled")
		if audit {
			refs.leaveOut(componentsdk.CodeUnsupported, noEncryption, "/storage/encrypted_storage_resource_count", "/database/encrypted_database_count")
			refs.leaveOut(componentsdk.CodeUnsupported, noNetworkLimit, "/storage/network_restricted_storage_resource_count")
			refs.leaveOut(componentsdk.CodeUnsupported, noZones, "/database/multi_az_database_count", "/database/multi_az_pct")
		}

		acct.Storage = cloudStorage(refs, audit, row.Storage)
		acct.Network = cloudNetwork(refs, audit, row.Network)
		acct.Database, acct.Backup = cloudDatabase(refs, audit, row.Database)
		acct.Logging = cloudLogging(gaps, out.Logging, refs.base)
	}
	if audit {
		p.AccountsExpected = new(len(out.Projects))
		if unknown != nil {
			gaps.rec.NotCollected(cloudLocation("/all_accounts_collected"), unknown)
		} else {
			p.AllAccountsCollected = &all
		}
	}
	return p
}

// accountRefs ties one cloud-posture account, at base, to the project row it
// is built from, at from.
type accountRefs struct {
	gaps       gapLog
	base, from string
}

// mirror copies the gap on the row's value at f to the account's value at t.
func (r accountRefs) mirror(f, t string) {
	r.gaps.rec.Mirror(location(r.from+f), cloudLocation(r.base+t))
}

// missing leaves the account's values at pointers out with the gap that left
// the row's part out.
func (r accountRefs) missing(part string, pointers ...string) {
	for _, ptr := range pointers {
		r.gaps.rec.NotCollected(cloudLocation(r.base+ptr), r.gaps.errAt(r.from+part))
	}
}

func (r accountRefs) leaveOut(code componentsdk.Code, why string, pointers ...string) {
	leaveOutAt(r.gaps.rec, func(ptr string) componentsdk.Location { return cloudLocation(r.base + ptr) }, code, why, pointers...)
}

func cloudStorage(refs accountRefs, audit bool, s *Storage) *CloudStorage {
	var out *CloudStorage
	if s != nil {
		blocked := s.BucketCount - s.AnonymousAccessCount
		out = &CloudStorage{StorageResourcesPresent: new(s.BucketCount > 0), PublicAccessBlockedPct: percent(blocked, s.BucketCount, componentsdk.RoundDown)}
		if audit {
			out.StorageResourceCount = &s.BucketCount
			out.PublicAccessBlockedStorageResourceCount = &blocked
		}
	} else {
		refs.missing("/storage", "/storage/storage_resources_present", "/storage/public_access_blocked_pct")
		if audit {
			refs.missing("/storage", "/storage/storage_resource_count", "/storage/public_access_blocked_storage_resource_count")
		}
	}
	if audit {
		refs.mirror("/storage/bucket_count", "/storage/storage_resource_count")
	}
	return out
}

func cloudNetwork(refs accountRefs, audit bool, n *Network) *CloudNetwork {
	var out *CloudNetwork
	if n != nil {
		out = &CloudNetwork{
			SecurityGroupsPresent: new(n.SecurityGroupCount > 0),
			SSHOpenToWorldPct:     percent(n.SSHOpenCount, n.SecurityGroupCount, componentsdk.RoundUp),
			RDPOpenToWorldPct:     percent(n.RDPOpenCount, n.SecurityGroupCount, componentsdk.RoundUp),
		}
		if audit {
			out.SecurityGroupCount = &n.SecurityGroupCount
			out.SSHOpenSecurityGroupCount = &n.SSHOpenCount
			out.RDPOpenSecurityGroupCount = &n.RDPOpenCount
		}
	} else {
		refs.missing("/network", "/network/security_groups_present", "/network/ssh_open_to_world_pct", "/network/rdp_open_to_world_pct")
	}
	if audit {
		refs.mirror("/network/security_group_count", "/network/security_group_count")
		refs.mirror("/network/ssh_open_count", "/network/ssh_open_security_group_count")
		refs.mirror("/network/rdp_open_count", "/network/rdp_open_security_group_count")
	}
	return out
}

// cloudDatabase builds the database section, and the backup section, whose
// retention comes from the same clusters.
func cloudDatabase(refs accountRefs, audit bool, d *Database) (*CloudDatabase, *CloudBackup) {
	var out *CloudDatabase
	var backup *CloudBackup
	if d != nil {
		blocked := d.ClusterCount - d.PublicAccessCount
		out = &CloudDatabase{DatabasesPresent: new(d.ClusterCount > 0), PublicAccessBlockedPct: percent(blocked, d.ClusterCount, componentsdk.RoundDown)}
		backup = &CloudBackup{RetentionDaysMin: d.RetentionDaysMin}
		if audit {
			out.DatabaseCount = &d.ClusterCount
			out.PublicAccessBlockedDatabaseCount = &blocked
		}
	} else {
		refs.missing("/database", "/database/databases_present", "/database/public_access_blocked_pct")
		if audit {
			refs.missing("/database", "/database/public_access_blocked_database_count")
		}
	}
	refs.mirror("/database/retention_days_min", "/backup/retention_days_min")
	if audit {
		refs.mirror("/database/cluster_count", "/database/database_count")
	}
	return out, backup
}

// cloudLogging copies the tenant's Audit Logs values to the account at base.
func cloudLogging(gaps gapLog, l *Logging, base string) *CloudLogging {
	rec := gaps.rec
	pairs := [][2]string{
		{"/logging/audit_log_enabled", "/logging/audit_log_enabled"},
		{"/logging/audit_log_all_regions", "/logging/audit_log_all_regions"},
		{"/logging/audit_log_enabled", "/logging/cloudtrail_enabled"},
		{"/logging/audit_log_all_regions", "/logging/cloudtrail_multiregion"},
	}
	for _, pr := range pairs {
		rec.Mirror(location(pr[0]), cloudLocation(base+pr[1]))
	}
	if l == nil {
		return nil
	}
	return &CloudLogging{AuditLogEnabled: l.AuditLogEnabled, AuditLogAllRegions: l.AuditLogAllRegions, CloudtrailEnabled: l.AuditLogEnabled, CloudtrailMultiregion: l.AuditLogAllRegions}
}

// leaveOutAt records each value at pointers, located by loc, as left out
// with code and why.
func leaveOutAt(rec *componentsdk.Recorder, loc func(string) componentsdk.Location, code componentsdk.Code, why string, pointers ...string) {
	for _, ptr := range pointers {
		rec.NotCollectedCode(loc(ptr), code, why)
	}
}

// accessMirror copies the gap on the detailed artifact's value at from to the
// access-posture value at to.
func accessMirror(rec *componentsdk.Recorder, from, to string) {
	rec.Mirror(location(from), accessLocation(to))
}

func accessLocation(pointer string) componentsdk.Location {
	return componentsdk.Location{Schema: accessSchema, Path: accessPath, Pointer: pointer}
}

func cloudLocation(pointer string) componentsdk.Location {
	return componentsdk.Location{Schema: cloudSchema, Path: cloudPath, Pointer: pointer}
}
