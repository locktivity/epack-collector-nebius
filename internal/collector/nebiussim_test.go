package collector

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
	"github.com/locktivity/epack/componentsdk/collectortest/roster"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"
)

const (
	// simRosterPath is the nebius sandbox's roster in the roster v1 form,
	// which derive -roster prints from epack-collector-sandboxes.
	simRosterPath    = "testdata/simulator/nebius.roster.json"
	simRecordingPath = "testdata/recordings/nebius.json"
)

// simProjects are the kit's project IDs, which the recording's scrub gives
// the sandbox's two projects, by roster key.
var simProjects = map[string]string{"main": kitMainProject, "secured": kitSecuredProject}

// simBase is the sandbox roster with its projects under the recording's IDs.
// It is the first way the roster's unsettled attributes could turn out;
// the collector reads none of them.
func simBase(t testing.TB) *roster.Roster {
	t.Helper()
	r, err := roster.Load(simRosterPath)
	if err != nil {
		t.Fatal(err)
	}
	reals, err := r.Realizations()
	if err != nil {
		t.Fatal(err)
	}
	base := reals[0].Roster
	for i, a := range base.Cloud.Accounts {
		base.Cloud.Accounts[i].ID = simProjects[a.Key]
	}
	return base
}

// simRecording loads the sandbox's recording: its answers by operation, the
// answers in the order they were recorded, and the moment it was made, which
// the simulated runs use as now.
func simRecording(t testing.TB) (*simulate.Recorded, []collectortest.Response, time.Time) {
	t.Helper()
	rec, err := simulate.LoadRecorded(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := collectortest.LoadScenario(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(simRecordingPath)
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		RecordedAt time.Time `json:"recorded_at"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	return rec, sc.Responses, meta.RecordedAt
}

func simHarness(t testing.TB, standing simulate.Differences) simulate.Harness {
	rec, recorded, now := simRecording(t)
	return simulate.Harness{
		Simulate: func(r *roster.Roster, pageSize int) []collectortest.Response {
			return newNebiusSim(r, now, rec, recorded, pageSize)
		},
		Collect: func(t *testing.T, responses []collectortest.Response) componentsdk.InProcessResult {
			return simulate.InProcess(t, Spec("test", "simulator"), Run, componentsdk.InProcessOptions{
				Config: kitConfig(), Secrets: kitSecrets(), Clock: func() time.Time { return now },
			}, responses)
		},
		Artifacts: []simulate.Artifact{
			{Schema: roster.CloudPosture, Path: cloudPath},
			{Schema: roster.AccessPosture, Prefix: "access-posture:", Path: accessPath},
		},
		Standing:   standing,
		Recorded:   rec,
		Unrecorded: simUnrecorded,
		Coverage:   true,
		Uncompared: simUncompared,
	}
}

// simUncompared lists the fields the collector writes that the sandbox
// roster gives Derive no value for, with why.
var simUncompared = map[string]string{
	"access-posture:/credentials/rotation_overdue_credential_count": simNoKeyAge,
	"access-posture:/credentials/rotation_overdue_pct":              simNoKeyAge,
}

// simNoKeyAge says why the rotation values are not compared.
const simNoKeyAge = "Nebius records when a key was made, but the sandbox roster leaves created_days_ago out because the age changes each day; the matrix's key_age axis gives one and compares them."

// simUnrecorded lists the answers the recording can't vouch for, with why.
var simUnrecorded = map[string]string{
	"nebius.access_permits.list nextPageToken: unrecorded field":               simOnePage,
	"nebius.auth_public_keys.list nextPageToken: unrecorded field":             simOnePage,
	"nebius.buckets.list nextPageToken: unrecorded field":                      simOnePage,
	"nebius.group_memberships.list_members nextPageToken: unrecorded field":    simOnePage,
	"nebius.groups.list nextPageToken: unrecorded field":                       simOnePage,
	"nebius.postgresql_clusters.list nextPageToken: unrecorded field":          simOnePage,
	"nebius.security_groups.list nextPageToken: unrecorded field":              simOnePage,
	"nebius.security_rules.list nextPageToken: unrecorded field":               simOnePage,
	"nebius.tenant_users.list nextPageToken: unrecorded field":                 simOnePage,
	"nebius.tenant_users.list_with_attributes nextPageToken: unrecorded field": simOnePage,
}

// simOnePage says why a paged answer's next page token is not recorded.
const simOnePage = "The sandbox's lists fit one page of 100, so the recording holds no nextPageToken; the smaller-pages rule pages them."

// simAccounts lists a pointer for each of the sandbox's projects in
// cloud-posture.
func simAccounts(pointers ...string) []string {
	var out []string
	for _, p := range pointers {
		out = append(out, "/accounts/0"+p, "/accounts/1"+p)
	}
	return out
}

// simAccess lists pointers of access-posture.
func simAccess(pointers ...string) []string {
	var out []string
	for _, p := range pointers {
		out = append(out, "access-posture:"+p)
	}
	return out
}

// simScopeFields are the values Derive gives each project's scope in
// access-posture.
var simScopeFields = []string{
	"/id", "/kind", "/name",
	"/admins/admin_count", "/admins/admin_share_pct", "/admins/admins_present", "/admins/local_admin_count",
	"/admins/local_admin_mfa_coverage_pct", "/admins/local_admins_present", "/admins/local_mfa_admin_count",
	"/credentials/credential_count", "/credentials/credentials_present",
	"/credentials/never_expiring_credential_count", "/credentials/never_expiring_pct",
	"/credentials/rotation_overdue_credential_count", "/credentials/rotation_overdue_pct",
	"/credentials/unrestricted_credential_count", "/credentials/unrestricted_pct",
	"/credentials/unused_credential_count", "/credentials/unused_pct",
	"/credentials/write_access_credential_count", "/credentials/write_access_pct",
	"/members/external_member_count", "/members/external_members_present", "/members/inactive_member_count",
	"/members/inactive_pct", "/members/local_member_count", "/members/local_members_present",
	"/members/local_mfa_coverage_pct", "/members/local_mfa_member_count", "/members/member_count",
	"/members/members_present", "/members/sso_coverage_pct", "/members/sso_member_count",
	"/root/root_access_keys_present", "/root/root_account_count", "/root/root_accounts_present",
	"/root/root_mfa_account_count", "/root/root_mfa_coverage_pct",
	"/sign_in/mfa_required", "/sign_in/scim_enabled", "/sign_in/sso_configured", "/sign_in/sso_required",
}

func simScopes() []string {
	var out []string
	for _, i := range []string{"0", "1"} {
		for _, f := range simScopeFields {
			out = append(out, "access-posture:/scopes/"+i+f)
		}
	}
	return out
}

// simStanding are the differences every tenant shows: the values Nebius
// does not report, which the collector leaves out with the reasons in
// normalized.go, the sections it doesn't write, and the unused keys, which
// it can't count while an access key reports no last use.
var simStanding = simulate.Same(simulate.Gap, "noEncryption in normalized.go: Nebius reports no encryption setting on a bucket or a PostgreSQL cluster.",
	simAccounts("/storage/encrypted_storage_resource_count", "/storage/encryption_pct", "/database/encrypted_database_count", "/database/encryption_pct")...,
).With(simulate.Same(simulate.Gap, "noNetworkLimit in normalized.go: Nebius reports no network restriction on a bucket.",
	simAccounts("/storage/network_restricted_storage_resource_count", "/storage/network_restricted_pct")...,
)).With(simulate.Same(simulate.Gap, "noZones in normalized.go: a PostgreSQL cluster reports only its host count.",
	simAccounts("/database/multi_az_database_count", "/database/multi_az_pct")...,
)).With(simulate.Same(simulate.Gap, "noThreats in normalized.go: Nebius has no threat detection service.",
	simAccounts("/threat_detection/enabled")...,
)).With(simulate.Same(simulate.Unwritten, "CloudAccount in normalized.go: who can reach the tenant is in access-posture, so the deprecated iam section is not written.",
	simAccounts("/iam/access_key_user_count", "/iam/access_key_rotation_compliant_pct", "/iam/mfa_coverage_pct", "/iam/root_access_protected", "/iam/root_mfa_enabled", "/iam/saml_provider_count", "/iam/user_count")...,
)).With(simulate.Same(simulate.Gap, "noSignInSetting and noSCIM in normalized.go: Nebius has no setting that requires SSO or MFA, and a federation is not SCIM.",
	simAccess("/sign_in/sso_required", "/sign_in/mfa_required", "/sign_in/scim_enabled")...,
)).With(simulate.Same(simulate.Gap, "noMFA in normalized.go: Nebius reports no member's MFA.",
	simAccess("/members/local_mfa_coverage_pct", "/members/local_mfa_member_count", "/admins/local_admin_mfa_coverage_pct", "/admins/local_mfa_admin_count")...,
)).With(simulate.Same(simulate.Gap, "noGuests in normalized.go: Nebius has no guest kind of tenant user.",
	simAccess("/members/external_members_present", "/members/external_member_count")...,
)).With(simulate.Same(simulate.Gap, "noSignIns in normalized.go: the collector doesn't read 90 days of Audit Logs.",
	simAccess("/members/inactive_pct", "/members/inactive_member_count")...,
)).With(simulate.Same(simulate.Gap, "noApps in normalized.go: Nebius has no third-party app grants.",
	simAccess("/connected_apps/app_count", "/connected_apps/apps_present")...,
)).With(simulate.Same(simulate.Gap, "credentials in iam.go: access keys report no last use, so unused keys are left out while any is active.",
	simAccess("/credentials/unused_credential_count", "/credentials/unused_pct")...,
)).With(simulate.Same(simulate.Unwritten, "AccessPosture in normalized.go: the collector writes the tenant's totals and no per-project scopes, since a Nebius role held on the tenant reaches every project.",
	simScopes()...,
))

func TestSimulatedTenant(t *testing.T) {
	simHarness(t, simStanding).Tenants(t, []simulate.Scenario{{Name: "sandbox", Roster: simBase(t)}})
}

// simRecordingVocabulary are the fields whose values the simulator sets
// from the roster, which must be spelled as Nebius spells them.
var simRecordingVocabulary = []string{
	"items[].status.state", "items[].status.federationId",
	"items[].spec.role", "items[].spec.access", "items[].spec.protocol", "items[].status.direction",
	"items[].spec.versioningPolicy", "items[].spec.objectAuditLogging",
	"clusters[].spec.backup.retentionPolicy",
}

// simRecordingKnown lists the ways the simulator's answers for the sandbox
// roster are known to differ from the recording, with why each is left.
var simRecordingKnown = map[string]string{}

// TestSimulatorMatchesRecording compares the simulator's answers for the
// sandbox's roster with the sandbox's recording, so a field, type, count or
// vocabulary value the simulator gets wrong fails when a new recording
// comes in.
func TestSimulatorMatchesRecording(t *testing.T) {
	simulate.CheckRecording(t, simulate.Recording{
		Path: simRecordingPath,
		Options: collectortest.CompareOptions{
			PageParams: []string{"pageToken"},
			Vocabulary: simRecordingVocabulary,
		},
		Known: simRecordingKnown,
		Simulate: func(t *testing.T, recordedAt time.Time) []collectortest.Response {
			rec, recorded, _ := simRecording(t)
			return newNebiusSim(simBase(t), recordedAt, rec, recorded, 0)
		},
	})
}
