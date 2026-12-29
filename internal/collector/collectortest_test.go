package collector

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"

	"github.com/locktivity/epack-collector-nebius/internal/nebius"
)

// TestCollectorKit runs the collector against the sandbox's recording, with
// its values pinned from the sandbox's roster, and against copies of the
// recording that change one thing each. Then it injects faults into each
// operation's calls, sets each field the collector reads to null, drops it,
// and empties each list, and checks the output against the schema, every
// collection level, and the credential and sensitivity rules.
func TestCollectorKit(t *testing.T) {
	recording := kitRecording(t)
	collectortest.Run(t, collectortest.Suite{
		Spec:    Spec("test", "collectortest"),
		Run:     Run,
		Config:  kitConfig(),
		Secrets: kitSecrets(),
		Scenarios: []collectortest.Scenario{
			kitPinned(recording),
			kitVariant(recording, "user list empty", nebius.OpListTenantUsers, func(string) string { return `{}` },
				map[string]any{"/members": collectortest.Absent, "/admins": collectortest.Absent}),
			kitVariant(recording, "a user state the collector doesn't know", nebius.OpListTenantUsers, replacing(`"state":\s*"ACTIVE"`, `"state":"SUSPENDED"`),
				map[string]any{"/members": collectortest.Absent, "/admins": collectortest.Absent}),
			kitVariant(recording, "a member who signs in through the tenant's federation", nebius.OpListTenantUsers, replacing(`"federationId":\s*"federation-e00google"`, `"federationId":"`+kitFederation+`"`),
				map[string]any{"/members/sso_member_count": 1, "/members/local_member_count": 0, "/admins/admin_count": 1, "/admins/local_admin_count": 0}),
			kitVariant(recording, "a user whose profile Nebius could not look up", nebius.OpListUserProfiles, replacing(`"attributes":\s*\{[^{}]*\}`, `"error":{"message":"unavailable"}`),
				map[string]any{"/members/member_count": 1, "/members/inventory/0/state": "ACTIVE", "/members/inventory/0/admin": true,
					"/members/inventory/0/name": collectortest.Absent, "/members/inventory/0/email": collectortest.Absent}),
			kitVariant(recording, "a user with no email address", nebius.OpListUserProfiles, replacing(`"email":\s*"[^"]*"`, `"email":""`),
				map[string]any{"/members/inventory/0/name": kitPersonName, "/members/inventory/0/email": collectortest.Absent}),
			kitVariant(recording, "the tenant's federation inactive", nebius.OpListFederations, replacing(`"state":\s*"ACTIVE"`, `"state":"INACTIVE"`),
				map[string]any{"/sign_in/sso_configured": false, "/members/sso_member_count": 0, "/admins/local_admin_count": 1}),
			kitVariant(recording, "a role the collector doesn't know", nebius.OpListAccessPermits, replacing(`"role":\s*"editor"`, `"role":"editor.new-role"`),
				map[string]any{"/admins/admin_count": 1, "/credentials": collectortest.Absent, "/members/member_count": 1}),
			kitVariant(recording, "a DENY ingress rule", nebius.OpListSecurityRules, replacing(`"access":\s*"ALLOW"`, `"access":"DENY"`),
				map[string]any{"/projects/0/network": collectortest.Absent, "/projects/0/storage/bucket_count": 2}),
			kitVariant(recording, "a static key", nebius.OpListStaticKeys, func(string) string {
				return `{"items": [{"metadata": {"id": "staticaccesskey-e00kitkitkitkitkit", "parentId": "` + kitMainProject + `", "createdAt": "2026-12-08T17:19:51.651985Z"}, "spec": {}, "status": {}}]}`
			}, map[string]any{"/credentials": collectortest.Absent, "/admins/admin_count": 1}),
			kitVariant(recording, "no access keys", nebius.OpListAccessKeys, func(string) string { return `{}` },
				map[string]any{"/credentials/credential_count": 5, "/credentials/unused_count": 3}),
		},
		// The sign-in is the token exchange and the tenant read, the only
		// calls whose failure may fail the run.
		Required: []string{nebius.OpExchangeToken, nebius.OpGetTenant},
		Semantics: append([]collectortest.Semantic{
			{
				Operation:     nebius.OpGetTenant,
				Fault:         "404",
				Meaning:       "no tenant by the configured ID",
				ExpectFailure: componentsdk.CodeConfigInvalid,
			},
			{
				Operation:     nebius.OpExchangeToken,
				Fault:         "403",
				Meaning:       "Nebius refuses a key it doesn't accept",
				ExpectFailure: componentsdk.CodeAuthFailed,
			},
			{
				Operation: nebius.OpListTenantUsers,
				Fault:     "empty-object",
				Meaning:   "Nebius leaves an empty list out, and every tenant has its owner, so the key can't see the users",
			},
			{
				Operation: nebius.OpListUserProfiles,
				Fault:     "empty-object",
				Meaning:   "Nebius leaves an empty list out, and every tenant has its owner, so the key can't see the users",
			},
			{
				Operation: nebius.OpListProjects,
				Fault:     "empty-object",
				Meaning:   "Nebius leaves an empty list out, and makes a project in each region with the tenant, so the key can't see them",
			},
		}, emptyAnswers(
			nebius.OpListFederations, nebius.OpListGroups, nebius.OpListAccessPermits, nebius.OpListGroupMembers,
			nebius.OpListAuthPublicKeys, nebius.OpListAccessKeys, nebius.OpListStaticKeys, nebius.OpListAuditEvents,
			nebius.OpListBuckets, nebius.OpListSecurityGroups, nebius.OpListSecurityRules,
			nebius.OpListPostgresClusters, nebius.OpListPostgresBackups, nebius.OpListK8sClusters,
			nebius.OpListDisks, nebius.OpListDiskSnapshots,
		)...),
		Waivers: []collectortest.Waiver{
			{
				Check:   collectortest.WaiveCapped,
				Subject: nebius.OpListAuditEvents,
				Reason:  "The collector reads one event per region to learn whether Audit Logs answers there and holds any event; a busy tenant's day runs to thousands of pages (3,500 events across ten regions in the sandbox on 2026-12-08), and no value counts them.",
				Expires: "2027-12-01",
			},
			{
				Check:   collectortest.WaiveInsensitive,
				Subject: nebius.OpExchangeToken,
				Reason:  "The token exchange returns only the access token the later calls send, so its answer changes no value. A failed exchange fails the run, which the Required list covers.",
				Expires: "2027-12-01",
			},
		},
		Operations: []string{
			nebius.OpExchangeToken,
			nebius.OpGetTenant,
			nebius.OpListFederations,
			nebius.OpListTenantUsers,
			nebius.OpListUserProfiles,
			nebius.OpListProjects,
			nebius.OpListGroups,
			nebius.OpListAccessPermits,
			nebius.OpListGroupMembers,
			nebius.OpListAuthPublicKeys,
			nebius.OpListAccessKeys,
			nebius.OpListStaticKeys,
			nebius.OpListAuditEvents,
			nebius.OpListBuckets,
			nebius.OpListSecurityGroups,
			nebius.OpListSecurityRules,
			nebius.OpListPostgresClusters,
			nebius.OpListPostgresBackups,
			nebius.OpListK8sClusters,
			nebius.OpListDisks,
			nebius.OpListDiskSnapshots,
		},
		// The lists whose emptiness is an answer. Nebius leaves an empty
		// list out of its answer, and the recording shows each one empty
		// somewhere, except permits, which Nebius's docs say a new custom
		// group has none of.
		Populations: []collectortest.Population{
			{Operation: nebius.OpListFederations, List: "/items", Reason: "A tenant has no SAML federation until someone sets one up: the recording, made before the Okta federation, answers {}."},
			{Operation: nebius.OpListAccessPermits, List: "/items", Reason: "A custom group holds no role until someone adds an access permit, as Nebius's groups docs say."},
			{Operation: nebius.OpListGroupMembers, List: "/memberships", Reason: "A group can have no members: several of the recording's groups answer {}."},
			{Operation: nebius.OpListAuthPublicKeys, List: "/items", Reason: "A project can hold no authorized keys: most of the recording's default projects answer {}."},
			{Operation: nebius.OpListAccessKeys, List: "/items", Reason: "A project can hold no access keys: the recording's secured project answers {}."},
			{Operation: nebius.OpListAuditEvents, List: "/items", Reason: "A region can hold no event in the last day; the collector reads it as answered."},
			{Operation: nebius.OpListBuckets, List: "/items", Reason: "A project can hold no buckets."},
			{Operation: nebius.OpListSecurityGroups, List: "/items", Reason: "A project with no network has no security groups."},
			{Operation: nebius.OpListSecurityRules, List: "/items", Reason: "A security group can hold no rules, which lets nothing in."},
			{Operation: nebius.OpListSecurityRules, List: "/items/*/status/destination/ports", Reason: "A rule with no ports covers every port, as Nebius's docs say and the recording's default rules show."},
			{Operation: nebius.OpListSecurityRules, List: "/items/*/status/source/cidrs", Reason: "A rule with no source addresses admits any address, as Nebius's docs say and the recording's default and rdp-any rules show."},
			{Operation: nebius.OpListPostgresClusters, List: "/clusters", Reason: "A project can hold no PostgreSQL clusters: the recording's secured project answers {}."},
			{Operation: nebius.OpListPostgresBackups, List: "/backups", Reason: "A new cluster holds no backups until its first backup window."},
			{Operation: nebius.OpListK8sClusters, List: "/items", Reason: "A project can hold no Kubernetes clusters: the recording's secured project answers {}."},
			{Operation: nebius.OpListDisks, List: "/items", Reason: "A project can hold no disks: the recording's secured project answers {}."},
			{Operation: nebius.OpListDiskSnapshots, List: "/items", Reason: "A project can hold no snapshots: the recording's secured project answers {}."},
		},
		// The fields Nebius leaves out to mean a value, as the recording
		// shows: it sends a false boolean, an unused key's last use, and an
		// empty source or port list by leaving them out.
		Omissions: append(emptyLists(map[string]string{
			nebius.OpListFederations: "/items", nebius.OpListAccessPermits: "/items", nebius.OpListGroupMembers: "/memberships",
			nebius.OpListAuthPublicKeys: "/items", nebius.OpListAccessKeys: "/items",
			nebius.OpListAuditEvents: "/items", nebius.OpListBuckets: "/items", nebius.OpListSecurityGroups: "/items",
			nebius.OpListSecurityRules: "/items", nebius.OpListPostgresClusters: "/clusters", nebius.OpListPostgresBackups: "/backups",
			nebius.OpListK8sClusters: "/items", nebius.OpListDisks: "/items", nebius.OpListDiskSnapshots: "/items",
		}), []collectortest.Omission{
			{Operation: nebius.OpListBuckets, Field: "/items/*/status/anonymousAccessEnabled", Reason: "Sent only when true: the recording's anonymous bucket has it, and the other two don't."},
			{Operation: nebius.OpListPostgresClusters, Field: "/clusters/*/spec/config/publicAccess", Reason: "Sent only when true: the recording's public cluster has it, and the private one doesn't."},
			{Operation: nebius.OpListSecurityGroups, Field: "/items/*/status/default", Reason: "Sent only when true: the recording's default groups have it, and the others don't."},
			{Operation: nebius.OpListSecurityRules, Field: "/items/*/status/source/cidrs", Reason: "Left out when a rule names no address: Nebius's docs read an empty source as any address, and the recording's default and rdp-any rules show it."},
			{Operation: nebius.OpListSecurityRules, Field: "/items/*/status/source/securityGroupId", Reason: "Left out when a rule's source is no security group, as most of the recording's rules show."},
			{Operation: nebius.OpListSecurityRules, Field: "/items/*/status/destination/ports", Reason: "Left out when a rule covers every port, as the recording's default rules show."},
			{Operation: nebius.OpListSecurityRules, Field: "/items/*/status/destination", Reason: "Left out of a rule with no destination, as the recording's default ingress rules show."},
		}...),
		// Every gap a fault leaves names the faulted call, since the client
		// builds its errors with componentsdk.ResponseError.
		GapOperations: true,
	})
}

// kitRecording loads the sandbox's recording, which every scenario below
// copies.
func kitRecording(t *testing.T) collectortest.Scenario {
	t.Helper()
	sc, err := collectortest.LoadScenario(filepath.Join("testdata", "recordings", "nebius.json"))
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// kitPinned is the recording with its values pinned from the sandbox's
// roster (epack-collector-sandboxes, sandboxes/nebius/roster.json): a SAML
// federation no one can sign in through, so SSO is configured and the one
// member, the owner, signs in with Google and is the one local admin; six
// active keys, two that never expire, four that can write and one
// unrestricted; Audit Logs answering in the ten regions; and the two
// projects' buckets, security groups and clusters.
func kitPinned(sc collectortest.Scenario) collectortest.Scenario {
	sc.Expect = map[string]map[string]any{
		artifactPath: {
			"/tenant/id":                                          kitTenant,
			"/sign_in/sso_configured":                             true,
			"/members/sso_member_count":                           0,
			"/members/local_member_count":                         1,
			"/admins/local_admin_count":                           1,
			"/members/member_count":                               1,
			"/members/inventory/0/name":                           kitPersonName,
			"/members/inventory/0/state":                          "ACTIVE",
			"/members/inventory/0/sso":                            false,
			"/members/inventory/0/admin":                          true,
			"/members/inventory/0/roles/0/role":                   "admin",
			"/members/inventory/0/roles/0/resource_id":            kitTenant,
			"/members/inventory/1":                                collectortest.Absent,
			"/admins/admin_count":                                 1,
			"/credentials/credential_count":                       6,
			"/credentials/never_expiring_count":                   2,
			"/credentials/write_access_count":                     4,
			"/credentials/unrestricted_count":                     1,
			"/credentials/unused_count":                           nil,
			"/logging/audit_log_enabled":                          true,
			"/logging/audit_log_all_regions":                      true,
			"/projects/0/storage/bucket_count":                    2,
			"/projects/0/storage/anonymous_access_count":          1,
			"/projects/0/network/security_group_count":            5,
			"/projects/0/network/ssh_open_count":                  2,
			"/projects/0/network/rdp_open_count":                  2,
			"/projects/0/database/cluster_count":                  2,
			"/projects/0/database/public_access_count":            1,
			"/projects/0/database/retention_days_min":             7,
			"/projects/0/kubernetes_clusters/0/etcd_cluster_size": 3,
			"/projects/0/disks/0/snapshots":                       1,
			"/projects/1/storage/bucket_count":                    1,
			"/projects/1/storage/anonymous_access_count":          0,
			"/projects/1/network/security_group_count":            2,
			"/projects/1/network/ssh_open_count":                  1,
			"/projects/1/network/rdp_open_count":                  1,
			"/projects/1/database/cluster_count":                  0,
			"/projects/1/database/retention_days_min":             nil,
		},
		accessPath: {
			"/provider":                         "nebius",
			"/system_type":                      "cloud",
			"/members/members_present":          true,
			"/sign_in/sso_configured":           true,
			"/members/sso_coverage_pct":         0,
			"/members/local_members_present":    true,
			"/admins/local_admins_present":      true,
			"/members/member_count":             1,
			"/admins/admins_present":            true,
			"/admins/admin_count":               1,
			"/admins/admin_share_pct":           100,
			"/root/root_accounts_present":       false,
			"/credentials/credentials_present":  true,
			"/credentials/credential_count":     6,
			"/credentials/never_expiring_pct":   34,
			"/credentials/rotation_overdue_pct": 0,
			"/credentials/write_access_pct":     67,
			"/credentials/unrestricted_pct":     17,
			"/credentials/unused_pct":           collectortest.Absent,
			"/sign_in/sso_required":             collectortest.Absent,
		},
		cloudPath: {
			"/provider":                                      "other",
			"/accounts_expected":                             2,
			"/all_accounts_collected":                        true,
			"/accounts/0/account_id":                         kitMainProject,
			"/accounts/0/logging/audit_log_enabled":          true,
			"/accounts/0/logging/audit_log_all_regions":      true,
			"/accounts/0/logging/cloudtrail_multiregion":     true,
			"/accounts/0/storage/storage_resource_count":     2,
			"/accounts/0/storage/public_access_blocked_pct":  50,
			"/accounts/0/network/security_group_count":       5,
			"/accounts/0/network/ssh_open_to_world_pct":      40,
			"/accounts/0/network/rdp_open_to_world_pct":      40,
			"/accounts/0/database/database_count":            2,
			"/accounts/0/database/public_access_blocked_pct": 50,
			"/accounts/0/backup/retention_days_min":          7,
			"/accounts/1/storage/public_access_blocked_pct":  100,
			"/accounts/1/network/ssh_open_to_world_pct":      50,
			"/accounts/1/network/rdp_open_to_world_pct":      50,
			"/accounts/1/database/databases_present":         false,
			"/accounts/1/database/public_access_blocked_pct": nil,
			"/accounts/1/backup/retention_days_min":          nil,
		},
	}
	return sc
}

// kitVariant copies the recording under name, rewrites every answer of op
// with change, and pins expect.
func kitVariant(sc collectortest.Scenario, name, op string, change func(string) string, expect map[string]any) collectortest.Scenario {
	out := collectortest.Scenario{Name: name, Config: sc.Config, Responses: slices.Clone(sc.Responses), Expect: map[string]map[string]any{artifactPath: expect}}
	for i, r := range out.Responses {
		if r.Operation == op {
			out.Responses[i].Body = change(r.Body)
		}
	}
	return out
}

// emptyAnswers declares, for each list operation, that an answer of {} is
// an empty list: Nebius leaves an empty list out of its answer, as the
// recording's empty projects show.
func emptyAnswers(ops ...string) []collectortest.Semantic {
	out := make([]collectortest.Semantic, len(ops))
	for i, op := range ops {
		out[i] = collectortest.Semantic{Operation: op, Fault: "empty-object", Meaning: "Nebius leaves an empty list out of its answer"}
	}
	return out
}

// emptyLists declares, for each list operation, that its answer leaves the
// list's field out when the list is empty, as the recording's empty answers
// of {} show.
func emptyLists(fields map[string]string) []collectortest.Omission {
	out := make([]collectortest.Omission, 0, len(fields))
	for _, op := range slices.Sorted(maps.Keys(fields)) {
		out = append(out, collectortest.Omission{Operation: op, Field: fields[op], Reason: "Nebius leaves an empty list out of its answer, as the recording's empty answers of {} show."})
	}
	return out
}

// replacing rewrites every match of pattern, which ignores the spacing the
// kit gives a recorded body.
func replacing(pattern, replacement string) func(string) string {
	re := regexp.MustCompile(pattern)
	return func(body string) string { return re.ReplaceAllString(body, replacement) }
}

func TestRunRejectsInvalidConfiguration(t *testing.T) {
	cases := map[string]struct {
		config  map[string]any
		secrets map[string]string
	}{
		"no tenant":           {map[string]any{"project_ids": []any{kitMainProject}, "level": "audit"}, kitSecrets()},
		"tenant not a string": {map[string]any{"tenant_id": 42, "project_ids": []any{kitMainProject}, "level": "audit"}, kitSecrets()},
		"no projects":         {map[string]any{"tenant_id": kitTenant, "project_ids": []any{}, "level": "audit"}, kitSecrets()},
		"no key":              {kitConfig(), nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			res := componentsdk.RunInProcess(Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
				Config:  tc.config,
				Secrets: tc.secrets,
			})
			if res.ExitCode != 2 || res.Failure == nil || res.Failure.Code != componentsdk.CodeConfigInvalid {
				t.Errorf("exit %d, failure %+v; want exit 2 with config_invalid", res.ExitCode, res.Failure)
			}
		})
	}
}

// TestConformanceListsEveryCredential checks that conformance-secrets in
// ci.yaml and CONFORMANCE_SECRETS in the Makefile each list every variable
// the kit passes a credential in. Conformance gives a canary value only to
// the variables they list.
func TestConformanceListsEveryCredential(t *testing.T) {
	want := slices.Sorted(maps.Keys(kitSecrets()))
	for file, key := range map[string]string{
		"../../.github/workflows/ci.yaml": "conformance-secrets:",
		"../../Makefile":                  "CONFORMANCE_SECRETS :=",
	} {
		raw, err := os.ReadFile(filepath.FromSlash(file))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, line := range strings.Split(string(raw), "\n") {
			if value, ok := strings.CutPrefix(strings.TrimSpace(line), key); ok {
				got = strings.Fields(strings.Trim(value, ` "'`))
				slices.Sort(got)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s lists %v after %s, want the kit's credentials %v", file, got, key, want)
		}
	}
}

// A trust run writes no member rows, so it does not ask Nebius for anyone's
// name or email address.
func TestProfilesAreReadOnlyFromTheAuditLevel(t *testing.T) {
	_, responses, recordedAt := simRecording(t)
	for level, want := range map[string]bool{"trust": false, "audit": true, "internal": true} {
		config := kitConfig()
		config["level"] = level
		res := simulate.InProcess(t, Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
			Config: config, Secrets: kitSecrets(), Clock: func() time.Time { return recordedAt },
		}, responses)
		got := slices.ContainsFunc(res.Operations, func(o componentsdk.OperationCalls) bool { return o.Name == nebius.OpListUserProfiles })
		if got != want {
			t.Errorf("at %s, the profiles were read: %v, want %v", level, got, want)
		}
	}
}
