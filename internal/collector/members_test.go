package collector

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/locktivity/epack/componentsdk"
	"github.com/locktivity/epack/componentsdk/collectortest"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"

	"github.com/locktivity/epack-collector-nebius/internal/nebius"
)

// twoPeople answers for the sandbox's owner, an admin, and a second person in
// the viewers group.
func twoPeople(t *testing.T) ([]collectortest.Response, time.Time) {
	t.Helper()
	rec, recorded, now := simRecording(t)
	r := simBase(t)
	addMember("analyst", "viewers")(r)
	return newNebiusSim(r, now, rec, recorded, 0), now
}

// rewriteItems changes each item of op's answers.
func rewriteItems(t *testing.T, responses []collectortest.Response, op string, change func(item map[string]any)) {
	t.Helper()
	changed := false
	for i, res := range responses {
		if res.Operation != op {
			continue
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(res.Body), &body); err != nil {
			t.Fatal(err)
		}
		items, _ := body["items"].([]any)
		for _, item := range items {
			change(item.(map[string]any))
			changed = true
		}
		responses[i].Body = simulate.JSON(body)
	}
	if !changed {
		t.Fatalf("no %s answer has items", op)
	}
}

func collectMembers(t *testing.T, responses []collectortest.Response, now time.Time) (Output, map[string]componentsdk.Code) {
	t.Helper()
	res := simulate.InProcess(t, Spec("test", "collectortest"), Run, componentsdk.InProcessOptions{
		Config: kitConfig(), Secrets: kitSecrets(), Clock: func() time.Time { return now },
	}, responses)
	var out Output
	for _, a := range res.Artifacts {
		if a.Path == artifactPath {
			if err := json.Unmarshal(a.Data, &out); err != nil {
				t.Fatal(err)
			}
		}
	}
	if out.Members == nil {
		t.Fatalf("the run wrote no members: %+v", res.Failure)
	}
	gaps := map[string]componentsdk.Code{}
	for _, g := range res.Result.Gaps {
		if g.Path == artifactPath {
			gaps[g.Pointer] = g.Code
		}
	}
	return out, gaps
}

func TestMemberRowsHaveTheirOwnProfileAndRoles(t *testing.T) {
	responses, now := twoPeople(t)
	out, _ := collectMembers(t, responses, now)
	want := map[string]struct {
		email string
		admin bool
	}{
		nebiusID("tenantuseraccount", "owner"):   {"owner@example.com", true},
		nebiusID("tenantuseraccount", "analyst"): {"analyst@example.com", false},
	}
	if len(out.Members.Inventory) != len(want) {
		t.Fatalf("%d member rows, want %d", len(out.Members.Inventory), len(want))
	}
	groups := map[string]bool{}
	for _, g := range out.Groups {
		groups[g.ID] = true
	}
	for _, row := range out.Members.Inventory {
		w, ok := want[row.ID]
		if !ok {
			t.Errorf("unexpected member %s", row.ID)
			continue
		}
		if row.Email != w.email || row.Admin == nil || *row.Admin != w.admin {
			t.Errorf("%s has email %q and admin %v, want %q and %v", row.ID, row.Email, row.Admin, w.email, w.admin)
		}
		if len(row.Roles) == 0 {
			t.Errorf("%s has no roles", row.ID)
		}
		for _, role := range row.Roles {
			if !groups[role.GroupID] {
				t.Errorf("%s holds %s through %s, which is not a listed group", row.ID, role.Role, role.GroupID)
			}
		}
	}
}

func TestInvitedPeopleAreListedAndNotCounted(t *testing.T) {
	responses, now := twoPeople(t)
	analyst := nebiusID("tenantuseraccount", "analyst")
	rewriteItems(t, responses, nebius.OpListTenantUsers, func(item map[string]any) {
		if idOf(item) == analyst {
			status := item["status"].(map[string]any)
			delete(status, "federationId")
			status["invitationId"] = "invitation-e00kitkitkitkitkit"
		}
	})
	out, gaps := collectMembers(t, responses, now)
	if out.Members.MemberCount != 1 || out.Members.LocalMemberCount == nil || *out.Members.LocalMemberCount != 1 {
		t.Errorf("members are %+v, want the owner alone", out.Members)
	}
	if out.Admins == nil || out.Admins.AdminCount != 1 {
		t.Errorf("admins are %+v, want 1", out.Admins)
	}
	for i, row := range out.Members.Inventory {
		if invited := row.ID == analyst; row.Invited != invited || (row.SSO == nil) != invited {
			t.Errorf("row %d is %+v, want invited %v", i, row, invited)
		}
	}
	for pointer := range gaps {
		if strings.HasPrefix(pointer, memberInventory) {
			t.Errorf("an invitation left a gap at %s", pointer)
		}
	}
}

func TestAUserMissingFromTheProfilesLeavesAGap(t *testing.T) {
	responses, now := twoPeople(t)
	analyst := nebiusID("tenantuseraccount", "analyst")
	rewriteItems(t, responses, nebius.OpListUserProfiles, func(item map[string]any) {
		if account := item["tenantUserAccount"].(map[string]any); idOf(account) == analyst {
			simulate.Set(account, "metadata/id", "tenantuseraccount-e00someoneelse00000")
		}
	})
	out, gaps := collectMembers(t, responses, now)
	for i, row := range out.Members.Inventory {
		if row.ID != analyst {
			continue
		}
		if row.Name != "" || row.Email != "" {
			t.Errorf("the missing user has a name or an email address: %+v", row)
		}
		for _, field := range []string{"name", "email"} {
			pointer := fmt.Sprintf("%s/%d/%s", memberInventory, i, field)
			if gaps[pointer] != componentsdk.CodeInvalidResponse {
				t.Errorf("%s has gap %q, want %q", pointer, gaps[pointer], componentsdk.CodeInvalidResponse)
			}
		}
	}
}

func TestHoldsAdmin(t *testing.T) {
	admin := nebius.Permit{Role: "admin", ResourceID: kitTenant}
	viewer := nebius.Permit{Role: "viewer", ResourceID: kitTenant}
	unknown := nebius.Permit{Role: "a.new-role", ResourceID: kitTenant}
	cases := map[string]struct {
		roles     []nebius.Permit
		want, err bool
	}{
		"admin":                    {[]nebius.Permit{viewer, admin}, true, false},
		"no admin":                 {[]nebius.Permit{viewer}, false, false},
		"unknown role":             {[]nebius.Permit{viewer, unknown}, false, true},
		"unknown role, then admin": {[]nebius.Permit{unknown, admin}, true, false},
	}
	for name, tc := range cases {
		got, err := holdsAdmin(tc.roles)
		if got != tc.want || (err != nil) != tc.err {
			t.Errorf("%s: got %v, %v; want %v, error %v", name, got, err, tc.want, tc.err)
		}
	}
}
