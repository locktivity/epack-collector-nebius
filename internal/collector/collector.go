package collector

import (
	"fmt"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-nebius/internal/nebius"
)

// SchemaVersion is the version of docs/schema/v1.0.0.json, which describes
// Output. It stays 1.0.0 until the collector itself reaches v1.0.0.
const SchemaVersion = "1.0.0"

// Output is the artifact the collector emits at artifactPath. The whole
// artifact is audit-level: its rows name the tenant's resources. Each part
// is left out, with a gap, when the reads behind it fail.
type Output struct {
	SchemaVersion string          `json:"schema_version"`
	CollectedAt   string          `json:"collected_at"`
	Tenant        Tenant          `json:"tenant"`
	SignIn        *SignIn         `json:"sign_in,omitempty"`
	Federations   []FederationRow `json:"federations,omitzero"`
	Members       *Members        `json:"members,omitempty"`
	Admins        *Admins         `json:"admins,omitempty"`
	Groups        []GroupRow      `json:"groups,omitzero"`
	Credentials   *Credentials    `json:"credentials,omitempty"`
	Logging       *Logging        `json:"logging,omitempty"`
	Projects      []ProjectRow    `json:"projects"`
}

// Tenant is the tenant the collector signed in to.
type Tenant struct {
	ID string `json:"id"`
}

// SignIn says whether the tenant has an active SAML federation of its own.
type SignIn struct {
	SSOConfigured bool `json:"sso_configured"`
}

// FederationRow is one of the tenant's own SAML federations.
type FederationRow struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

// Members counts the tenant's people. A member is an SSO member when they
// sign in through one of the tenant's own federations, and local otherwise,
// as with a Google, GitHub or Microsoft sign-in. The SSO and local counts are
// left out, with a gap, when the federations could not be read. The inventory
// lists every user account, at the audit level.
type Members struct {
	MemberCount      int         `json:"member_count"`
	SSOMemberCount   *int        `json:"sso_member_count,omitempty"`
	LocalMemberCount *int        `json:"local_member_count,omitempty"`
	Inventory        []MemberRow `json:"inventory,omitzero"`
}

// collect signs in and reads the tenant, each part in a step of its own,
// which the collector result lists with its calls. It fails only when the
// sign-in fails. A value it cannot read after that is left out of the output
// with a gap, never written as zero.
func collect(ctx componentsdk.CollectorContext, client *nebius.Client, cfg Config) (*Output, gapLog, error) {
	signIn, step := componentsdk.StartCollectorStep(ctx, "sign_in", "Signing in")
	now := componentsdk.Now(ctx).UTC()
	err := signInTo(signIn, client, cfg.TenantID, now)
	step.End()
	if err != nil {
		return nil, gapLog{}, err
	}
	rec := componentsdk.Records(ctx)
	rec.SignedInAs(componentsdk.Principal{
		Provider: "nebius", Kind: "service_account", TenantID: cfg.TenantID, AuthMethod: componentsdk.AuthPrivateKeyJWT,
	})

	out := &Output{SchemaVersion: SchemaVersion, CollectedAt: now.Format(time.RFC3339), Tenant: Tenant{ID: cfg.TenantID}, Projects: []ProjectRow{}}
	gaps := newGapLog(rec)

	people, step := componentsdk.StartCollectorStep(ctx, "access", "Reading the tenant's users, groups and keys")
	projects, projectsErr := readAccess(people, client, gaps, cfg.TenantID, now, out)
	step.End()

	logs, step := componentsdk.StartCollectorStep(ctx, "logging", "Asking Audit Logs for an event in each region")
	if projectsErr != nil {
		gaps.notCollected(projectsErr, "/logging")
	} else {
		out.Logging = readLogging(logs, client, gaps, cfg.TenantID, projects, now)
	}
	step.End()

	resources, step := componentsdk.StartCollectorStep(ctx, "projects", "Reading each configured project's resources")
	out.Projects = readProjects(resources, client, gaps, cfg.ProjectIDs, projects, projectsErr)
	step.End()
	return out, gaps, nil
}

// readAccess reads the tenant's federations, users, groups and keys into
// out. It returns the tenant's projects, which the later steps need, or the
// error that kept them from being read.
func readAccess(ctx componentsdk.CollectorContext, client *nebius.Client, gaps gapLog, tenant string, now time.Time, out *Output) ([]nebius.Project, error) {
	feds := readFederations(ctx, client, gaps, tenant, out)
	users, usersErr := client.ListTenantUsers(ctx.Context(), tenant)
	if usersErr != nil {
		gaps.notCollected(usersErr, "/members")
	} else {
		out.Members = countMembers(users, feds, gaps)
	}
	projects, projectsErr := client.ListProjects(ctx.Context(), tenant)
	if projectsErr != nil {
		if out.Members != nil {
			gaps.notCollected(projectsErr, memberInventory)
		}
		for _, pointer := range []string{"/admins", "/groups", "/credentials"} {
			gaps.notCollected(projectsErr, pointer)
		}
		return nil, projectsErr
	}
	d := readIAM(ctx, client, tenant, projects)
	if d.groupsErr != nil {
		gaps.notCollected(d.groupsErr, "/groups")
	} else {
		out.Groups = d.groupRows()
	}
	if usersErr != nil {
		gaps.notCollected(usersErr, "/admins")
	} else if a, err := admins(d, users, feds, gaps); err != nil {
		gaps.notCollected(err, "/admins")
	} else {
		out.Admins = a
	}
	if out.Members != nil && ctx.Level().AtLeast(componentsdk.LevelAudit) {
		out.Members.Inventory = readMemberRows(ctx, client, gaps, tenant, d, users, feds)
	}
	if c, err := credentials(d, now, gaps); err != nil {
		gaps.notCollected(err, "/credentials")
	} else {
		out.Credentials = c
	}
	return projects, nil
}

// federations is the tenant's own SAML federations by ID, or the error that
// kept them from being read.
type federations struct {
	ids map[string]bool
	err error
}

// sso reports whether u signs in through one of the tenant's federations.
func (f federations) sso(u nebius.TenantUser) bool { return f.ids[u.FederationID] }

// readFederations reads the tenant's federations into out's sign-in and
// federation rows.
func readFederations(ctx componentsdk.CollectorContext, client *nebius.Client, gaps gapLog, tenant string, out *Output) federations {
	list, err := client.ListFederations(ctx.Context(), tenant)
	if err != nil {
		gaps.notCollected(err, "/sign_in")
		gaps.notCollected(err, "/federations")
		return federations{err: err}
	}
	feds := federations{ids: map[string]bool{}}
	out.SignIn = &SignIn{}
	out.Federations = make([]FederationRow, len(list))
	for i, f := range list {
		feds.ids[f.ID] = true
		out.Federations[i] = FederationRow{ID: f.ID, Name: f.Name, Active: f.Active}
		if f.Active {
			out.SignIn.SSOConfigured = true
		}
	}
	return feds
}

// readProjects reads each configured project's resources. A project the
// tenant doesn't have is still read, and its region is left out with a gap.
func readProjects(ctx componentsdk.CollectorContext, client *nebius.Client, gaps gapLog, ids []string, projects []nebius.Project, projectsErr error) []ProjectRow {
	regions := map[string]string{}
	for _, p := range projects {
		regions[p.ID] = p.Region
	}
	rows := make([]ProjectRow, 0, len(ids))
	for i, id := range ids {
		region, ok := regions[id]
		switch {
		case projectsErr != nil:
			gaps.notCollected(projectsErr, fmt.Sprintf("/projects/%d/region", i))
		case !ok:
			gaps.notCollectedCode(componentsdk.CodeConfigInvalid, "the tenant has no project by this configured ID", fmt.Sprintf("/projects/%d/region", i))
		}
		rows = append(rows, readProject(ctx, client, gaps, i, nebius.Project{ID: id, Region: region}))
	}
	return rows
}

// signInTo exchanges the key for a token and reads the tenant, which proves
// the key can see it. A 404 on the tenant read means no tenant by the
// configured ID.
func signInTo(ctx componentsdk.CollectorContext, client *nebius.Client, tenantID string, now time.Time) error {
	if err := client.SignIn(ctx.Context(), now); err != nil {
		return fmt.Errorf("signing in: %w", err)
	}
	_, err := client.Get(ctx.Context(), nebius.OpGetTenant, tenantID)
	if nebius.IsNotFound(err) {
		return componentsdk.CodeError(componentsdk.CodeConfigInvalid, fmt.Errorf("no tenant %q: %w", tenantID, err))
	}
	if err != nil {
		return fmt.Errorf("reading the tenant: %w", err)
	}
	return nil
}

// countMembers counts the tenant's active users, and those who sign in
// through one of the tenant's federations. INACTIVE and BLOCKED users,
// and people who have not accepted an invitation, are not members.
func countMembers(users []nebius.TenantUser, feds federations, gaps gapLog) *Members {
	out := &Members{}
	sso := 0
	for _, u := range users {
		if !u.Member() {
			continue
		}
		out.MemberCount++
		if feds.sso(u) {
			sso++
		}
	}
	if feds.err != nil {
		gaps.notCollected(feds.err, "/members/sso_member_count")
		gaps.notCollected(feds.err, "/members/local_member_count")
		return out
	}
	local := out.MemberCount - sso
	out.SSOMemberCount, out.LocalMemberCount = &sso, &local
	return out
}
