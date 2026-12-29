package collector

import (
	"fmt"
	"slices"
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-nebius/internal/nebius"
)

// staleAfter is how old a key may be, or how long since its last use,
// before access-posture counts it overdue for rotation or unused.
const staleAfter = 90 * 24 * time.Hour

// Role classes, from Nebius's roles page. admin is the only role that can
// add group members or upload keys, so it is the privileged one. A role not
// listed here is one Nebius added after this release, and a value it could
// change is left out rather than guessed.
var (
	adminRoles = []string{"admin"}
	writeRoles = []string{
		"admin", "editor", "auditlogs.audit-event-exporter", "auditlogs.audit-event-streamer", "billing.manager", "dsr.admin", "applicationtunnel.agent",
		"compute.instance-power-operator", "compute.serial-console-user", "compute.use-via-object-storage",
		"storage.uploader", "storage.editor", "storage.object-editor", "storage.bucket-policy-editor",
	}
	// mysterybox.payload-viewer is secretstash.payload-viewer's old ID.
	// Nebius's SecretStash docs say MysteryBox was renamed, and Nebius
	// still grants the old ID to every tenant's editors group.
	readRoles = []string{
		"viewer", "auditor", "security-auditor", "auditlogs.audit-event-viewer", "secretstash.payload-viewer", "mysterybox.payload-viewer",
		"storage.viewer", "storage.object-viewer", "storage.object-lister",
	}
)

func knownRole(role string) bool {
	return slices.Contains(writeRoles, role) || slices.Contains(readRoles, role)
}

// GroupRow is one IAM group and what it holds, at the audit level.
type GroupRow struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	ParentID    string    `json:"parent_id"`
	Roles       []RoleRow `json:"roles"`
	MemberCount int       `json:"member_count"`
}

// memberInventory is where the member rows sit in the detailed artifact.
const memberInventory = "/members/inventory"

// MemberRow is one person with an account in the tenant, whatever its state.
// SSO is null for an invited person, who has not signed in yet, and, with a
// gap, when the federations could not be read. Admin is null, with a gap,
// when the person holds a role the collector doesn't recognize and no role
// that makes them an admin.
type MemberRow struct {
	ID      string          `json:"id"`
	Name    string          `json:"name,omitzero"`
	Email   string          `json:"email,omitzero"`
	State   string          `json:"state"`
	Invited bool            `json:"invited"`
	SSO     *bool           `json:"sso"`
	Admin   *bool           `json:"admin"`
	Roles   []MemberRoleRow `json:"roles"`
}

// MemberRoleRow is one role a person holds on one resource, and the group
// that gives it to them.
type MemberRoleRow struct {
	RoleRow
	GroupID string `json:"group_id"`
}

// RoleRow is one role a group holds on one resource.
type RoleRow struct {
	Role       string `json:"role"`
	ResourceID string `json:"resource_id"`
}

// Admins counts the members who hold admin on the tenant or a project, and
// those of them who sign in without one of the tenant's federations.
type Admins struct {
	AdminCount      int  `json:"admin_count"`
	LocalAdminCount *int `json:"local_admin_count,omitempty"`
}

// Credentials rolls up the tenant's active machine credentials: authorized
// keys and access keys.
type Credentials struct {
	CredentialCount      int      `json:"credential_count"`
	NeverExpiringCount   int      `json:"never_expiring_count"`
	RotationOverdueCount int      `json:"rotation_overdue_count"`
	WriteAccessCount     int      `json:"write_access_count"`
	UnrestrictedCount    int      `json:"unrestricted_count"`
	UnusedCount          *int     `json:"unused_count"`
	Keys                 []KeyRow `json:"keys"`
}

// KeyRow is one active key, at the audit level.
type KeyRow struct {
	ID               string  `json:"id"`
	Kind             string  `json:"kind"`
	ServiceAccountID string  `json:"service_account_id"`
	CreatedAt        string  `json:"created_at"`
	ExpiresAt        *string `json:"expires_at"`
	LastUsedAt       *string `json:"last_used_at"`
}

// iam is what the tenant's IAM reads gave: every group with its permits and
// members, and every key, across the tenant and all its projects.
type iam struct {
	groups []groupHolding
	keys   []nebius.Key
	// staticKeys counts static keys, whose fields the collector hasn't seen.
	staticKeys int
	// groupsErr, keysErr are the first failures, which leave the values that
	// depend on them out.
	groupsErr, keysErr error
}

type groupHolding struct {
	nebius.Group
	permits []nebius.Permit
	members []nebius.Member
}

// readIAM reads every group, permit and membership under the tenant and its
// projects, and every key in its projects.
func readIAM(ctx componentsdk.CollectorContext, client *nebius.Client, tenant string, projects []nebius.Project) iam {
	parents := []string{tenant}
	for _, p := range projects {
		parents = append(parents, p.ID)
	}
	var out iam
	out.groups, out.groupsErr = readGroups(ctx, client, parents)
	out.keys, out.staticKeys, out.keysErr = readKeys(ctx, client, projects)
	return out
}

// readGroups reads the groups under each parent, with each group's permits
// and members, and stops at the first failure.
func readGroups(ctx componentsdk.CollectorContext, client *nebius.Client, parents []string) ([]groupHolding, error) {
	var out []groupHolding
	for _, parent := range parents {
		groups, err := client.ListGroups(ctx.Context(), parent)
		if err != nil {
			return nil, err
		}
		for _, g := range groups {
			h := groupHolding{Group: g}
			if h.permits, err = client.ListPermits(ctx.Context(), g.ID); err != nil {
				return nil, err
			}
			if h.members, err = client.ListMembers(ctx.Context(), g.ID); err != nil {
				return nil, err
			}
			out = append(out, h)
		}
	}
	return out, nil
}

// readKeys reads each project's authorized and access keys, and counts its
// static keys, and stops at the first failure.
func readKeys(ctx componentsdk.CollectorContext, client *nebius.Client, projects []nebius.Project) ([]nebius.Key, int, error) {
	var keys []nebius.Key
	static := 0
	for _, p := range projects {
		authorized, err := client.ListAuthorizedKeys(ctx.Context(), p.ID)
		if err != nil {
			return nil, 0, err
		}
		access, err := client.ListAccessKeys(ctx.Context(), p.ID)
		if err != nil {
			return nil, 0, err
		}
		n, err := client.ListStaticKeys(ctx.Context(), p.ID)
		if err != nil {
			return nil, 0, err
		}
		keys = append(keys, authorized...)
		keys = append(keys, access...)
		static += n
	}
	return keys, static, nil
}

// groupRows lists the groups for the audit-level inventory.
func (d iam) groupRows() []GroupRow {
	rows := make([]GroupRow, len(d.groups))
	for i, g := range d.groups {
		roles := make([]RoleRow, len(g.permits))
		for j, p := range g.permits {
			roles[j] = RoleRow{Role: p.Role, ResourceID: p.ResourceID}
		}
		rows[i] = GroupRow{ID: g.ID, Name: g.Name, ParentID: g.ParentID, Roles: roles, MemberCount: len(g.members)}
	}
	return rows
}

// rolesOf gives each member the roles its groups hold, by the resource
// they are held on.
func (d iam) rolesOf() map[string][]nebius.Permit {
	roles := map[string][]nebius.Permit{}
	for _, g := range d.groups {
		for _, m := range g.members {
			roles[m.ID] = append(roles[m.ID], g.permits...)
		}
	}
	return roles
}

func onTenantOrProject(resource string) bool {
	return nebius.IsTenantID(resource) || nebius.IsProjectID(resource)
}

// admins counts the active users who hold admin on the tenant or a project.
// A user holding a role the collector doesn't know could be an admin, so the
// count is left out.
func admins(d iam, users []nebius.TenantUser, feds federations, gaps gapLog) (*Admins, error) {
	if d.groupsErr != nil {
		return nil, d.groupsErr
	}
	roles := d.rolesOf()
	count, local := 0, 0
	for _, u := range users {
		if !u.Member() {
			continue
		}
		admin, err := holdsAdmin(roles[u.ID])
		if err != nil {
			return nil, err
		}
		if admin {
			count++
			if !feds.sso(u) {
				local++
			}
		}
	}
	out := &Admins{AdminCount: count}
	if feds.err != nil {
		gaps.notCollected(feds.err, "/admins/local_admin_count")
	} else {
		out.LocalAdminCount = &local
	}
	return out, nil
}

// holdsAdmin reports whether a member's roles hold admin on the tenant or a
// project. When none does, a role the collector doesn't know could be one
// that does, so it is an error.
func holdsAdmin(roles []nebius.Permit) (bool, error) {
	var unknown error
	for _, p := range roles {
		if slices.Contains(adminRoles, p.Role) && onTenantOrProject(p.ResourceID) {
			return true, nil
		}
		if unknown == nil && !knownRole(p.Role) {
			unknown = notRead("a member holds the role %q, which the collector doesn't recognize", p.Role)
		}
	}
	return false, unknown
}

// readMemberRows lists the tenant's people with their names, email addresses
// and roles. It returns nil, with a gap, when the groups or the profiles
// could not be read.
func readMemberRows(ctx componentsdk.CollectorContext, client *nebius.Client, gaps gapLog, tenant string, d iam, users []nebius.TenantUser, feds federations) []MemberRow {
	if d.groupsErr != nil {
		gaps.notCollected(d.groupsErr, memberInventory)
		return nil
	}
	profiles, err := client.ListUserProfiles(ctx.Context(), tenant)
	if err != nil {
		gaps.notCollected(err, memberInventory)
		return nil
	}
	permits, roles := d.rolesOf(), d.memberRoles()
	rows := make([]MemberRow, len(users))
	for i, u := range users {
		at := fmt.Sprintf("%s/%d", memberInventory, i)
		row := MemberRow{ID: u.ID, State: u.State, Invited: u.Invited, Roles: roles[u.ID]}
		if row.Roles == nil {
			row.Roles = []MemberRoleRow{}
		}
		switch {
		case u.Invited:
		case feds.err != nil:
			gaps.notCollected(feds.err, at+"/sso")
		default:
			sso := feds.sso(u)
			row.SSO = &sso
		}
		if admin, err := holdsAdmin(permits[u.ID]); err != nil {
			gaps.notCollected(err, at+"/admin")
		} else {
			row.Admin = &admin
		}
		profile, listed := profiles[u.ID]
		if !listed {
			err := componentsdk.CodeError(componentsdk.CodeInvalidResponse, fmt.Errorf("%s: a user is missing from the list of profiles", nebius.OpListUserProfiles))
			profile = nebius.UserProfile{NameErr: err, EmailErr: err}
		}
		row.Name, row.Email = profile.Name, profile.Email
		if profile.NameErr != nil {
			gaps.notCollected(profile.NameErr, at+"/name")
		}
		if profile.EmailErr != nil {
			gaps.notCollected(profile.EmailErr, at+"/email")
		}
		rows[i] = row
	}
	return rows
}

// memberRoles gives each member the roles their groups hold, with the group
// each comes from.
func (d iam) memberRoles() map[string][]MemberRoleRow {
	roles := map[string][]MemberRoleRow{}
	for _, g := range d.groups {
		for _, m := range g.members {
			for _, p := range g.permits {
				roles[m.ID] = append(roles[m.ID], MemberRoleRow{RoleRow: RoleRow{Role: p.Role, ResourceID: p.ResourceID}, GroupID: g.ID})
			}
		}
	}
	return roles
}

// credentials rolls up the active keys. A key's service account can write
// when its groups hold a write role anywhere, and is unrestricted when they
// hold admin on the tenant: Nebius keys carry no IP limit, so the account's
// roles are the key's scope.
func credentials(d iam, now time.Time, gaps gapLog) (*Credentials, error) {
	if d.keysErr != nil {
		return nil, d.keysErr
	}
	if d.groupsErr != nil {
		return nil, d.groupsErr
	}
	if d.staticKeys > 0 {
		return nil, notRead("the tenant holds %d static keys, whose fields the collector doesn't read yet", d.staticKeys)
	}
	roles := d.rolesOf()
	out := &Credentials{Keys: []KeyRow{}}
	unused, accessKeys := 0, 0
	for _, k := range d.keys {
		switch k.State {
		case nebius.KeyActive:
		case nebius.KeyInactive, nebius.KeyExpired, nebius.KeyDeleting, nebius.KeyDeleted:
			continue
		default:
			return nil, notRead("a key's state is %q, which the collector doesn't recognize", k.State)
		}
		write, unrestricted := false, false
		for _, p := range roles[k.AccountID] {
			if !knownRole(p.Role) {
				return nil, notRead("a service account holds the role %q, which the collector doesn't recognize", p.Role)
			}
			if slices.Contains(writeRoles, p.Role) {
				write = true
			}
			if slices.Contains(adminRoles, p.Role) && nebius.IsTenantID(p.ResourceID) {
				unrestricted = true
			}
		}
		out.CredentialCount++
		if k.ExpiresAt.IsZero() {
			out.NeverExpiringCount++
		}
		if now.Sub(k.CreatedAt) > staleAfter {
			out.RotationOverdueCount++
		}
		if write {
			out.WriteAccessCount++
		}
		if unrestricted {
			out.UnrestrictedCount++
		}
		if !k.LastUseKnown {
			accessKeys++
		} else if k.LastUsedAt.IsZero() || now.Sub(k.LastUsedAt) > staleAfter {
			unused++
		}
		out.Keys = append(out.Keys, keyRow(k))
	}
	if accessKeys > 0 {
		gaps.notCollectedCode(componentsdk.CodeUnsupported, fmt.Sprintf("%d access keys report no last use", accessKeys), "/credentials/unused_count")
	} else {
		out.UnusedCount = &unused
	}
	return out, nil
}

func keyRow(k nebius.Key) KeyRow {
	return KeyRow{ID: k.ID, Kind: k.Kind, ServiceAccountID: k.AccountID, CreatedAt: k.CreatedAt.Format(time.RFC3339),
		ExpiresAt: timeOrNil(k.ExpiresAt), LastUsedAt: timeOrNil(k.LastUsedAt)}
}
