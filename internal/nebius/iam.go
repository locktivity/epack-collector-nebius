package nebius

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk"
)

// TenantUser is a tenant user account: a person in the tenant.
// FederationID names the federation the user signs in through: one of the
// tenant's own SAML federations, or one Nebius runs for a Google, GitHub or
// Microsoft sign-in, such as federation-e00google. It is empty for an Invited
// user, who has not accepted their invitation and cannot sign in yet.
type TenantUser struct {
	ID           string
	State        string
	FederationID string
	Invited      bool
}

// Tenant user states, as Nebius names them.
const (
	UserActive   = "ACTIVE"
	UserInactive = "INACTIVE"
	UserBlocked  = "BLOCKED"
)

// UserProfile is a person's name and email address. An empty one has an error
// that says why Nebius gave none.
type UserProfile struct {
	Name, Email       string
	NameErr, EmailErr error
}

// Member reports whether the user counts as a member of the tenant: an active
// account whose invitation, if there was one, has been accepted.
func (u TenantUser) Member() bool { return u.State == UserActive && !u.Invited }

// Group is an IAM group: the only thing Nebius grants roles to.
type Group struct {
	ID       string
	Name     string
	ParentID string
}

// Permit is one role a group holds on one resource, such as a tenant or a
// project.
type Permit struct {
	Role       string
	ResourceID string
}

// Member is one member of a group: a tenant user account or a service
// account, told apart by the ID's prefix.
type Member struct {
	ID   string
	Kind string
}

// Member kinds.
const (
	MemberUser           = "user"
	MemberServiceAccount = "service_account"
)

// Key is a machine credential: an authorized key or an access key.
type Key struct {
	ID        string
	Kind      string
	AccountID string
	State     string
	CreatedAt time.Time
	// ExpiresAt is zero when the key never expires, which Nebius sends as
	// 1970-01-01T00:00:00Z.
	ExpiresAt time.Time
	// LastUsedAt is zero when the key was never used. It is meaningful only
	// when LastUseKnown is true: authorized keys report it once used, and
	// access keys never do.
	LastUsedAt   time.Time
	LastUseKnown bool
}

// Key kinds.
const (
	KeyAuthorized = "authorized_key"
	KeyAccess     = "access_key"
)

// Key states, as Nebius names them. Only an active key is a credential.
const (
	KeyActive   = "ACTIVE"
	KeyInactive = "INACTIVE"
	KeyExpired  = "EXPIRED"
	KeyDeleting = "DELETING"
	KeyDeleted  = "DELETED"
)

// Federation states, as Nebius names them.
const (
	FederationActive   = "ACTIVE"
	FederationInactive = "INACTIVE"
)

// neverExpires is how Nebius writes a key with no expiry.
var neverExpires = time.Unix(0, 0).UTC()

// IsTenantID reports whether id names a tenant rather than a project or
// another resource.
func IsTenantID(id string) bool { return strings.HasPrefix(id, "tenant-") }

// IsProjectID reports whether id names a project.
func IsProjectID(id string) bool { return strings.HasPrefix(id, "project-") }

// emptyAnswer is the error for a list that can't be empty when the key can
// read it, since Nebius leaves an empty list out of the answer rather than
// refusing.
func emptyAnswer(resp *http.Response, op, why string) error {
	return componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodePermissionDenied, fmt.Errorf("%s: %s", op, why)))
}

// ListTenantUsers lists the tenant's user accounts. A user with no
// metadata.id or status.state, or with neither a status.federationId nor the
// status.invitationId of an open invitation, is a malformed response,
// and a state the collector doesn't know could count either way, so it is
// not_read. An empty list is permission_denied, since every tenant has its
// owner.
func (c *Client) ListTenantUsers(ctx context.Context, tenantID string) ([]TenantUser, error) {
	users, resp, err := listOf(ctx, c, OpListTenantUsers, url.Values{"parentId": {tenantID}}, func(item Resource) (TenantUser, error) {
		var status struct {
			State        string `json:"state"`
			FederationID string `json:"federationId"`
			InvitationID string `json:"invitationId"`
		}
		if json.Unmarshal(item.Status, &status) != nil || status.State == "" || item.Metadata.ID == "" {
			return TenantUser{}, invalidResponse(OpListTenantUsers, "lists a user with no metadata.id or status.state")
		}
		if status.FederationID == "" && status.InvitationID == "" {
			return TenantUser{}, invalidResponse(OpListTenantUsers, "lists a user with neither a status.federationId nor a status.invitationId")
		}
		switch status.State {
		case UserActive, UserInactive, UserBlocked:
		default:
			return TenantUser{}, notRead("%s: a user's state is %q, which the collector doesn't recognize", OpListTenantUsers, status.State)
		}
		return TenantUser{ID: item.Metadata.ID, State: status.State, FederationID: status.FederationID, Invited: status.FederationID == ""}, nil
	})
	if err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, emptyAnswer(resp, OpListTenantUsers, "the tenant's user list came back empty, and every tenant has its owner")
	}
	return users, nil
}

// ListUserProfiles reads the name and email address of each of the tenant's
// users, by user account ID. Nebius answers 200 with an error in place of the
// attributes of a user whose profile it could not look up. The attributes
// also hold a phone number and a picture, which are never decoded. An email
// address can be empty, as Nebius allows for a federation's user.
func (c *Client) ListUserProfiles(ctx context.Context, tenantID string) (map[string]UserProfile, error) {
	items, resp, err := c.listRaw(ctx, OpListUserProfiles, url.Values{"parentId": {tenantID}})
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, emptyAnswer(resp, OpListUserProfiles, "the tenant's user list came back empty, and every tenant has its owner")
	}
	profiles := make(map[string]UserProfile, len(items))
	for _, raw := range items {
		var item struct {
			Account    Resource `json:"tenantUserAccount"`
			Attributes *struct {
				Name  string `json:"name"`
				Email string `json:"email"`
			} `json:"attributes"`
			Error *struct{} `json:"error"`
		}
		if json.Unmarshal(raw, &item) != nil || item.Account.Metadata.ID == "" {
			return nil, componentsdk.ResponseError(resp, invalidResponse(OpListUserProfiles, "lists a user with no tenantUserAccount.metadata.id"))
		}
		var p UserProfile
		switch {
		case item.Error != nil:
			err := componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodeVendorError, fmt.Errorf("%s: Nebius could not look a user's profile up", OpListUserProfiles)))
			p.NameErr, p.EmailErr = err, err
		case item.Attributes == nil:
			err := componentsdk.ResponseError(resp, invalidResponse(OpListUserProfiles, "lists a user with neither attributes nor an error"))
			p.NameErr, p.EmailErr = err, err
		default:
			p.Name, p.Email = item.Attributes.Name, item.Attributes.Email
			if p.Name == "" {
				p.NameErr = componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodeUnsupported, fmt.Errorf("%s: Nebius has no name for a user", OpListUserProfiles)))
			}
			if p.Email == "" {
				p.EmailErr = componentsdk.ResponseError(resp, componentsdk.CodeError(componentsdk.CodeUnsupported, fmt.Errorf("%s: Nebius has no email address for a user", OpListUserProfiles)))
			}
		}
		profiles[item.Account.Metadata.ID] = p
	}
	return profiles, nil
}

// ListGroups lists the groups directly under parent, a tenant or a project.
// A tenant's list is never empty, since Nebius makes admins, editors,
// viewers and auditors with it, so an empty one means the key can't see
// groups. A project's list is often empty.
func (c *Client) ListGroups(ctx context.Context, parent string) ([]Group, error) {
	groups, resp, err := listOf(ctx, c, OpListGroups, url.Values{"parentId": {parent}}, func(item Resource) (Group, error) {
		if item.Metadata.ID == "" {
			return Group{}, invalidResponse(OpListGroups, "lists a group with no metadata.id")
		}
		return Group{ID: item.Metadata.ID, Name: item.Metadata.Name, ParentID: item.Metadata.ParentID}, nil
	})
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 && IsTenantID(parent) {
		return nil, emptyAnswer(resp, OpListGroups, "the tenant's group list came back empty, and every tenant has its default groups")
	}
	return groups, nil
}

// ListPermits lists the roles group holds. A permit with no role or resource
// is a malformed response.
func (c *Client) ListPermits(ctx context.Context, group string) ([]Permit, error) {
	permits, _, err := listOf(ctx, c, OpListAccessPermits, url.Values{"parentId": {group}}, func(item Resource) (Permit, error) {
		var spec struct {
			Role       string `json:"role"`
			ResourceID string `json:"resourceId"`
		}
		if json.Unmarshal(item.Spec, &spec) != nil || spec.Role == "" || spec.ResourceID == "" {
			return Permit{}, invalidResponse(OpListAccessPermits, "lists a permit with no spec.role or spec.resourceId")
		}
		return Permit{Role: spec.Role, ResourceID: spec.ResourceID}, nil
	})
	return permits, err
}

// ListMembers lists group's members. A member whose ID is neither a tenant
// user account's nor a service account's is one the collector can't place.
func (c *Client) ListMembers(ctx context.Context, group string) ([]Member, error) {
	members, _, err := listOf(ctx, c, OpListGroupMembers, url.Values{"parentId": {group}}, func(item Resource) (Member, error) {
		var spec struct {
			MemberID string `json:"memberId"`
		}
		if json.Unmarshal(item.Spec, &spec) != nil || spec.MemberID == "" {
			return Member{}, invalidResponse(OpListGroupMembers, "lists a membership with no spec.memberId")
		}
		kind, err := memberKind(spec.MemberID)
		return Member{ID: spec.MemberID, Kind: kind}, err
	})
	return members, err
}

func memberKind(id string) (string, error) {
	switch {
	case strings.HasPrefix(id, "tenantuseraccount-"):
		return MemberUser, nil
	case strings.HasPrefix(id, "serviceaccount-"), id == "REDACTED":
		// A recording scrubs the collector's own service account ID, which
		// every list shows as REDACTED.
		return MemberServiceAccount, nil
	}
	return "", notRead("%s: a group member's ID has a prefix the collector doesn't recognize", OpListGroupMembers)
}

// ListAuthorizedKeys lists project's authorized keys. They report
// status.lastUsedAt once used and leave it out until then.
func (c *Client) ListAuthorizedKeys(ctx context.Context, project string) ([]Key, error) {
	return c.listKeys(ctx, OpListAuthPublicKeys, KeyAuthorized, project, true)
}

// ListAccessKeys lists project's access keys, which report no last use.
func (c *Client) ListAccessKeys(ctx context.Context, project string) ([]Key, error) {
	return c.listKeys(ctx, OpListAccessKeys, KeyAccess, project, false)
}

// ListStaticKeys lists project's static keys. The collector has seen no
// static key's fields yet, so it reads only how many there are.
func (c *Client) ListStaticKeys(ctx context.Context, project string) (int, error) {
	keys, _, err := listOf(ctx, c, OpListStaticKeys, url.Values{"parentId": {project}}, func(Resource) (struct{}, error) { return struct{}{}, nil })
	return len(keys), err
}

func (c *Client) listKeys(ctx context.Context, op, kind, project string, reportsUse bool) ([]Key, error) {
	keys, _, err := listOf(ctx, c, op, url.Values{"parentId": {project}}, func(item Resource) (Key, error) {
		return parseKey(item, op, kind, reportsUse)
	})
	return keys, err
}

func parseKey(item Resource, op, kind string, reportsUse bool) (Key, error) {
	var spec struct {
		Account struct {
			ServiceAccount struct {
				ID string `json:"id"`
			} `json:"serviceAccount"`
		} `json:"account"`
		ExpiresAt string `json:"expiresAt"`
	}
	var status struct {
		State      string `json:"state"`
		LastUsedAt string `json:"lastUsedAt"`
	}
	if json.Unmarshal(item.Spec, &spec) != nil || json.Unmarshal(item.Status, &status) != nil {
		return Key{}, invalidResponse(op, "lists a key whose spec or status is not an object")
	}
	if item.Metadata.ID == "" || spec.Account.ServiceAccount.ID == "" || status.State == "" || spec.ExpiresAt == "" || item.Metadata.CreatedAt == "" {
		return Key{}, invalidResponse(op, "lists a key with no metadata.id, metadata.createdAt, spec.account.serviceAccount.id, spec.expiresAt or status.state")
	}
	created, err := time.Parse(time.RFC3339Nano, item.Metadata.CreatedAt)
	if err != nil {
		return Key{}, invalidResponse(op, "lists a key whose metadata.createdAt is not a time")
	}
	expires, err := time.Parse(time.RFC3339Nano, spec.ExpiresAt)
	if err != nil {
		return Key{}, invalidResponse(op, "lists a key whose spec.expiresAt is not a time")
	}
	if expires.Equal(neverExpires) {
		expires = time.Time{}
	}
	key := Key{ID: item.Metadata.ID, Kind: kind, AccountID: spec.Account.ServiceAccount.ID, State: status.State, CreatedAt: created, ExpiresAt: expires, LastUseKnown: reportsUse}
	if reportsUse && status.LastUsedAt != "" {
		used, err := time.Parse(time.RFC3339Nano, status.LastUsedAt)
		if err != nil {
			return Key{}, invalidResponse(op, "lists a key whose status.lastUsedAt is not a time")
		}
		key.LastUsedAt = used
	}
	return key, nil
}

// Project is a project of the tenant and the region it is in.
type Project struct {
	ID     string
	Region string
}

// ListProjects lists the tenant's projects with their regions. Nebius makes
// one in each region with the tenant, so an empty list means the key can't
// see them.
func (c *Client) ListProjects(ctx context.Context, tenant string) ([]Project, error) {
	projects, resp, err := listOf(ctx, c, OpListProjects, url.Values{"parentId": {tenant}}, func(item Resource) (Project, error) {
		var spec struct {
			Region string `json:"region"`
		}
		if json.Unmarshal(item.Spec, &spec) != nil || spec.Region == "" || item.Metadata.ID == "" {
			return Project{}, invalidResponse(OpListProjects, "lists a project with no metadata.id or spec.region")
		}
		return Project{ID: item.Metadata.ID, Region: spec.Region}, nil
	})
	if err != nil {
		return nil, err
	}
	if len(projects) == 0 {
		return nil, emptyAnswer(resp, OpListProjects, "the tenant's project list came back empty, and Nebius makes a project in each region with the tenant")
	}
	return projects, nil
}

// Federation is one of the tenant's own SAML federations.
type Federation struct {
	ID     string
	Name   string
	Active bool
}

// ListFederations lists the tenant's own SAML federations. The sign-in
// federations Nebius runs for Google, GitHub and Microsoft are not among
// them.
func (c *Client) ListFederations(ctx context.Context, tenant string) ([]Federation, error) {
	feds, _, err := listOf(ctx, c, OpListFederations, url.Values{"parentId": {tenant}}, func(item Resource) (Federation, error) {
		// spec.active is deprecated and ignored, as Nebius's proto says;
		// status.state holds whether the federation lets people sign in.
		var status struct {
			State string `json:"state"`
		}
		if item.Metadata.ID == "" || json.Unmarshal(item.Status, &status) != nil || status.State == "" {
			return Federation{}, invalidResponse(OpListFederations, "lists a federation with no metadata.id or status.state")
		}
		switch status.State {
		case FederationActive, FederationInactive:
		default:
			return Federation{}, notRead("%s: a federation's state is %q, which the collector doesn't recognize", OpListFederations, status.State)
		}
		return Federation{ID: item.Metadata.ID, Name: item.Metadata.Name, Active: status.State == FederationActive}, nil
	})
	return feds, err
}
