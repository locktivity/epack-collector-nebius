package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/locktivity/epack/componentsdk/collectortest"
	"github.com/locktivity/epack/componentsdk/collectortest/roster"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"

	"github.com/locktivity/epack-collector-nebius/internal/nebius"
)

// simBuilt are the operations the simulator answers from the roster. Every
// other answer, such as the tenant, its projects, Audit Logs, Kubernetes,
// disks and static keys, is replayed as recorded, since no normalized value
// the roster decides comes from it.
var simBuilt = []string{
	nebius.OpListFederations, nebius.OpListTenantUsers, nebius.OpListUserProfiles,
	nebius.OpListGroups, nebius.OpListAccessPermits, nebius.OpListGroupMembers,
	nebius.OpListAuthPublicKeys, nebius.OpListAccessKeys,
	nebius.OpListBuckets, nebius.OpListSecurityGroups, nebius.OpListSecurityRules,
	nebius.OpListPostgresClusters, nebius.OpListPostgresBackups,
}

// simPaths are the built operations' paths, as the client sends them.
var simPaths = map[string]string{
	nebius.OpListFederations:      "/iam/v1/federations",
	nebius.OpListTenantUsers:      "/iam/v1/tenant-user-accounts",
	nebius.OpListUserProfiles:     "/iam/v1/tenant-user-account-with-attributes",
	nebius.OpListGroups:           "/iam/v1/groups",
	nebius.OpListAccessPermits:    "/iam/v1/access-permits",
	nebius.OpListGroupMembers:     "/iam/v1/group-memberships/list-members",
	nebius.OpListAuthPublicKeys:   "/iam/v1/auth-public-keys",
	nebius.OpListAccessKeys:       "/iam/v2/access-keys",
	nebius.OpListBuckets:          "/storage/v1/buckets",
	nebius.OpListSecurityGroups:   "/vpc/v1/security-groups",
	nebius.OpListSecurityRules:    "/vpc/v1/security-rules",
	nebius.OpListPostgresClusters: "/msp/postgresql/v1alpha1/clusters",
	nebius.OpListPostgresBackups:  "/msp/postgresql/v1alpha1/backups/list-by-cluster",
}

// simItems are the fields the built operations' answers hold their items in.
var simItems = map[string]string{
	nebius.OpListGroupMembers:     "memberships",
	nebius.OpListPostgresClusters: "clusters",
	nebius.OpListPostgresBackups:  "backups",
}

func itemsField(op string) string {
	if f, ok := simItems[op]; ok {
		return f
	}
	return "items"
}

// simListURL is the first page of op's list under the query, as the client
// asks for it.
func simListURL(op string, query url.Values) string {
	q := url.Values{"pageSize": {"100"}}
	for k, v := range query {
		q[k] = v
	}
	return "https://" + nebius.Host + simPaths[op] + "?" + q.Encode()
}

// sim builds one tenant's answers.
type sim struct {
	r        *roster.Roster
	now      time.Time
	rec      *simulate.Recorded
	pageSize int
	out      []collectortest.Response
	// recorded holds the recorded answers of the built operations by URL,
	// for the parts of the tenant the roster doesn't list, such as the
	// groups Nebius makes in each region's project.
	recorded map[string]collectortest.Response
	// tenant is the tenant's ID, and projects the IDs of every project the
	// recording lists, which the IAM reads walk.
	tenant   string
	projects []string
	// accountIDs are the IDs of the roster's people and service accounts,
	// and federation the ID of the tenant's SAML federation.
	accountIDs map[string]string
	federation string
}

func newNebiusSim(r *roster.Roster, now time.Time, rec *simulate.Recorded, recorded []collectortest.Response, pageSize int) []collectortest.Response {
	s := &sim{r: r, now: now, rec: rec, pageSize: pageSize, recorded: map[string]collectortest.Response{}, accountIDs: map[string]string{}}
	for _, res := range recorded {
		switch res.Operation {
		case nebius.OpGetTenant:
			s.tenant = s.bodyOf(res)["metadata"].(map[string]any)["id"].(string)
		case nebius.OpListProjects:
			for _, p := range s.itemsOf(res, "items") {
				s.projects = append(s.projects, p["metadata"].(map[string]any)["id"].(string))
			}
		}
		if slices.Contains(simBuilt, res.Operation) {
			s.recorded[res.URL] = res
			continue
		}
		s.out = append(s.out, res)
	}
	for _, a := range r.Accounts {
		s.accountIDs[a.Key] = s.accountID(a)
	}
	s.federations()
	s.users()
	s.groups()
	s.keys()
	for _, p := range r.Cloud.Accounts {
		if p.CollectorAccess {
			s.project(p)
		}
	}
	return s.out
}

// nebiusID is a stable ID for a roster key in Nebius's form: the kind, a
// region code, and 18 lowercase letters and digits.
func nebiusID(prefix, key string) string {
	sum := sha256.Sum256([]byte(prefix + "/" + key))
	return prefix + "-e00" + hex.EncodeToString(sum[:])[:18]
}

// short is the last part of a roster key such as main/ssh-world.
func short(key string) string { return key[strings.LastIndex(key, "/")+1:] }

func extraString(e roster.Extra, name string) string {
	var v string
	simulate.Extra(e, name, &v)
	return v
}

func (s *sim) bodyOf(res collectortest.Response) map[string]any {
	var body map[string]any
	if err := json.Unmarshal([]byte(res.Body), &body); err != nil {
		panic(err)
	}
	return body
}

func (s *sim) itemsOf(res collectortest.Response, field string) []map[string]any {
	var out []map[string]any
	items, _ := s.bodyOf(res)[field].([]any)
	for _, item := range items {
		out = append(out, item.(map[string]any))
	}
	return out
}

// recordedItems are the items of the recorded answer to op under the query,
// if there is one.
func (s *sim) recordedItems(op string, query url.Values) []map[string]any {
	res, ok := s.recorded[simListURL(op, query)]
	if !ok {
		return nil
	}
	return s.itemsOf(res, itemsField(op))
}

func metadata(item map[string]any) map[string]any {
	m, _ := item["metadata"].(map[string]any)
	return m
}

func nameOf(item map[string]any) string {
	n, _ := metadata(item)["name"].(string)
	return n
}

func idOf(item map[string]any) string {
	id, _ := metadata(item)["id"].(string)
	return id
}

// list answers op's list under the query in pages of pageSize, each but the
// last with a nextPageToken. An empty list is {}, as Nebius sends it.
func (s *sim) list(op string, query url.Values, items []any) {
	first := simListURL(op, query)
	field := itemsField(op)
	size := len(items)
	if s.pageSize > 0 && s.pageSize < size {
		size = s.pageSize
	}
	if size == 0 {
		s.out = append(s.out, collectortest.Response{Operation: op, URL: first, Body: "{}"})
		return
	}
	token := ""
	for start := 0; start < len(items); start += size {
		end := min(start+size, len(items))
		body := map[string]any{field: items[start:end]}
		if end < len(items) {
			body["nextPageToken"] = fmt.Sprintf("page-%d", end)
		}
		at := first
		if token != "" {
			at += "&pageToken=" + token
		}
		s.out = append(s.out, collectortest.Response{Operation: op, URL: at, Body: simulate.JSON(body)})
		token = fmt.Sprintf("page-%d", end)
	}
}

func (s *sim) days(n int) string { return s.now.AddDate(0, 0, n).UTC().Format(time.RFC3339Nano) }

// isMember reports whether a is a person in the tenant rather than a service
// account.
func (s *sim) isMember(a roster.Account) bool { return s.r.Terms.AccountKinds[a.Kind] == "member" }

func (s *sim) accountID(a roster.Account) string {
	if s.isMember(a) {
		return nebiusID("tenantuseraccount", a.Key)
	}
	return nebiusID("serviceaccount", a.Key)
}

func (s *sim) project(p roster.CloudAccount) {
	s.buckets(p)
	s.network(p)
	s.databases(p)
}

// projectOf is the roster's cloud account with key.
func (s *sim) projectOf(key string) roster.CloudAccount {
	i := slices.IndexFunc(s.r.Cloud.Accounts, func(a roster.CloudAccount) bool { return a.Key == key })
	return s.r.Cloud.Accounts[i]
}

// federations answers the tenant's own SAML federations: each identity
// provider the roster lists, once, with the recorded federation's ID when
// it has the recorded one's name.
func (s *sim) federations() {
	recorded := s.recordedItems(nebius.OpListFederations, url.Values{"parentId": {s.tenant}})
	var items []any
	seen := map[string]bool{}
	for _, p := range s.r.Cloud.Accounts {
		for _, idp := range p.IdentityProviders {
			if seen[idp.Key] || s.r.Terms.CloudIdentityProviders[idp.Kind] != "saml" {
				continue
			}
			seen[idp.Key] = true
			item := s.rec.Like(nebius.OpListFederations, "items")
			id := nebiusID("federation", idp.Key)
			if i := slices.IndexFunc(recorded, func(r map[string]any) bool { return nameOf(r) == idp.Key }); i >= 0 {
				id = idOf(recorded[i])
			}
			simulate.Set(item, "metadata/id", id)
			simulate.Set(item, "metadata/parentId", s.tenant)
			simulate.Set(item, "metadata/name", idp.Key)
			state := "ACTIVE"
			var inactive bool
			simulate.Extra(idp.Extra, "inactive", &inactive)
			if inactive {
				state = "INACTIVE"
			}
			simulate.Set(item, "status/state", state)
			if s.federation == "" {
				s.federation = id
			}
			items = append(items, item)
		}
	}
	s.list(nebius.OpListFederations, url.Values{"parentId": {s.tenant}}, items)
}

// federationOf is the federation a person signs in through: the tenant's
// own for an SSO login, and the one Nebius runs for a social login, such as
// federation-e00google, otherwise.
func (s *sim) federationOf(a roster.Account) string {
	for _, l := range a.Logins {
		if s.r.Terms.LoginMethods[l] == "sso" && s.federation != "" {
			return s.federation
		}
	}
	login := "google"
	if len(a.Logins) > 0 {
		login = a.Logins[0]
	}
	return "federation-e00" + login
}

// userState is a person's state as Nebius names it.
func userState(a roster.Account) string {
	if !a.Enabled {
		return nebius.UserBlocked
	}
	return nebius.UserActive
}

// users answers the tenant's people, and their profiles.
func (s *sim) users() {
	var items, profiles []any
	for _, a := range s.r.Accounts {
		if !s.isMember(a) {
			continue
		}
		item := s.rec.Like(nebius.OpListTenantUsers, "items")
		simulate.Set(item, "metadata/id", s.accountIDs[a.Key])
		simulate.Set(item, "metadata/parentId", s.tenant)
		simulate.Set(item, "status/state", userState(a))
		simulate.Set(item, "status/federationId", s.federationOf(a))
		items = append(items, item)
		profile := s.rec.Like(nebius.OpListUserProfiles, "items")
		profile["tenantUserAccount"] = item
		simulate.Set(profile, "attributes/email", a.Key+"@example.com")
		profiles = append(profiles, profile)
	}
	s.list(nebius.OpListTenantUsers, url.Values{"parentId": {s.tenant}}, items)
	s.list(nebius.OpListUserProfiles, url.Values{"parentId": {s.tenant}}, profiles)
}

// heldOn is where a group holds the roles the roster gives it: on the
// tenant when it holds the same roles on every project the roster lists,
// as Nebius's built-in groups do, and on each project otherwise.
func (s *sim) heldOn(g roster.Group) map[string][]string {
	out := map[string][]string{}
	var first []string
	everywhere := len(g.CloudAccess) == len(s.r.Cloud.Accounts)
	for i, p := range s.r.Cloud.Accounts {
		roles := g.CloudAccess[p.Key].Roles
		if i == 0 {
			first = roles
		}
		if !slices.Equal(roles, first) || len(roles) == 0 {
			everywhere = false
		}
	}
	if everywhere {
		out[s.tenant] = first
		return out
	}
	for _, p := range s.r.Cloud.Accounts {
		if roles := g.CloudAccess[p.Key].Roles; len(roles) > 0 {
			out[s.projectOf(p.Key).ID] = roles
		}
	}
	return out
}

// groups answers the groups under the tenant and each project, each with its
// permits and members. The roster's groups are the tenant's; a group the
// recording holds that the roster doesn't, such as auditors or the
// project-editors group Nebius makes in each region's project, is replayed
// as recorded, as are the members of a roster group that aren't the
// roster's, such as the mlflow-sa service account Nebius makes in each
// region.
func (s *sim) groups() {
	recorded := s.recordedItems(nebius.OpListGroups, url.Values{"parentId": {s.tenant}})
	var items []any
	for _, g := range s.r.Groups {
		item := s.rec.Like(nebius.OpListGroups, "items")
		id := nebiusID("group", g.Key)
		var kept []map[string]any
		if i := slices.IndexFunc(recorded, func(r map[string]any) bool { return nameOf(r) == g.Key }); i >= 0 {
			id = idOf(recorded[i])
			kept = s.othersIn(id)
		}
		simulate.Set(item, "metadata/id", id)
		simulate.Set(item, "metadata/parentId", s.tenant)
		simulate.Set(item, "metadata/name", g.Key)
		simulate.Set(item, "status", s.memberCounts(g, kept))
		items = append(items, item)
		s.permits(g, id)
		s.members(g, id, kept)
	}
	for _, r := range recorded {
		if !slices.ContainsFunc(s.r.Groups, func(g roster.Group) bool { return g.Key == nameOf(r) }) {
			items = append(items, r)
			s.replay(nebius.OpListAccessPermits, idOf(r))
			s.replay(nebius.OpListGroupMembers, idOf(r))
		}
	}
	s.list(nebius.OpListGroups, url.Values{"parentId": {s.tenant}}, items)
	for _, p := range s.projects {
		var items []any
		for _, r := range s.recordedItems(nebius.OpListGroups, url.Values{"parentId": {p}}) {
			items = append(items, r)
			s.replay(nebius.OpListAccessPermits, idOf(r))
			s.replay(nebius.OpListGroupMembers, idOf(r))
		}
		s.list(nebius.OpListGroups, url.Values{"parentId": {p}}, items)
	}
}

// memberCounts is a group's status: how many members it has of each kind,
// each left out when none, as Nebius sends it.
func (s *sim) memberCounts(g roster.Group, kept []map[string]any) map[string]any {
	people, services := 0, len(kept)
	for _, key := range g.Members {
		i := slices.IndexFunc(s.r.Accounts, func(a roster.Account) bool { return a.Key == key })
		switch {
		case i < 0:
		case s.isMember(s.r.Accounts[i]):
			people++
		default:
			services++
		}
	}
	status := map[string]any{}
	if people+services > 0 {
		status["membersCount"] = people + services
	}
	if services > 0 {
		status["serviceAccountsCount"] = services
	}
	if people > 0 {
		status["tenantUserAccountsCount"] = people
	}
	return status
}

// replay answers op's list under parent with the recorded items.
func (s *sim) replay(op, parent string) {
	var items []any
	for _, r := range s.recordedItems(op, url.Values{"parentId": {parent}}) {
		items = append(items, r)
	}
	s.list(op, url.Values{"parentId": {parent}}, items)
}

// othersIn are the recorded members of the group with id that are service
// accounts the roster doesn't list.
func (s *sim) othersIn(id string) []map[string]any {
	var out []map[string]any
	for _, m := range s.recordedItems(nebius.OpListGroupMembers, url.Values{"parentId": {id}}) {
		status, _ := m["status"].(map[string]any)
		meta, _ := status["groupMemberMetadata"].(map[string]any)
		name, _ := meta["name"].(string)
		if status["serviceAccountStatus"] == nil || name == "" {
			continue
		}
		if !slices.ContainsFunc(s.r.Accounts, func(a roster.Account) bool { return a.Key == name }) {
			out = append(out, m)
		}
	}
	return out
}

// permits answers the roles a group holds: the roster's, then the recorded
// group's roles that the roster's terms don't name, such as the
// mysterybox.payload-viewer Nebius grants every tenant's editors group.
func (s *sim) permits(g roster.Group, id string) {
	var items []any
	held := s.heldOn(g)
	for _, resource := range slices.Sorted(maps.Keys(held)) {
		for _, role := range held[resource] {
			item := s.rec.Like(nebius.OpListAccessPermits, "items")
			simulate.Set(item, "metadata/id", nebiusID("accesspermit", g.Key+"/"+resource+"/"+role))
			simulate.Set(item, "metadata/parentId", id)
			simulate.Set(item, "spec/resourceId", resource)
			simulate.Set(item, "spec/role", role)
			items = append(items, item)
		}
	}
	for _, r := range s.recordedItems(nebius.OpListAccessPermits, url.Values{"parentId": {id}}) {
		role, _ := r["spec"].(map[string]any)["role"].(string)
		if _, named := s.r.Terms.CloudRoles[role]; !named {
			items = append(items, r)
		}
	}
	s.list(nebius.OpListAccessPermits, url.Values{"parentId": {id}}, items)
}

// members answers a group's members: its roster members, people and service
// accounts, then kept.
func (s *sim) members(g roster.Group, id string, kept []map[string]any) {
	var items []any
	for _, key := range g.Members {
		i := slices.IndexFunc(s.r.Accounts, func(a roster.Account) bool { return a.Key == key })
		if i < 0 {
			continue
		}
		a := s.r.Accounts[i]
		person := s.isMember(a)
		item := s.rec.Like(nebius.OpListGroupMembers, "memberships", func(m map[string]any) bool {
			status, _ := m["status"].(map[string]any)
			return (status["tenantUserAccountStatus"] != nil) == person
		})
		memberID := s.accountIDs[key]
		simulate.Set(item, "metadata/id", nebiusID("groupmembership", g.Key+"/"+key))
		simulate.Set(item, "metadata/parentId", id)
		simulate.Set(item, "spec/memberId", memberID)
		simulate.Set(item, "status/groupMemberMetadata/id", memberID)
		if person {
			simulate.Set(item, "status/tenantUserAccountStatus/state", userState(a))
			simulate.Set(item, "status/tenantUserAccountStatus/federationId", s.federationOf(a))
			simulate.Set(item, "status/groupMemberMetadata/parentId", s.tenant)
		} else {
			simulate.Set(item, "status/groupMemberMetadata/name", key)
			simulate.Set(item, "status/groupMemberMetadata/parentId", s.projectOf(a.CloudAccount).ID)
		}
		items = append(items, item)
	}
	for _, m := range kept {
		items = append(items, m)
	}
	s.list(nebius.OpListGroupMembers, url.Values{"parentId": {id}}, items)
}

// keys answers every project's authorized keys and access keys: the
// roster's in its two projects, and none in the others.
func (s *sim) keys() {
	authorized, access := map[string][]any{}, map[string][]any{}
	for _, c := range s.r.Cloud.Credentials {
		project := s.projectOf(c.CloudAccount).ID
		switch extraString(c.Extra, "kind") {
		case "authorized_key":
			authorized[project] = append(authorized[project], s.key(nebius.OpListAuthPublicKeys, c, project))
		case "access_key":
			access[project] = append(access[project], s.key(nebius.OpListAccessKeys, c, project))
		}
	}
	for _, p := range s.projects {
		s.list(nebius.OpListAuthPublicKeys, url.Values{"parentId": {p}}, authorized[p])
		s.list(nebius.OpListAccessKeys, url.Values{"parentId": {p}}, access[p])
	}
}

// neverExpires is how Nebius writes a key with no expiry.
const neverExpires = "1970-01-01T00:00:00Z"

// key renders a credential: its owner, its age, its expiry, and for an
// authorized key that was used, when, which Nebius leaves out until then.
func (s *sim) key(op string, c roster.MachineCredential, project string) map[string]any {
	used := c.LastUsedDaysAgo != nil
	item := s.rec.Like(op, "items", func(k map[string]any) bool {
		status, _ := k["status"].(map[string]any)
		return (status["lastUsedAt"] != nil) == used
	})
	prefix := "publickey"
	if op == nebius.OpListAccessKeys {
		prefix = "accesskey"
	}
	simulate.Set(item, "metadata/id", nebiusID(prefix, c.Key))
	simulate.Set(item, "metadata/parentId", project)
	age := 0
	if c.CreatedDaysAgo != nil {
		age = *c.CreatedDaysAgo
	}
	simulate.Set(item, "metadata/createdAt", s.days(-age))
	simulate.Set(item, "spec/account/serviceAccount/id", s.accountIDs[c.Owner])
	simulate.Set(item, "spec/expiresAt", neverExpires)
	if c.ExpiresInDays != nil {
		simulate.Set(item, "spec/expiresAt", s.days(*c.ExpiresInDays))
	}
	state := nebius.KeyActive
	if !c.Active {
		state = nebius.KeyInactive
	}
	simulate.Set(item, "status/state", state)
	if used {
		simulate.Set(item, "status/lastUsedAt", s.days(-*c.LastUsedDaysAgo))
	} else {
		simulate.Drop(item, "status/lastUsedAt")
	}
	return item
}

// buckets answers a project's buckets: anonymous access with the recorded
// anonymous bucket's policy, and the versioning and object audit logging
// the roster gives.
func (s *sim) buckets(p roster.CloudAccount) {
	var items []any
	for _, b := range s.r.Storage {
		if b.CloudAccount != p.Key {
			continue
		}
		item := s.rec.Like(nebius.OpListBuckets, "items", func(item map[string]any) bool {
			status, _ := item["status"].(map[string]any)
			return (status["anonymousAccessEnabled"] == true) == b.AnonymousAccess
		})
		simulate.Set(item, "metadata/id", nebiusID("storagebucket", b.Key))
		simulate.Set(item, "metadata/parentId", p.ID)
		simulate.Set(item, "metadata/name", short(b.Key))
		if v := extraString(b.Extra, "versioning_policy"); v != "" {
			simulate.Set(item, "spec/versioningPolicy", v)
		}
		if v := extraString(b.Extra, "object_audit_logging"); v != "" {
			simulate.Set(item, "spec/objectAuditLogging", v)
		}
		if b.AnonymousAccess {
			simulate.Set(item, "status/anonymousAccessEnabled", true)
		} else {
			simulate.Drop(item, "status/anonymousAccessEnabled")
			simulate.Drop(item, "spec/bucketPolicy")
		}
		items = append(items, item)
	}
	s.list(nebius.OpListBuckets, url.Values{"parentId": {p.ID}}, items)
}

// network answers a project's security groups and each one's rules. A group
// keeps the recorded ID of the recorded group it matches: the one with its
// name, or, for a group Nebius made, the recorded one Nebius made that
// matches no roster group and is the default exactly when it is. A matched
// group also keeps the recorded group's outbound rules, which the roster
// doesn't list and which count toward no value.
func (s *sim) network(p roster.CloudAccount) {
	recorded := s.recordedItems(nebius.OpListSecurityGroups, url.Values{"parentId": {p.ID}})
	claimed := map[string]bool{}
	var groups []roster.SecurityGroup
	for _, g := range s.r.SecurityGroups {
		if g.CloudAccount == p.Key {
			groups = append(groups, g)
		}
	}
	match := map[string]map[string]any{}
	for _, g := range groups {
		for _, r := range recorded {
			if nameOf(r) == short(g.Key) {
				match[g.Key], claimed[idOf(r)] = r, true
			}
		}
	}
	for _, g := range groups {
		if match[g.Key] != nil || extraString(g.Extra, "made_by") != "nebius" {
			continue
		}
		for _, r := range recorded {
			if claimed[idOf(r)] || nameIsRoster(groups, nameOf(r)) {
				continue
			}
			status, _ := r["status"].(map[string]any)
			if (status["default"] == true) == isDefault(g) {
				match[g.Key], claimed[idOf(r)] = r, true
				break
			}
		}
	}
	var items []any
	for _, g := range groups {
		item := s.rec.Like(nebius.OpListSecurityGroups, "items", func(item map[string]any) bool {
			status, _ := item["status"].(map[string]any)
			return (status["default"] == true) == isDefault(g)
		})
		id, name := nebiusID("vpcsecuritygroup", g.Key), short(g.Key)
		if r := match[g.Key]; r != nil {
			id, name = idOf(r), nameOf(r)
		}
		simulate.Set(item, "metadata/id", id)
		simulate.Set(item, "metadata/parentId", p.ID)
		simulate.Set(item, "metadata/name", name)
		if isDefault(g) {
			simulate.Set(item, "status/default", true)
		} else {
			simulate.Drop(item, "status/default")
		}
		items = append(items, item)
		s.rules(g, id, match[g.Key] != nil)
	}
	s.list(nebius.OpListSecurityGroups, url.Values{"parentId": {p.ID}}, items)
}

func nameIsRoster(groups []roster.SecurityGroup, name string) bool {
	return slices.ContainsFunc(groups, func(g roster.SecurityGroup) bool { return short(g.Key) == name })
}

func isDefault(g roster.SecurityGroup) bool {
	return short(g.Key) == "default" && extraString(g.Extra, "made_by") == "nebius"
}

// rules answers a security group's rules from the roster, then, for a group
// matched to a recorded one whose roster rules are all inbound, the recorded
// outbound rules.
func (s *sim) rules(g roster.SecurityGroup, id string, matched bool) {
	var items []any
	outbound := false
	for _, rule := range g.Rules {
		outbound = outbound || rule.Direction == "outbound"
		items = append(items, s.rule(g, id, rule))
	}
	if matched && !outbound {
		for _, r := range s.recordedItems(nebius.OpListSecurityRules, url.Values{"parentId": {id}}) {
			status, _ := r["status"].(map[string]any)
			if status["direction"] == nebius.RuleEgress {
				items = append(items, r)
			}
		}
	}
	s.list(nebius.OpListSecurityRules, url.Values{"parentId": {id}}, items)
}

// rule renders one rule as Nebius reports it: a source of no addresses for
// any address, a source group, or addresses, and no ports for every port.
func (s *sim) rule(g roster.SecurityGroup, groupID string, rule roster.NetworkRule) map[string]any {
	inbound := rule.Direction != "outbound"
	direction := func(item map[string]any) bool {
		status, _ := item["status"].(map[string]any)
		return (status["direction"] == nebius.RuleIngress) == inbound
	}
	// Nebius never updates the rule it makes with a default group, so the
	// recorded one has no metadata.updatedAt.
	item := s.rec.Like(nebius.OpListSecurityRules, "items", func(item map[string]any) bool {
		return direction(item) && (metadata(item)["updatedAt"] == nil) == isDefault(g)
	}, direction)
	simulate.Set(item, "metadata/id", nebiusID("vpcsecurityrule", g.Key+"/"+rule.Key))
	simulate.Set(item, "metadata/parentId", groupID)
	simulate.Set(item, "metadata/name", rule.Key)
	simulate.Set(item, "spec/access", strings.ToUpper(rule.Access))
	simulate.Set(item, "spec/protocol", strings.ToUpper(rule.Protocol))
	simulate.Set(item, "spec/priority", rule.Priority)

	var ports []any
	for _, p := range rule.Ports {
		if p == "*" {
			ports = nil
			break
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			panic(fmt.Sprintf("rule %s/%s: port %q is not a number", g.Key, rule.Key, p))
		}
		ports = append(ports, n)
	}
	var cidrs []any
	sourceGroup := ""
	for _, src := range rule.Sources {
		switch {
		case src == "no-source-cidrs":
		case strings.HasPrefix(src, "security-group:"):
			sourceGroup = nebiusID("vpcsecuritygroup", strings.TrimPrefix(src, "security-group:"))
			if src == "security-group:same-group" {
				sourceGroup = groupID
			}
		default:
			cidrs = append(cidrs, src)
		}
	}
	spec, source, destination := map[string]any{}, map[string]any{}, map[string]any{"securityGroupId": groupID}
	dir := nebius.RuleIngress
	switch {
	case !inbound:
		dir = nebius.RuleEgress
		source = map[string]any{"securityGroupId": groupID}
		destination = map[string]any{}
	case sourceGroup != "":
		spec["sourceSecurityGroupId"], source["securityGroupId"] = sourceGroup, sourceGroup
	case len(cidrs) > 0:
		spec["sourceCidrs"], source["cidrs"] = cidrs, cidrs
	}
	if len(ports) > 0 {
		spec["destinationPorts"], destination["ports"] = ports, ports
	}
	simulate.Drop(item, "spec/ingress")
	simulate.Drop(item, "spec/egress")
	if inbound {
		simulate.Set(item, "spec/ingress", spec)
	} else {
		simulate.Set(item, "spec/egress", spec)
	}
	simulate.Set(item, "status/direction", dir)
	simulate.Set(item, "status/source", source)
	simulate.Set(item, "status/destination", destination)
	return item
}

// databases answers a project's Managed PostgreSQL clusters and each one's
// backups. A cluster keeps the recorded ID and backups of the recorded
// cluster with its name, and otherwise has one backup.
func (s *sim) databases(p roster.CloudAccount) {
	recorded := s.recordedItems(nebius.OpListPostgresClusters, url.Values{"parentId": {p.ID}})
	var items []any
	for _, d := range s.r.Cloud.Databases {
		if d.CloudAccount != p.Key {
			continue
		}
		public := s.r.Terms.CloudNetworkAccess[d.NetworkAccess] == "open"
		item := s.rec.Like(nebius.OpListPostgresClusters, "clusters", func(item map[string]any) bool {
			v, _ := item["spec"].(map[string]any)["config"].(map[string]any)["publicAccess"].(bool)
			return v == public
		})
		name := short(d.Key)
		id := nebiusID("postgresql", d.Key)
		var backups []map[string]any
		if i := slices.IndexFunc(recorded, func(r map[string]any) bool { return nameOf(r) == name }); i >= 0 {
			id = idOf(recorded[i])
			backups = s.recordedItems(nebius.OpListPostgresBackups, url.Values{"clusterId": {id}})
		} else {
			b := s.rec.Like(nebius.OpListPostgresBackups, "backups")
			simulate.Set(b, "sourceClusterId", id)
			simulate.Set(b, "sourceClusterName", name)
			backups = []map[string]any{b}
		}
		simulate.Set(item, "metadata/id", id)
		simulate.Set(item, "metadata/parentId", p.ID)
		simulate.Set(item, "metadata/name", name)
		if public {
			simulate.Set(item, "spec/config/publicAccess", true)
		} else {
			simulate.Drop(item, "spec/config/publicAccess")
		}
		if d.BackupRetentionDays != nil {
			simulate.Set(item, "spec/backup/retentionPolicy", fmt.Sprintf("%dd", *d.BackupRetentionDays))
		}
		hosts := 1
		simulate.Extra(d.Extra, "hosts", &hosts)
		simulate.Set(item, "spec/config/template/hosts/count", strconv.Itoa(hosts))
		items = append(items, item)
		var answer []any
		for _, b := range backups {
			answer = append(answer, b)
		}
		s.list(nebius.OpListPostgresBackups, url.Values{"clusterId": {id}}, answer)
	}
	s.list(nebius.OpListPostgresClusters, url.Values{"parentId": {p.ID}}, items)
}
