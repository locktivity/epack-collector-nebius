package collector

import (
	"maps"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest/roster"
	"github.com/locktivity/epack/componentsdk/collectortest/simulate"
)

// The simulated matrix varies main's buckets, the ssh-limited group's rule,
// a PostgreSQL cluster, the owner, a second member, the ci service account's
// roles, and the keys along the axes below. Each one-at-a-time row changes
// one setting, so a difference it shows belongs to that setting and is
// listed in simMatrixAlone.

func onStorage(key string, change func(*roster.Storage)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.Storage = slices.Clone(r.Storage)
		change(&r.Storage[slices.IndexFunc(r.Storage, func(s roster.Storage) bool { return s.Key == key })])
	}
}

func onRule(group, rule string, change func(*roster.NetworkRule)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.SecurityGroups = slices.Clone(r.SecurityGroups)
		i := slices.IndexFunc(r.SecurityGroups, func(g roster.SecurityGroup) bool { return g.Key == group })
		r.SecurityGroups[i].Rules = slices.Clone(r.SecurityGroups[i].Rules)
		j := slices.IndexFunc(r.SecurityGroups[i].Rules, func(n roster.NetworkRule) bool { return n.Key == rule })
		n := &r.SecurityGroups[i].Rules[j]
		n.Ports, n.Sources = slices.Clone(n.Ports), slices.Clone(n.Sources)
		change(n)
	}
}

func onDatabase(key string, change func(*roster.Database)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.Cloud.Databases = slices.Clone(r.Cloud.Databases)
		change(&r.Cloud.Databases[slices.IndexFunc(r.Cloud.Databases, func(d roster.Database) bool { return d.Key == key })])
	}
}

func onCredential(key string, change func(*roster.MachineCredential)) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.Cloud.Credentials = slices.Clone(r.Cloud.Credentials)
		change(&r.Cloud.Credentials[slices.IndexFunc(r.Cloud.Credentials, func(c roster.MachineCredential) bool { return c.Key == key })])
	}
}

// joinGroup moves account from the group it is in, if any, to group.
func joinGroup(account, from, to string) func(*roster.Roster) {
	return func(r *roster.Roster) {
		if from != "" {
			simulate.OnGroup(from, func(g *roster.Group) {
				g.Members = slices.DeleteFunc(slices.Clone(g.Members), func(m string) bool { return m == account })
			})(r)
		}
		simulate.OnGroup(to, func(g *roster.Group) { g.Members = append(slices.Clone(g.Members), account) })(r)
	}
}

// withCredentialTerm maps a credential permission to its normalized term, on
// a copy of the terms, which a cloned roster shares with the base.
func withCredentialTerm(r *roster.Roster, permission, term string) {
	m := maps.Clone(r.Terms.CloudCredentialPermissions)
	m[permission] = term
	r.Terms.CloudCredentialPermissions = m
}

// addMember adds a person who signs in with Google to group.
func addMember(key, group string) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.Accounts = append(slices.Clone(r.Accounts), roster.Account{Key: key, Kind: "tenant_user", Enabled: true, Logins: []string{"google"}})
		joinGroup(key, "", group)(r)
	}
}

// keyAges gives every key an age of days, and ci's key old.
func keyAges(days, ci int) func(*roster.Roster) {
	return func(r *roster.Roster) {
		r.Cloud.Credentials = slices.Clone(r.Cloud.Credentials)
		for i := range r.Cloud.Credentials {
			age := days
			if r.Cloud.Credentials[i].Key == "ci/authorized-key" {
				age = ci
			}
			r.Cloud.Credentials[i].CreatedDaysAgo = &age
		}
	}
}

func simMatrixAxes() []roster.Axis {
	return []roster.Axis{
		{Name: "bucket_access", Values: []roster.Value{
			{Name: "private"},
			{Name: "anonymous", Change: onStorage("main/private-versioned", func(s *roster.Storage) { s.AnonymousAccess = true })},
		}},
		{Name: "rule_sources", Values: []roster.Value{
			{Name: "listed_range"},
			{Name: "anywhere_v4", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Sources = []string{"0.0.0.0/0"} })},
			{Name: "anywhere_v6", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Sources = []string{"::/0"} })},
			{Name: "no_source", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Sources = []string{"no-source-cidrs"} })},
			{Name: "security_group", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Sources = []string{"security-group:k8s-control-plane"} })},
		}},
		{Name: "rule_ports", Values: []roster.Value{
			{Name: "ssh"},
			{Name: "rdp", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Ports = []string{"3389"} })},
			{Name: "https", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Ports = []string{"443"} })},
			{Name: "every_port", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Ports = []string{"*"} })},
		}},
		{Name: "rule_protocol", Values: []roster.Value{
			{Name: "tcp"},
			{Name: "any", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Protocol = "ANY" })},
		}},
		{Name: "rule_access", Values: []roster.Value{
			{Name: "allow"},
			{Name: "deny", Change: onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Access = "deny" })},
		}},
		{Name: "database_access", Values: []roster.Value{
			{Name: "private"},
			{Name: "public", Change: onDatabase("main/pg-private", func(d *roster.Database) { d.NetworkAccess = "public_access" })},
		}},
		{Name: "database_retention", Values: []roster.Value{
			{Name: "seven"},
			{Name: "one", Change: onDatabase("main/pg-public", func(d *roster.Database) { d.BackupRetentionDays = new(1) })},
			{Name: "thirty", Change: onDatabase("main/pg-public", func(d *roster.Database) { d.BackupRetentionDays = new(30) })},
		}},
		{Name: "owner_login", Values: []roster.Value{
			{Name: "google"},
			{Name: "saml", Change: simulate.OnAccount("owner", func(a *roster.Account) { a.Logins = []string{"saml"} })},
		}},
		{Name: "owner_enabled", Values: []roster.Value{
			{Name: "enabled"},
			{Name: "blocked", Change: simulate.OnAccount("owner", func(a *roster.Account) { a.Enabled = false })},
		}},
		{Name: "second_member", Values: []roster.Value{
			{Name: "none"},
			{Name: "viewer", Change: addMember("analyst", "viewers")},
			{Name: "admin", Change: addMember("analyst", "sandbox-admins")},
		}},
		{Name: "ci_role", Values: []roster.Value{
			{Name: "editor_on_main"},
			{Name: "viewer", Change: func(r *roster.Roster) {
				joinGroup("ci", "sandbox-main-editors", "viewers")(r)
				withCredentialTerm(r, "viewer", "read")
				onCredential("ci/authorized-key", func(c *roster.MachineCredential) { c.Permissions = "viewer" })(r)
			}},
			{Name: "admin", Change: func(r *roster.Roster) {
				joinGroup("ci", "sandbox-main-editors", "sandbox-admins")(r)
				onCredential("ci/authorized-key", func(c *roster.MachineCredential) { c.Permissions = "admin" })(r)
			}},
		}},
		{Name: "key_expiry", Values: []roster.Value{
			{Name: "never"},
			{Name: "in_30_days", Change: onCredential("deployer/authorized-key", func(c *roster.MachineCredential) { c.ExpiresInDays = new(30) })},
		}},
		{Name: "key_ages", Values: []roster.Value{
			{Name: "unknown"},
			{Name: "all_new", Change: keyAges(10, 10)},
			{Name: "one_overdue", Change: keyAges(10, 100)},
		}},
		{Name: "key_state", Values: []roster.Value{
			{Name: "active"},
			{Name: "inactive", Change: onCredential("idle/authorized-key", func(c *roster.MachineCredential) { c.Active = false })},
		}},
		{Name: "access_key", Values: []roster.Value{
			{Name: "kept"},
			{Name: "deleted", Change: func(r *roster.Roster) {
				r.Cloud.Credentials = slices.DeleteFunc(slices.Clone(r.Cloud.Credentials), func(c roster.MachineCredential) bool { return c.Key == "deployer/access-key" })
			}},
		}},
		{Name: "ci_key_use", Values: []roster.Value{
			{Name: "never"},
			{Name: "yesterday", Change: onCredential("ci/authorized-key", func(c *roster.MachineCredential) { c.LastUsedDaysAgo = new(1) })},
			{Name: "long_ago", Change: onCredential("ci/authorized-key", func(c *roster.MachineCredential) { c.LastUsedDaysAgo = new(200) })},
		}},
	}
}

// simMatrixAlone lists, by axis=value, the differences a setting shows on
// its own.
var simMatrixAlone = map[string]simulate.Differences{
	"rule_access=deny": simulate.Same(simulate.Gap, "openToWorld in cloud.go: the sandbox holds no DENY ingress rule, so how Nebius weighs one against an ALLOW is unrecorded, and the project's network values are left out with not_read.",
		"/accounts/0/network/security_groups_present", "/accounts/0/network/security_group_count",
		"/accounts/0/network/ssh_open_security_group_count", "/accounts/0/network/ssh_open_to_world_pct",
		"/accounts/0/network/rdp_open_security_group_count", "/accounts/0/network/rdp_open_to_world_pct"),
}

func TestSimulatedMatrix(t *testing.T) {
	simHarness(t, simStanding).Matrix(t, simBase(t), simMatrixAxes(), simMatrixAlone, nil)
}

// simKey goes before a pointer of access-posture in the values a rule
// compares.
const simKey = "access-posture:"

// simRules are properties that hold on any tenant, whatever its right
// values are.
var simRules = []simulate.Rule{
	{
		Name:   "smaller pages leave every value as it was",
		Change: func(_ *roster.Roster, rng *rand.Rand) int { return 1 + rng.IntN(3) },
		Check:  func(before, after map[string]any) []string { return simulate.Unchanged(before, after, nil) },
	},
	{
		Name: "opening a security rule to any address never lowers the share open to SSH or RDP",
		Change: func(r *roster.Roster, _ *rand.Rand) int {
			onRule("main/ssh-limited", "ssh", func(n *roster.NetworkRule) { n.Sources = []string{"0.0.0.0/0"} })(r)
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.NeverLower(before, after,
				"/accounts/0/network/ssh_open_to_world_pct", "/accounts/0/network/rdp_open_to_world_pct",
				"/accounts/0/network/ssh_open_security_group_count", "/accounts/0/network/rdp_open_security_group_count")
		},
	},
	{
		Name: "turning off a bucket's anonymous access never lowers the share blocked",
		Change: func(r *roster.Roster, rng *rand.Rand) int {
			var main []string
			for _, s := range r.Storage {
				if s.CloudAccount == "main" {
					main = append(main, s.Key)
				}
			}
			onStorage(main[rng.IntN(len(main))], func(s *roster.Storage) { s.AnonymousAccess = false })(r)
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.NeverLower(before, after, "/accounts/0/storage/public_access_blocked_pct", "/accounts/0/storage/public_access_blocked_storage_resource_count")
		},
	},
	{
		Name: "listing the groups, buckets, security groups and keys in another order changes no value",
		Change: func(r *roster.Roster, _ *rand.Rand) int {
			r.Groups = slices.Clone(r.Groups)
			slices.Reverse(r.Groups)
			r.Storage = slices.Clone(r.Storage)
			slices.Reverse(r.Storage)
			r.SecurityGroups = slices.Clone(r.SecurityGroups)
			slices.Reverse(r.SecurityGroups)
			r.Cloud.Credentials = slices.Clone(r.Cloud.Credentials)
			slices.Reverse(r.Cloud.Credentials)
			return 0
		},
		Check: func(before, after map[string]any) []string { return simulate.Unchanged(before, after, nil) },
	},
	{
		Name: "adding a member to the viewers group never adds an admin",
		Change: func(r *roster.Roster, _ *rand.Rand) int {
			addMember("reader", "viewers")(r)
			return 0
		},
		Check: func(before, after map[string]any) []string {
			return simulate.NeverHigher(before, after, simKey+"/admins/admin_count", simKey+"/admins/local_admin_count")
		},
	},
}

func TestSimulatedRules(t *testing.T) {
	simHarness(t, simStanding).Rules(t, simBase(t), simMatrixAxes(), simRules, 20, 20261210)
}
