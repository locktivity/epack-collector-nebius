package collector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"

	"github.com/locktivity/epack-collector-nebius/internal/nebius"
)

// kitTenantName replaces the tenant's name, which Nebius makes up at
// sign-up, such as blush-xerinae-tenant-7h9, in a recording.
const kitTenantName = "kit-tenant"

// kitPersonName replaces a person's name in a recording.
const kitPersonName = "Kit Person"

// personFields are the fields of a user's attributes that hold their name,
// and profileFields the others that say something about them. Record's own
// rules replace the email address.
var (
	personFields  = []string{"name", "givenName", "familyName", "preferredUsername"}
	profileFields = []string{"sub", "phoneNumber", "picture", "locale", "zoneinfo"}
)

// attribute matches a user attribute that is not empty, up to its value.
func attribute(field string) *regexp.Regexp {
	return regexp.MustCompile(`("attributes"\s*:\s*\{[^{}]*"` + field + `"\s*:\s*")(?:[^"\\]|\\.)+"`)
}

// profileError matches the message Nebius gives in place of a user's
// attributes, which could name them.
var profileError = regexp.MustCompile(`("error"\s*:\s*\{[^{}]*"message"\s*:\s*")(?:[^"\\]|\\.)+"`)

func attributePatterns() []collectortest.ScrubPattern {
	var out []collectortest.ScrubPattern
	for _, f := range personFields {
		out = append(out, collectortest.ScrubPattern{Pattern: attribute(f), Replace: `${1}` + kitPersonName + `"`})
	}
	for _, f := range profileFields {
		out = append(out, collectortest.ScrubPattern{Pattern: attribute(f), Replace: `${1}REDACTED"`})
	}
	return append(out, collectortest.ScrubPattern{Pattern: profileError, Replace: `${1}REDACTED"`})
}

// recordScrubPatterns remove from a recording what a public repository must
// not hold and Record's own rules don't know. The tenant's generated name
// names the account, and no SANDBOX_ variable holds it. A user's attributes
// name a person.
var recordScrubPatterns = append([]collectortest.ScrubPattern{
	{Pattern: recordedTenantName, Replace: kitTenantName},
}, attributePatterns()...)

var (
	recordedTenantName = regexp.MustCompile(`\b[a-z]+-[a-z]+-tenant-[a-z0-9]{2,}\b`)
	recordedEmail      = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	fakeEmail          = regexp.MustCompile(`@example\.com$`)
)

func TestRecordScrubPatterns(t *testing.T) {
	got := `{"metadata": {"id": "tenant-e00x", "name": "blush-xerinae-tenant-7h9"}} {"name": "default-project-eu-north1"} ` +
		`{"attributes": {"sub": "123", "name": "Ada \"A\" Doe", "givenName": "Ada", "emailVerified": true, "picture": "https://example.com/a", "familyName": ""}}`
	for _, p := range recordScrubPatterns {
		got = p.Pattern.ReplaceAllString(got, p.Replace)
	}
	if want := `{"metadata": {"id": "tenant-e00x", "name": "kit-tenant"}} {"name": "default-project-eu-north1"} ` +
		`{"attributes": {"sub": "REDACTED", "name": "Kit Person", "givenName": "Kit Person", "emailVerified": true, "picture": "REDACTED", "familyName": ""}}`; got != want {
		t.Errorf("scrubbed to %s, want %s", got, want)
	}
}

// TestRecordingsScrubbed fails while a committed recording still holds a
// generated tenant name, an email address outside example.com, or anything
// else about a person.
func TestRecordingsScrubbed(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "recordings", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, email := range recordedEmail.FindAll(raw, -1) {
			if !fakeEmail.Match(email) {
				t.Errorf("%s: holds an email address outside example.com", path)
			}
		}
		sc, err := collectortest.LoadScenario(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, res := range sc.Responses {
			for _, m := range recordedTenantName.FindAllString(res.Body, -1) {
				if m != kitTenantName {
					t.Errorf("%s: the %s response holds a tenant's name", path, res.Operation)
				}
			}
			if res.Operation == nebius.OpListUserProfiles {
				for _, problem := range unscrubbedProfiles(t, res.Body) {
					t.Errorf("%s: the %s response holds %s", path, res.Operation, problem)
				}
			}
		}
	}
}

// unscrubbedProfiles decodes a list of profiles and names each field whose
// value is not a fake, so a field Nebius adds fails too. It never returns the
// value.
func unscrubbedProfiles(t *testing.T, body string) []string {
	t.Helper()
	var list struct {
		Items []struct {
			Attributes map[string]any `json:"attributes"`
			Error      map[string]any `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatal(err)
	}
	var problems []string
	for _, item := range list.Items {
		for field, value := range item.Attributes {
			text, isText := value.(string)
			_, isFlag := value.(bool)
			switch {
			case isFlag, isText && text == "":
			case field == "email" && fakeEmail.MatchString(text):
			case slices.Contains(personFields, field) && text == kitPersonName:
			case slices.Contains(profileFields, field) && text == "REDACTED":
			default:
				problems = append(problems, "a user's "+field)
			}
		}
		if message, _ := item.Error["message"].(string); message != "" && message != "REDACTED" {
			problems = append(problems, "an error about a user")
		}
	}
	return problems
}

func TestUnscrubbedProfiles(t *testing.T) {
	cases := map[string]int{
		`{"items": [{"attributes": {"name": "Kit Person", "email": "user1@example.com", "sub": "REDACTED", "emailVerified": true, "familyName": ""}}]}`: 0,
		`{"items": [{"attributes": {"name": "Ada Doe"}}]}`:           1,
		`{"items": [{"attributes": {"nickname": "Ada"}}]}`:           1,
		`{"items": [{"attributes": {"address": {"city": "Oslo"}}}]}`: 1,
		`{"items": [{"attributes": {"email": "ada@example.net"}}]}`:  1,
		`{"items": [{"error": {"message": "no profile for Ada"}}]}`:  1,
		`{"items": [{"error": {"message": "REDACTED"}}]}`:            0,
	}
	for body, want := range cases {
		if got := unscrubbedProfiles(t, body); len(got) != want {
			t.Errorf("%s: %d problems (%v), want %d", body, len(got), got, want)
		}
	}
}
