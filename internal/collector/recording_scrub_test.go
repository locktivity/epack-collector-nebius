package collector

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"
)

// kitTenantName replaces the tenant's name, which Nebius makes up at
// sign-up, such as blush-xerinae-tenant-7h9, in a recording.
const kitTenantName = "kit-tenant"

// recordScrubPatterns remove from a recording what a public repository must
// not hold and Record's own rules don't know. The tenant's generated name
// names the account, and no SANDBOX_ variable holds it.
var recordScrubPatterns = []collectortest.ScrubPattern{
	{Pattern: recordedTenantName, Replace: kitTenantName},
}

var (
	recordedTenantName = regexp.MustCompile(`\b[a-z]+-[a-z]+-tenant-[a-z0-9]{2,}\b`)
	recordedEmail      = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	fakeEmail          = regexp.MustCompile(`@example\.com$`)
)

func TestRecordScrubPatterns(t *testing.T) {
	got := `{"metadata": {"id": "tenant-e00x", "name": "blush-xerinae-tenant-7h9"}} {"name": "default-project-eu-north1"}`
	for _, p := range recordScrubPatterns {
		got = p.Pattern.ReplaceAllString(got, p.Replace)
	}
	if want := `{"metadata": {"id": "tenant-e00x", "name": "kit-tenant"}} {"name": "default-project-eu-north1"}`; got != want {
		t.Errorf("scrubbed to %s, want %s", got, want)
	}
}

// TestRecordingsScrubbed fails while a committed recording still holds a
// generated tenant name or an email address outside example.com.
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
		}
	}
}
