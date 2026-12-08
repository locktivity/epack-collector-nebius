//go:build record

package collector

import (
	"os"
	"testing"

	"github.com/locktivity/epack/componentsdk/collectortest"
)

// TestRecord records the nebius sandbox, a tenant kept with known settings,
// to testdata/recordings/nebius.json for the collectortest suite. It reads
// the tenant and its two projects from SANDBOX_NEBIUS_* variables and the
// service account's key from NEBIUS_*, and skips when any is not set. Every
// SANDBOX_ variable's value becomes a stable fake, which is why the bucket
// suffix is one too, and Record writes nothing if one remains:
//
//	op run --env-file <references> -- make record
func TestRecord(t *testing.T) {
	t.Run("nebius", func(t *testing.T) {
		vars := []string{"SANDBOX_NEBIUS_TENANT_ID", "SANDBOX_NEBIUS_MAIN_PROJECT", "SANDBOX_NEBIUS_SECURED_PROJECT", "SANDBOX_NEBIUS_BUCKET_SUFFIX",
			serviceAccountEnv, publicKeyEnv, privateKeyEnv}
		for _, v := range vars {
			if os.Getenv(v) == "" {
				t.Skip("set " + v + " to record")
			}
		}
		report, err := collectortest.Record(collectortest.RecordOptions{
			Spec: Spec("record", "collectortest"),
			Run:  Run,
			Config: map[string]any{
				"tenant_id":   os.Getenv("SANDBOX_NEBIUS_TENANT_ID"),
				"project_ids": []any{os.Getenv("SANDBOX_NEBIUS_MAIN_PROJECT"), os.Getenv("SANDBOX_NEBIUS_SECURED_PROJECT")},
				"level":       "audit",
			},
			Secrets: map[string]string{
				serviceAccountEnv: os.Getenv(serviceAccountEnv),
				publicKeyEnv:      os.Getenv(publicKeyEnv),
				privateKeyEnv:     os.Getenv(privateKeyEnv),
			},
			Out: "testdata/recordings/nebius.json",
			Scrub: collectortest.ScrubRules{
				Identifiers: collectortest.EnvIdentifiers("SANDBOX_", map[string]string{
					"SANDBOX_NEBIUS_TENANT_ID":       kitTenant,
					"SANDBOX_NEBIUS_MAIN_PROJECT":    kitMainProject,
					"SANDBOX_NEBIUS_SECURED_PROJECT": kitSecuredProject,
				}),
				Patterns: recordScrubPatterns,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.ExitCode != 0 {
			t.Errorf("the recorded run exited %d: %+v", report.ExitCode, report.Failure)
		}
		t.Logf("recorded %d responses", report.Responses)
	})
}
