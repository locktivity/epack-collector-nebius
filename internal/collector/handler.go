package collector

import (
	"time"

	"github.com/locktivity/epack/componentsdk"

	"github.com/locktivity/epack-collector-nebius/docs/schema"
	"github.com/locktivity/epack-collector-nebius/internal/nebius"
)

const (
	// artifactPath is where the collector's detailed artifact sits in the
	// pack, the path componentsdk.ArtifactPath gives a file with no schema ID.
	artifactPath = "artifacts/nebius.details.json"

	// The service account's authorized key arrives in three variables, which
	// epack.yaml lists under secrets.
	serviceAccountEnv = "NEBIUS_SERVICE_ACCOUNT_ID"
	publicKeyEnv      = "NEBIUS_PUBLIC_KEY_ID"
	privateKeyEnv     = "NEBIUS_PRIVATE_KEY"
)

// Spec describes the collector to componentsdk.RunCollector.
func Spec(version, commit string) componentsdk.CollectorSpec {
	return componentsdk.CollectorSpec{
		Name:         "nebius",
		Version:      version,
		Commit:       commit,
		Description:  "Reads a Nebius AI Cloud tenant's access, logging, storage, network, and availability settings.",
		Timeout:      5 * time.Minute,
		Schemas:      map[string][]byte{artifactPath: schema.Artifact},
		Methods:      schema.Methods(),
		Writes:       []string{accessSchema, cloudSchema},
		TraceMap:     schema.TraceMap,
		ConfigSchema: schema.Config,
		Levels:       schema.Levels,
	}
}

// Run is the collector's handler. It fails only for invalid configuration or
// a failed sign-in, and otherwise emits what it collected.
func Run(ctx componentsdk.CollectorContext) error {
	cfg, err := ParseConfig(ctx.Config())
	if err != nil {
		return componentsdk.NewConfigError("%w", err)
	}
	key := nebius.ServiceAccountKey{
		ServiceAccountID: ctx.Secret(serviceAccountEnv),
		PublicKeyID:      ctx.Secret(publicKeyEnv),
		PrivateKeyPEM:    ctx.Secret(privateKeyEnv),
	}
	for _, secret := range []struct{ name, value string }{
		{serviceAccountEnv, key.ServiceAccountID},
		{publicKeyEnv, key.PublicKeyID},
		{privateKeyEnv, key.PrivateKeyPEM},
	} {
		if secret.value == "" {
			return componentsdk.NewConfigError("%s is required", secret.name)
		}
	}

	httpClient := componentsdk.NewHTTPClient(ctx, componentsdk.HTTPOptions{
		CredentialHosts: []string{nebius.Host, nebius.AuthHost},
		VendorCode:      nebius.VendorCode,
	})
	output, gaps, err := collect(ctx, nebius.NewClient(httpClient, key), cfg)
	if err != nil {
		return err
	}

	return ctx.Emit([]componentsdk.CollectedArtifact{
		componentsdk.JSONArtifact(artifactPath, output, componentsdk.ArtifactMeta{
			DisplayName: "Nebius tenant",
			Description: "The tenant's members, groups, keys, Audit Logs, and each configured project's buckets, security groups, PostgreSQL clusters, Kubernetes control planes and disks.",
		}),
		componentsdk.JSONArtifact(accessPath, accessPosture(gaps, ctx.Level(), output), componentsdk.ArtifactMeta{
			Schema:      accessSchema,
			DisplayName: "Nebius access posture",
			Description: "Who can reach the tenant: members, admins, and service account keys.",
		}),
		componentsdk.JSONArtifact(cloudPath, cloudPosture(gaps, ctx.Level(), output), componentsdk.ArtifactMeta{
			Schema:      cloudSchema,
			DisplayName: "Nebius cloud posture",
			Description: "Each configured project's Audit Logs, bucket access, security groups, and PostgreSQL access and backups.",
		}),
	})
}
