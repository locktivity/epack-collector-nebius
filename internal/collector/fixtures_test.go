package collector

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"sync"
)

const (
	kitTenant         = "tenant-e00kitkitkitkitkitkit"
	kitMainProject    = "project-e00kitkitkitkitmain0"
	kitSecuredProject = "project-e01kitkitkitkitsecu0"
	kitServiceAccount = "serviceaccount-e00kitkitkitkit00"
	kitPublicKey      = "publickey-e00kitkitkitkitkit00"
	// kitFederation is the recorded federation's ID, which Nebius made.
	kitFederation = "federation-e00qfn5y8pp02sm5sg"
)

// kitPrivateKey is a key made for the tests, which no Nebius account knows.
var kitPrivateKey = sync.OnceValue(func() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
})

func kitConfig() map[string]any {
	return map[string]any{
		"tenant_id":   kitTenant,
		"project_ids": []any{kitMainProject, kitSecuredProject},
		"level":       "audit",
	}
}

func kitSecrets() map[string]string {
	return map[string]string{
		serviceAccountEnv: kitServiceAccount,
		publicKeyEnv:      kitPublicKey,
		privateKeyEnv:     kitPrivateKey(),
	}
}
