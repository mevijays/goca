package web

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"

	xacme "golang.org/x/crypto/acme"

	"github.com/mevijays/goca/internal/acme"
)

// goca parses every ACME client's account key with go-jose, which caps RSA
// moduli at 4096 bits (its denial-of-service fix). That cap, and any future
// tightening, decides which clients can register at all - so pin the key types
// real clients use: cert-manager and certbot default to RSA 2048, Caddy to
// ECDSA P-256, and operators do configure RSA 4096 and P-384.
func TestACMECommonAccountKeyTypesStillRegister(t *testing.T) {
	h := newHarness(t)
	srv := acmeServer(t, h)
	eab := createTestEAB(t, h, acme.CreateEABInput{Name: "keys", Actor: "t"})

	rsaKey := func(bits int) func(*testing.T) crypto.Signer {
		return func(t *testing.T) crypto.Signer {
			k, err := rsa.GenerateKey(rand.Reader, bits)
			if err != nil {
				t.Fatal(err)
			}
			return k
		}
	}
	ecKey := func(c elliptic.Curve) func(*testing.T) crypto.Signer {
		return func(t *testing.T) crypto.Signer {
			k, err := ecdsa.GenerateKey(c, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return k
		}
	}

	for name, gen := range map[string]func(*testing.T) crypto.Signer{
		"rsa-2048":   rsaKey(2048),
		"rsa-4096":   rsaKey(4096),
		"ecdsa-p256": ecKey(elliptic.P256()),
		"ecdsa-p384": ecKey(elliptic.P384()),
	} {
		t.Run(name, func(t *testing.T) {
			c := &xacme.Client{Key: gen(t), DirectoryURL: srv.URL + "/acme/directory", HTTPClient: srv.Client()}
			if _, err := c.Register(context.Background(), &xacme.Account{
				ExternalAccountBinding: &xacme.ExternalAccountBinding{KID: eab.Cred.KeyID, Key: mustHMAC(t, eab)},
			}, xacme.AcceptTOS); err != nil {
				t.Fatalf("%s account key cannot register: %v", name, err)
			}
			if _, err := c.AuthorizeOrder(context.Background(), xacme.DomainIDs(name+".internal")); err != nil {
				t.Fatalf("%s account cannot order: %v", name, err)
			}
		})
	}
}
