package container

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
)

func TestReviewedManagedRuntimeReleasePolicy(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var catalog ManagedRuntimeBundleCatalog
	if err := json.Unmarshal(read("../managed-runtime-bundles.json"), &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Bundles) != 1 {
		t.Fatalf("unexpected bundle count: %d", len(catalog.Bundles))
	}
	b := catalog.Bundles[0]
	policyBytes := read("../managed-runtime-cve-policy.json")
	if got := "sha256:" + managedRuntimeDigestHex(policyBytes); got != b.CVEPolicy.PolicyDigest {
		t.Fatalf("policy digest = %s", got)
	}
	var policy struct {
		ReviewedAt        time.Time `json:"reviewed_at"`
		ValidUntil        time.Time `json:"valid_until"`
		MinimumVersion    string    `json:"minimum_version"`
		ArtifactName      string    `json:"artifact_name"`
		ArtifactDigest    string    `json:"artifact_digest"`
		ChecksumDigest    string    `json:"checksum_digest"`
		SignatureDigest   string    `json:"signature_digest"`
		TrustRootDigest   string    `json:"trust_root_digest"`
		SignerFingerprint string    `json:"signer_fingerprint"`
	}
	if err := json.Unmarshal(policyBytes, &policy); err != nil {
		t.Fatal(err)
	}
	if !policy.ReviewedAt.Equal(catalog.GeneratedAt) || !policy.ValidUntil.Equal(b.ValidUntil) || policy.ValidUntil.Sub(policy.ReviewedAt) != 90*24*time.Hour || policy.MinimumVersion != catalog.MinimumVersion || policy.MinimumVersion != b.UpdatePolicy.MinSupportedVersion || policy.ArtifactName != b.ArtifactName || policy.ArtifactDigest != b.ArtifactDigest || policy.ChecksumDigest != b.ChecksumDigest || policy.SignatureDigest != b.SignatureDigest || policy.TrustRootDigest != b.TrustRootDigest {
		t.Fatal("review policy and operational catalog disagree")
	}
	if _, err := catalog.BundleForTarget(b.BundleID, "linux", "amd64", b.ValidUntil.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, now := range []time.Time{b.ValidUntil, b.ValidUntil.Add(time.Second)} {
		if _, err := catalog.Bundle(b.BundleID, now); err == nil || !strings.Contains(err.Error(), "valid_until") {
			t.Fatalf("expired catalog accepted: %v", err)
		}
	}
	if _, err := catalog.BundleForTarget(b.BundleID, "linux", "arm64", catalog.GeneratedAt); err == nil {
		t.Fatal("unsupported target accepted")
	}
	dir := filepath.Join("testdata", "managed-runtime-v2.4.4")
	checksum, signature, key := read(filepath.Join(dir, "SHA256SUMS")), read(filepath.Join(dir, "SHA256SUMS.asc")), read(filepath.Join(dir, "AkihiroSuda.gpg"))
	for _, obj := range []struct {
		kind, digest string
		bytes        []byte
	}{{"checksum", b.ChecksumDigest, checksum}, {"signature", b.SignatureDigest, signature}, {"key", b.TrustRootDigest, key}} {
		if got := "sha256:" + managedRuntimeDigestHex(obj.bytes); got != obj.digest {
			t.Fatalf("%s digest = %s", obj.kind, got)
		}
	}
	keyring, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(key))
	if err != nil {
		t.Fatal(err)
	}
	if len(keyring) != 1 || fmt.Sprintf("%X", keyring[0].PrimaryKey.Fingerprint) != policy.SignerFingerprint {
		t.Fatal("review policy fingerprint does not match pinned signing key")
	}
	if err := verifyManagedRuntimeChecksum(b, checksum); err != nil {
		t.Fatal(err)
	}
	if err := verifyManagedRuntimeSignature(b, checksum, signature, key); err != nil {
		t.Fatal(err)
	}
	bad := b
	bad.SignatureKeyID = "E14F08B8908ED6E8"
	if err := verifyManagedRuntimeSignature(bad, checksum, signature, key); err == nil {
		t.Fatal("wrong old signer accepted")
	}
	tampered := append([]byte(nil), checksum...)
	tampered[0] ^= 1
	if err := verifyManagedRuntimeSignature(b, tampered, signature, key); err == nil {
		t.Fatal("tampered signed checksum accepted")
	}
	// A validly shaped older descriptor and signature subject still cannot bypass the reviewed floor.
	old := b
	old.Version = "v2.3.1"
	old.SignatureSubject.Version = old.Version
	oldCatalog := catalog
	oldCatalog.Bundles[0] = old
	if _, err := oldCatalog.Bundle(old.BundleID, catalog.GeneratedAt); err == nil || !strings.Contains(err.Error(), "below minimum") {
		t.Fatalf("old runtime accepted: %v", err)
	}
}
