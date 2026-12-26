// Build a deterministic offline OCI image archive from the reviewed static
// probe executable, without using or modifying any host container daemon.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

const ref = "localhost/wfcompute-managed-probe:qualification"

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int               `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    map[string]string `json:"platform,omitempty"`
}

func digest(b []byte) string   { s := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(s[:]) }
func blob(d descriptor) string { return "blobs/sha256/" + d.Digest[7:] }
func desc(media string, b []byte) descriptor {
	return descriptor{MediaType: media, Digest: digest(b), Size: len(b)}
}
func marshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func file(t *tar.Writer, name string, b []byte, mode int64) error {
	if err := t.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(b)), Format: tar.FormatUSTAR}); err != nil {
		return err
	}
	_, err := t.Write(b)
	return err
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 3 {
		return errors.New("usage: archive PROBE_BINARY OUTPUT_TAR")
	}
	binary, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	if len(binary) == 0 || len(binary) > 32<<20 {
		return errors.New("probe binary size invalid")
	}
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, dir := range []string{"usr", "usr/local", "usr/local/bin", "workspace", "tmp", "proc", "sys", "dev"} {
		if err := tw.WriteHeader(&tar.Header{Name: dir + "/", Typeflag: tar.TypeDir, Mode: 0o755, Format: tar.FormatUSTAR}); err != nil {
			return err
		}
	}
	if err := file(tw, "usr/local/bin/wfcompute-sandbox-probe", binary, 0o755); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(raw.Bytes()); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	layer := desc("application/vnd.oci.image.layer.v1.tar+gzip", compressed.Bytes())
	config := marshal(map[string]any{"architecture": "amd64", "os": "linux", "config": map[string]any{"Env": []string{"PATH=/usr/local/bin"}}, "rootfs": map[string]any{"type": "layers", "diff_ids": []string{digest(raw.Bytes())}}})
	configDesc := desc("application/vnd.oci.image.config.v1+json", config)
	manifest := marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": configDesc, "layers": []descriptor{layer}})
	manifestDesc := desc("application/vnd.oci.image.manifest.v1+json", manifest)
	manifestDesc.Annotations = map[string]string{"org.opencontainers.image.ref.name": ref}
	manifestDesc.Platform = map[string]string{"os": "linux", "architecture": "amd64"}
	index := marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []descriptor{manifestDesc}})
	var archive bytes.Buffer
	aw := tar.NewWriter(&archive)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`)}, {"index.json", index}, {blob(configDesc), config}, {blob(manifestDesc), manifest}, {blob(layer), compressed.Bytes()}} {
		if err := file(aw, entry.name, entry.data, 0o644); err != nil {
			return err
		}
	}
	if err := aw.Close(); err != nil {
		return err
	}
	f, err := os.OpenFile(os.Args[2], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(archive.Bytes())
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"archive_sha256": digest(archive.Bytes()), "image_id": configDesc.Digest, "binary_sha256": digest(binary), "image_ref": ref})
}
