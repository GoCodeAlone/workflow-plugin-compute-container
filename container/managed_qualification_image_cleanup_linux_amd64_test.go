//go:build linux && amd64

package container

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestManagedQualificationArchiveIndexIdentity(t *testing.T) {
	for _, tc := range []struct {
		name      string
		members   []string
		wantError bool
	}{
		{"exact", []string{"oci-layout", "index.json"}, false},
		{"missing", []string{"oci-layout"}, true},
		{"duplicate", []string{"index.json", "index.json"}, true},
		{"wrong-name", []string{"./index.json"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			w := tar.NewWriter(&data)
			for _, name := range tc.members {
				body := []byte("exact index bytes")
				if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write(body); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			ref, err := qualificationArchiveIndexRef(&data)
			if tc.wantError {
				if err == nil {
					t.Fatal("accepted invalid index identity")
				}
				return
			}
			if err != nil || ref != fmt.Sprintf("import@sha256:%x", sha256.Sum256([]byte("exact index bytes"))) {
				t.Fatalf("incorrect exact index ref: %q %v", ref, err)
			}
		})
	}
}

func TestManagedQualificationExactImageCleanup(t *testing.T) {
	const tag = "localhost/wfcompute-managed-probe:qualification"
	alias := "import@sha256:" + strings.Repeat("a", 64)
	foreign := "import@sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct {
		name, initial, afterTag, removeResult, final string
		listError, deleteError, wantError            bool
		wantCalls                                    []string
	}{
		{"exact", alias + "\n" + tag + "\n", alias + "\n", alias + "\n", "", false, false, false, []string{"list", "tag", "list", "rm", "list"}},
		{"foreign-before", tag + "\n" + foreign + "\n", "", "", "", false, false, true, []string{"list"}},
		{"extra-before", tag + "\n" + alias + "\n" + foreign + "\n", "", "", "", false, false, true, []string{"list"}},
		{"missing-before", tag + "\n", "", "", "", false, false, true, []string{"list"}},
		{"duplicate-before", tag + "\n" + alias + "\n" + alias + "\n", "", "", "", false, false, true, []string{"list"}},
		{"census-error", "", "", "", "", true, false, true, []string{"list"}},
		{"tag-error", tag + "\n" + alias + "\n", "", "", "", false, true, true, []string{"list", "tag"}},
		{"foreign-after-tag", tag + "\n" + alias + "\n", foreign + "\n", "", "", false, false, true, []string{"list", "tag", "list"}},
		{"missing-removal-receipt", tag + "\n" + alias + "\n", alias + "\n", "", "", false, false, true, []string{"list", "tag", "list", "rm"}},
		{"leftover-after-delete", tag + "\n" + alias + "\n", alias + "\n", alias + "\n", foreign + "\n", false, false, true, []string{"list", "tag", "list", "rm", "list"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			lists := []string{tc.initial, tc.afterTag, tc.final}
			ctr := func(args ...string) (RuntimeCommandResult, error) {
				switch {
				case reflect.DeepEqual(args, []string{"images", "list", "-q"}):
					calls = append(calls, "list")
					if tc.listError {
						return RuntimeCommandResult{}, errors.New("unavailable")
					}
					out := lists[0]
					lists = lists[1:]
					return RuntimeCommandResult{Stdout: []byte(out)}, nil
				case reflect.DeepEqual(args, []string{"images", "rm", "--sync", alias}):
					calls = append(calls, "rm")
					return RuntimeCommandResult{Stdout: []byte(tc.removeResult)}, nil
				default:
					t.Fatalf("unexpected or foreign command: %v", args)
					return RuntimeCommandResult{}, nil
				}
			}
			remove := func() error {
				calls = append(calls, "tag")
				if tc.deleteError {
					return errors.New("unavailable")
				}
				return nil
			}
			err := qualificationCleanupImages(ctr, remove, tag, alias)
			if (err != nil) != tc.wantError || !reflect.DeepEqual(calls, tc.wantCalls) {
				t.Fatalf("got %v, calls %v; want error=%t calls=%v", err, calls, tc.wantError, tc.wantCalls)
			}
		})
	}
}
