package appstore

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"howett.net/plist"
)

func TestPatchPackagePreservesOrdinaryIPAs(t *testing.T) {
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		for _, licensing := range []string{"none", "fallback", "manifest"} {
			t.Run(fmt.Sprintf("method-%d/%s", method, licensing), func(t *testing.T) {
				dir := t.TempDir()
				source, output := filepath.Join(dir, "source.ipa"), filepath.Join(dir, "output.ipa")

				info, err := plist.Marshal(map[string]string{
					"CFBundleIdentifier": "com.example.app", "CFBundleShortVersionString": "1.0.0", "CFBundleExecutable": "Example",
				}, plist.XMLFormat)
				if err != nil {
					t.Fatal(err)
				}

				entries := []struct {
					name string
					data []byte
				}{
					{"Payload/Example.app/Info.plist", info},
					{"Payload/Example.app/Example", bytes.Repeat([]byte{0xcf, 0xfa, 0xed, 0xfe, 0x12, 0x34}, 1024)},
					{"Payload/Example.app/Assets.car", bytes.Repeat([]byte("original assets"), 128)},
				}
				ticket := DownloadTicket{Metadata: map[string]any{"bundleIdentifier": "com.example.app", "bundleShortVersionString": "1.0.0"}}

				sinfPaths := []string{"SC_Info/Example.sinf"}
				if licensing == "manifest" {
					sinfPaths = append(sinfPaths, "PlugIns/Extension.appex/SC_Info/Extension.sinf")

					manifest, err := plist.Marshal(map[string]any{"SinfPaths": sinfPaths}, plist.XMLFormat)
					if err != nil {
						t.Fatal(err)
					}

					entries = append(entries, struct {
						name string
						data []byte
					}{"Payload/Example.app/SC_Info/Manifest.plist", manifest})
				}

				if licensing != "none" {
					for i := range sinfPaths {
						ticket.Sinfs = append(ticket.Sinfs, Sinf{ID: int64(i + 1), Data: []byte{byte(i), 1, 2, 3}})
					}
				}

				var archive bytes.Buffer

				writer := zip.NewWriter(&archive)

				for _, entry := range entries {
					header := &zip.FileHeader{Name: entry.name, Method: method, Comment: "original comment", Extra: []byte{0xca, 0xfe, 3, 0, 1, 2, 3}}
					header.SetMode(0o755)

					w, err := writer.CreateHeader(header)
					if err != nil {
						t.Fatal(err)
					}

					if _, err = w.Write(entry.data); err != nil {
						t.Fatal(err)
					}
				}

				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}

				if err := os.WriteFile(source, archive.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}

				if err := PatchPackage(source, output, ticket, &Account{Email: "person@example.com"}); err != nil {
					t.Fatal(err)
				}

				original, err := zip.OpenReader(source)
				if err != nil {
					t.Fatal(err)
				}
				defer original.Close()

				patched, err := zip.OpenReader(output)
				if err != nil {
					t.Fatal(err)
				}
				defer patched.Close()

				files := make(map[string]*zip.File)
				for _, file := range patched.File {
					files[file.Name] = file
				}

				for _, file := range original.File {
					got := files[file.Name]
					if got == nil {
						t.Fatalf("missing %s", file.Name)
					}

					if got.Method != file.Method || got.Mode() != file.Mode() || got.Comment != file.Comment || !bytes.Equal(got.Extra, file.Extra) {
						t.Fatalf("changed ZIP attributes for %s", file.Name)
					}

					raw, err := file.OpenRaw()
					if err != nil {
						t.Fatal(err)
					}

					want, err := io.ReadAll(raw)
					if err != nil {
						t.Fatal(err)
					}

					raw, err = got.OpenRaw()
					if err != nil {
						t.Fatal(err)
					}

					actual, err := io.ReadAll(raw)
					if err != nil {
						t.Fatal(err)
					}

					if !bytes.Equal(actual, want) {
						t.Fatalf("compressed bytes changed for %s", file.Name)
					}
				}

				metadata, err := readZipFile(files["iTunesMetadata.plist"])
				if err != nil {
					t.Fatal(err)
				}

				var values map[string]any
				if _, err = plist.Unmarshal(metadata, &values); err != nil {
					t.Fatal(err)
				}

				if values["apple-id"] != "person@example.com" || values["bundleIdentifier"] != "com.example.app" {
					t.Fatal("incorrect account metadata")
				}

				for i, sinf := range ticket.Sinfs {
					file := files["Payload/Example.app/"+sinfPaths[i]]
					if file == nil {
						t.Fatal("missing SINF")
					}

					data, err := readZipFile(file)
					if err != nil || !bytes.Equal(data, sinf.Data) {
						t.Fatal("incorrect SINF")
					}
				}
			})
		}
	}
}

func TestPackageSupportedPlatforms(t *testing.T) {
	infoPlist := func(t *testing.T, info map[string]any) []byte {
		t.Helper()

		data, err := plist.Marshal(info, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	type entry struct {
		name string
		data []byte
	}

	tests := []struct {
		name    string
		entries []entry
		want    []string
		wantErr bool
	}{
		{
			name: "iphone package",
			entries: []entry{
				{"Payload/Example.app/Info.plist", infoPlist(t, map[string]any{"CFBundleSupportedPlatforms": []string{"iPhoneOS"}})},
				{"Payload/Example.app/Example", []byte{0xcf, 0xfa, 0xed, 0xfe}},
			},
			want: []string{"iPhoneOS"},
		},
		{
			name: "tvos package",
			entries: []entry{
				{"Payload/Example.app/Info.plist", infoPlist(t, map[string]any{"CFBundleSupportedPlatforms": []string{"AppleTVOS"}})},
				{"Payload/Example.app/Example", []byte{0xcf, 0xfa, 0xed, 0xfe}},
			},
			want: []string{"AppleTVOS"},
		},
		{
			name: "legacy package without declaration",
			entries: []entry{
				{"Payload/Example.app/Info.plist", infoPlist(t, map[string]any{"CFBundleIdentifier": "com.example.app"})},
			},
			want: nil,
		},
		{
			name: "package without top-level plist",
			entries: []entry{
				{"Payload/Example.app/Example", []byte{0xcf, 0xfa, 0xed, 0xfe}},
			},
			wantErr: true,
		},
		{
			name: "malformed plist",
			entries: []entry{
				{"Payload/Example.app/Info.plist", []byte("not a plist")},
			},
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			archive := filepath.Join(t.TempDir(), "example.ipa")

			out, err := os.Create(archive)
			if err != nil {
				t.Fatal(err)
			}

			writer := zip.NewWriter(out)

			for _, e := range test.entries {
				w, err := writer.Create(e.name)
				if err != nil {
					t.Fatal(err)
				}

				if _, err := w.Write(e.data); err != nil {
					t.Fatal(err)
				}
			}

			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}

			if err := out.Close(); err != nil {
				t.Fatal(err)
			}

			platforms, err := packageSupportedPlatforms(archive)
			if test.wantErr {
				if err == nil {
					t.Fatalf("packageSupportedPlatforms() = %v, nil; want error", platforms)
				}

				return
			}

			if err != nil {
				t.Fatalf("packageSupportedPlatforms() error = %v", err)
			}

			if !slices.Equal(platforms, test.want) {
				t.Fatalf("packageSupportedPlatforms() = %v, want %v", platforms, test.want)
			}
		})
	}
}

func TestDecidePlatformFallback(t *testing.T) {
	tests := []struct {
		name       string
		pkg        []string
		families   []string
		wantNote   string
		wantErrSub string
	}{
		{name: "tvos-only app accepts AppleTVOS package", pkg: []string{"AppleTVOS"}, families: []string{"tvos"}, wantNote: "tvOS"},
		{name: "unknown family skipped", pkg: []string{"AppleTVOS"}, families: []string{"tvos", "watchos"}, wantNote: "tvOS"},
		{name: "universal app keeps the guard", pkg: []string{"AppleTVOS"}, families: []string{"tvos", "iphone", "ipad"}, wantErrSub: "iOS build"},
		{name: "iphone family keeps the guard", pkg: []string{"AppleTVOS"}, families: []string{"iphone"}, wantErrSub: "iOS build"},
		{name: "empty families fail closed", pkg: []string{"AppleTVOS"}, families: []string{}, wantErrSub: "could not be determined"},
		{name: "mismatched platform rejected", pkg: []string{"WatchOS"}, families: []string{"tvos"}, wantErrSub: "does not match"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			note, err := decidePlatformFallback(test.pkg, test.families)
			if test.wantErrSub != "" {
				if err == nil {
					t.Fatalf("decidePlatformFallback(%v, %v) = %q, nil; want error containing %q", test.pkg, test.families, note, test.wantErrSub)
				}

				if !strings.Contains(err.Error(), test.wantErrSub) {
					t.Fatalf("error = %q; want it to contain %q", err.Error(), test.wantErrSub)
				}

				return
			}

			if err != nil {
				t.Fatalf("decidePlatformFallback(%v, %v) error = %v", test.pkg, test.families, err)
			}

			if note != test.wantNote {
				t.Fatalf("note = %q, want %q", note, test.wantNote)
			}
		})
	}
}

func TestCheckPackagePlatform(t *testing.T) {
	ipaWithPlist := func(t *testing.T, info map[string]any) string {
		t.Helper()

		data, err := plist.Marshal(info, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}

		archive := filepath.Join(t.TempDir(), "example.ipa")

		out, err := os.Create(archive)
		if err != nil {
			t.Fatal(err)
		}

		writer := zip.NewWriter(out)

		w, err := writer.Create("Payload/Example.app/Info.plist")
		if err != nil {
			t.Fatal(err)
		}

		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}

		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}

		if err := out.Close(); err != nil {
			t.Fatal(err)
		}

		return archive
	}

	t.Run("iphone package skips the families lookup", func(t *testing.T) {
		path := ipaWithPlist(t, map[string]any{"CFBundleSupportedPlatforms": []string{"iPhoneOS"}})

		note, err := checkPackagePlatform(path, func() ([]string, error) {
			t.Fatal("families lookup ran for an iPhoneOS package")

			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}

		if note != "" {
			t.Fatalf("note = %q, want empty", note)
		}
	})

	t.Run("legacy package skips the families lookup", func(t *testing.T) {
		path := ipaWithPlist(t, map[string]any{"CFBundleIdentifier": "com.example.app"})

		note, err := checkPackagePlatform(path, func() ([]string, error) {
			t.Fatal("families lookup ran for a legacy package")

			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}

		if note != "" {
			t.Fatalf("note = %q, want empty", note)
		}
	})

	t.Run("tvos-only app accepts the apple tv package", func(t *testing.T) {
		path := ipaWithPlist(t, map[string]any{"CFBundleSupportedPlatforms": []string{"AppleTVOS"}})

		note, err := checkPackagePlatform(path, func() ([]string, error) {
			return []string{"tvos"}, nil
		})
		if err != nil {
			t.Fatal(err)
		}

		if note != "tvOS" {
			t.Fatalf("note = %q, want tvOS", note)
		}
	})

	t.Run("universal app keeps the guard", func(t *testing.T) {
		path := ipaWithPlist(t, map[string]any{"CFBundleSupportedPlatforms": []string{"AppleTVOS"}})

		_, err := checkPackagePlatform(path, func() ([]string, error) {
			return []string{"tvos", "iphone", "ipad"}, nil
		})
		if err == nil {
			t.Fatal("checkPackagePlatform() = nil error; want the iOS-build guard to reject")
		}

		if !strings.Contains(err.Error(), "iOS build") {
			t.Fatalf("error = %q; want it to contain %q", err.Error(), "iOS build")
		}
	})

	t.Run("families lookup failure fails closed", func(t *testing.T) {
		path := ipaWithPlist(t, map[string]any{"CFBundleSupportedPlatforms": []string{"AppleTVOS"}})

		_, err := checkPackagePlatform(path, func() ([]string, error) {
			return nil, errors.New("boom")
		})
		if err == nil {
			t.Fatal("checkPackagePlatform() = nil error; want a fail-closed error")
		}

		if !strings.Contains(err.Error(), "cannot verify") || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("error = %q; want it to contain %q and %q", err.Error(), "cannot verify", "boom")
		}
	})
}
