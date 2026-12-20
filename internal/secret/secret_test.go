package secret

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/zalando/go-keyring"
)

func useTempFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secrets.json")
	old := filePath
	filePath = func() (string, error) { return path, nil }
	t.Cleanup(func() { filePath = old })
	return path
}

func TestFileBackend(t *testing.T) {
	path := useTempFile(t)
	t.Setenv("PRUSACTL_KEYRING", "file")

	if _, err := Get("a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty store: %v", err)
	}
	if err := Set("a", "one"); err != nil {
		t.Fatal(err)
	}
	if err := Set("b", "two"); err != nil {
		t.Fatal(err)
	}
	if v, err := Get("a"); err != nil || v != "one" {
		t.Fatalf("Get(a) = %q, %v", v, err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("file mode %v, err %v; want 0600", st.Mode().Perm(), err)
		}
	}
	if err := Delete("a"); err != nil {
		t.Fatal(err)
	}
	if err := Delete("a"); err != nil {
		t.Fatalf("deleting a missing secret: %v", err)
	}
	if err := Delete("b"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty store should remove the file: %v", err)
	}
}

func TestFallsBackWhenKeychainUnavailable(t *testing.T) {
	for _, tc := range []struct{ goos, msg string }{
		{"linux", "exec: \"dbus-launch\": executable file not found in $PATH"},
		{"windows", "A specified logon session does not exist. It may already have been terminated."}, // SSH, services
	} {
		t.Run(tc.goos, func(t *testing.T) { fallsBack(t, tc.goos, tc.msg) })
	}
}

func fallsBack(t *testing.T, os_, msg string) {
	useTempFile(t)
	goos = os_
	t.Cleanup(func() { goos = runtime.GOOS })
	keyring.MockInitWithError(errors.New(msg))
	t.Cleanup(keyring.MockInit)
	warned = true // keep test output quiet

	if err := Set("printer", "hunter2"); err != nil {
		t.Fatalf("Set should fall back to the file: %v", err)
	}
	if v, err := Get("printer"); err != nil || v != "hunter2" {
		t.Fatalf("Get = %q, %v", v, err)
	}
	if err := Delete("printer"); err != nil {
		t.Fatal(err)
	}
	if _, err := Get("printer"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after Delete: %v", err)
	}
}

func TestKeychainPreferredAndFileCopyCleared(t *testing.T) {
	useTempFile(t)
	keyring.MockInit()
	t.Setenv("PRUSACTL_KEYRING", "file")
	if err := Set("printer", "old"); err != nil { // an earlier copy in the file
		t.Fatal(err)
	}
	t.Setenv("PRUSACTL_KEYRING", "")
	if v, err := Get("printer"); err != nil || v != "old" {
		t.Fatalf("file copy should still be found: %q, %v", v, err)
	}
	if err := Set("printer", "new"); err != nil {
		t.Fatal(err)
	}
	if v, err := keyring.Get(service, "printer"); err != nil || v != "new" {
		t.Fatalf("keychain = %q, %v", v, err)
	}
	if _, err := fileGet("printer"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the file copy should be gone: %v", err)
	}
}

func TestRefusedKeychainIsAnErrorNotAFallback(t *testing.T) {
	path := useTempFile(t)
	for _, tc := range []struct{ goos, msg string }{
		{"darwin", "User canceled the operation."},
		{"windows", "The stub received bad data."},
		{"linux", "failed to unlock correct collection '/org/freedesktop/secrets/aliases/default'"},
		{"darwin", `exec: "security": executable file not found in $PATH`}, // macOS always has a keychain
	} {
		goos = tc.goos
		keyring.MockInitWithError(errors.New(tc.msg))
		if err := Set("printer", "hunter2"); err == nil {
			t.Errorf("%s %q: Set succeeded; the secret should not have gone to a file", tc.goos, tc.msg)
		}
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("%s %q: wrote %s", tc.goos, tc.msg, path)
		}
	}
	goos = runtime.GOOS
	keyring.MockInit()
}

func TestSetErrorClassification(t *testing.T) {
	orig := errors.New("User canceled the operation.")
	cases := []struct {
		name      string
		env       string
		goos      string
		badFile   bool
		ringErr   error
		wantIs    error
		wantCause error
		wantNot   []error
		wantKept  bool
	}{
		{"refused keyring", "", "", false, orig, ErrKeyring, orig, []error{ErrFileCleanup}, false},
		{"too big keyring", "", "", false, keyring.ErrSetDataTooBig, ErrKeyring, keyring.ErrSetDataTooBig, []error{ErrFileCleanup}, false},
		{"fallback file failure", "", "linux", true, errors.New(`exec: "dbus-launch": executable file not found in $PATH`), nil, nil, []error{ErrKeyring, ErrFileCleanup}, false},
		{"cleanup failure after keyring write", "", "", true, nil, ErrFileCleanup, nil, []error{ErrKeyring}, true},
		{"forced file failure", "file", "", true, nil, nil, nil, []error{ErrKeyring, ErrFileCleanup}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := useTempFile(t)
			if tc.badFile {
				if err := os.WriteFile(path, []byte("{bad"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PRUSACTL_KEYRING", tc.env)
			oldGOOS, oldWarned := goos, warned
			if tc.goos != "" {
				goos = tc.goos
			}
			warned = true
			t.Cleanup(func() { goos, warned = oldGOOS, oldWarned })
			if tc.ringErr != nil {
				keyring.MockInitWithError(tc.ringErr)
			} else {
				keyring.MockInit()
			}
			t.Cleanup(keyring.MockInit)

			err := Set("printer", "val")
			if err == nil {
				t.Fatal("expected error")
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Fatalf("got %v, want errors.Is(_, %v)", err, tc.wantIs)
			}
			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Fatalf("got %v, want errors.Is(_, %v)", err, tc.wantCause)
			}
			for _, target := range tc.wantNot {
				if errors.Is(err, target) {
					t.Fatalf("got %v, did not want errors.Is(_, %v)", err, target)
				}
			}
			if tc.wantKept {
				if v, gerr := keyring.Get(service, "printer"); gerr != nil || v != "val" {
					t.Fatalf("keyring value after cleanup failure = (%q, %v), want saved value kept", v, gerr)
				}
			}
		})
	}
}
