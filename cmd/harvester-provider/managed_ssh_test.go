package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSSHFlagQuoting(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  []string
	}{
		{`-i "C:\Users\jyorko\.ssh\id_ed25519_vision" -o IdentitiesOnly=yes`, []string{"-i", `C:\Users\jyorko\.ssh\id_ed25519_vision`, "-o", "IdentitiesOnly=yes"}},
		{`-i "C:\Users\Josh Yorko\.ssh\key"`, []string{"-i", `C:\Users\Josh Yorko\.ssh\key`}},
		{`-o 'ProxyCommand=ssh jump -W %h:%p'`, []string{"-o", "ProxyCommand=ssh jump -W %h:%p"}},
		{`-i C:\Users\jyorko\.ssh\key`, []string{"-i", `C:\Users\jyorko\.ssh\key`}},
	} {
		got, err := splitSSHFlags(tc.input)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("flag grouping changed argv: %q, %v", got, err)
		}
	}
	if _, err := splitSSHFlags(`-i "unfinished`); err == nil {
		t.Fatal("unbalanced quotes accepted")
	}
}

func TestManagedIdentityPersistsAndIsOpenSSHReadable(t *testing.T) {
	root := filepath.Join(t.TempDir(), "keys with spaces")
	a, err := managedIdentityAt(root, "slot", true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := managedIdentityAt(root, "slot", false)
	if err != nil || a != b || !validPublicKey(a.PublicKey) {
		t.Fatalf("identity was not reusable: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(a.KeyPath)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("private key must be owner-only")
		}
	}
	if path, err := exec.LookPath("ssh-keygen"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, path, "-y", "-f", a.KeyPath).Output()
		fields := strings.Fields(string(out))
		if err != nil || len(fields) < 2 || strings.Join(fields[:2], " ") != a.PublicKey {
			t.Fatalf("OpenSSH cannot read generated identity: %v", err)
		}
	} else if os.Getenv("HARVESTER_REQUIRE_OPENSSH_TEST") == "1" {
		t.Fatal("OpenSSH ssh-keygen is required for native key-readability qualification")
	}
}

func TestManagedIdentityNeverReplacesMissingOrCorruptState(t *testing.T) {
	root := filepath.Join(t.TempDir(), "keys")
	if _, err := managedIdentityAt(root, "slot", false); err == nil {
		t.Fatal("missing existing identity was generated")
	}
	a, err := managedIdentityAt(root, "slot", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.KeyPath, []byte("invalid private state"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := managedIdentityAt(root, "slot", true); err == nil {
		t.Fatal("corrupt existing identity was replaced")
	}
	data, err := os.ReadFile(a.KeyPath)
	if err != nil || string(data) != "invalid private state" {
		t.Fatal("corrupt state was overwritten")
	}
}

func TestManagedIdentityRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlinks require privileges; ACL behavior has separate platform tests")
	}
	root := filepath.Join(t.TempDir(), "keys")
	a, err := managedIdentityAt(root, "slot", true)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(a.KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "other-key")
	if err := os.WriteFile(target, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(a.KeyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, a.KeyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := managedIdentityAt(root, "slot", false); err == nil {
		t.Fatal("symlinked credential accepted")
	}
}

func TestManagedSlotLockSerializesIdentityCreation(t *testing.T) {
	root := filepath.Join(t.TempDir(), "keys")
	var wg sync.WaitGroup
	fingerprints := make(chan string, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			unlock, err := lockManagedSlot(ctx, root, "slot")
			if err != nil {
				t.Error(err)
				return
			}
			defer unlock()
			identity, err := managedIdentityAt(root, "slot", true)
			if err != nil {
				t.Error(err)
				return
			}
			fingerprints <- identity.Fingerprint
		}()
	}
	wg.Wait()
	close(fingerprints)
	first := ""
	for value := range fingerprints {
		if first == "" {
			first = value
		}
		if value != first {
			t.Fatal("concurrent calls created different credentials")
		}
	}
}

func TestReviewManagedIdentityOptions(t *testing.T) {
	for _, flags := range []string{`-o IdentityFile=example`, `-oIdentityFile=example`, `-o "identityfile example"`, `-o"IdentityFile example"`, `-iexample`, `-i example`} {
		if err := validateSSHIdentityFlags(flags, true); err == nil || !strings.Contains(err.Error(), "own identity") {
			t.Errorf("did not reject identity option %q: %v", flags, err)
		}
	}
	if err := validateSSHIdentityFlags(`-o "ServerAliveInterval 30"`, true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "a=b")
	if err := os.WriteFile(path, []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, flags := range []string{`-i"` + path + `"`, `-o "IdentityFile=` + path + `"`} {
		if err := validateSSHIdentityFlags(flags, false); err != nil {
			t.Errorf("did not preserve the manual path: %v", err)
		}
	}
}

func TestReviewSSHFlagLiteralQuotes(t *testing.T) {
	got, err := splitSSHFlags(`-i folder/O'Neil/example -F "folder with spaces/O'Neil/has""quote"`)
	want := []string{"-i", "folder/O'Neil/example", "-F", `folder with spaces/O'Neil/has"quote`}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}
}

func TestReviewExpiredContextDoesNotTakeFreeSlot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "keys")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	unlock, err := lockManagedSlot(ctx, root, "slot")
	if unlock != nil {
		unlock()
		t.Fatal("canceled call acquired the free lock")
	}
	if err != context.Canceled {
		t.Fatalf("got %v, want cancellation", err)
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("canceled call changed the filesystem: %v", err)
	}
}
