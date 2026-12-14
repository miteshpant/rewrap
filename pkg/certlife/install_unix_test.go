//go:build unix

package certlife

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var issued = &Issued{ChainPEM: []byte("NEW CHAIN\n"), KeyPEM: []byte("NEW KEY\n")}

// QA findings MIG-4, MIG-5, MIG-6: cert renew's install.
func TestInstallReplacesBothAndKeepsBackups(t *testing.T) {
	d := t.TempDir()
	cert, key := filepath.Join(d, "site.crt"), filepath.Join(d, "site.key")
	os.WriteFile(cert, []byte("OLD CHAIN\n"), 0o644)
	os.WriteFile(key, []byte("OLD KEY\n"), 0o640)
	backups, err := Install(cert, key, issued)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := os.ReadFile(cert); string(c) != "NEW CHAIN\n" {
		t.Fatalf("cert: %q", c)
	}
	if k, _ := os.ReadFile(key); string(k) != "NEW KEY\n" {
		t.Fatalf("key: %q", k)
	}
	if fi, _ := os.Stat(key); fi.Mode().Perm() != 0o640 {
		t.Fatalf("key mode %v, want the original 0640", fi.Mode().Perm())
	}
	if len(backups) != 2 {
		t.Fatalf("backups: %v", backups)
	}
	for _, b := range backups {
		if fi, _ := os.Lstat(b); fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup %s mode %v", b, fi.Mode().Perm())
		}
	}
}

// MIG-4: when the key cannot be written, the certificate is not replaced
// either, and the new key is saved, not lost.
func TestInstallReplacesNothingWhenTheKeyFails(t *testing.T) {
	d := t.TempDir()
	cert := filepath.Join(d, "site.crt")
	os.WriteFile(cert, []byte("OLD CHAIN\n"), 0o644)
	key := filepath.Join(d, "missing-dir", "site.key") // cannot be staged
	_, err := Install(cert, key, issued)
	if err == nil {
		t.Fatal("install into a missing folder succeeded")
	}
	if c, _ := os.ReadFile(cert); string(c) != "OLD CHAIN\n" {
		t.Fatalf("the certificate was replaced though the key failed: %q", c)
	}
	i := strings.Index(err.Error(), "saved in ")
	if i < 0 {
		t.Fatalf("the error does not say where the new key is: %v", err)
	}
	dir := strings.TrimSpace(err.Error()[i+len("saved in "):])
	defer os.RemoveAll(dir)
	if k, _ := os.ReadFile(filepath.Join(dir, "key.pem")); string(k) != "NEW KEY\n" {
		t.Fatalf("new key not saved: %q", k)
	}
}

// MIG-5: links (certbot live/) are kept, the files at their targets
// updated, with their owner, group and mode.
func TestInstallFollowsLinksAndKeepsOwner(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "archive"), 0o755)
	os.MkdirAll(filepath.Join(d, "live"), 0o755)
	os.WriteFile(filepath.Join(d, "archive", "cert1.pem"), []byte("OLD CHAIN\n"), 0o644)
	os.WriteFile(filepath.Join(d, "archive", "key1.pem"), []byte("OLD KEY\n"), 0o640)
	os.Symlink("../archive/cert1.pem", filepath.Join(d, "live", "cert.pem"))
	os.Symlink("../archive/key1.pem", filepath.Join(d, "live", "privkey.pem"))
	if os.Geteuid() == 0 {
		os.Chown(filepath.Join(d, "archive", "key1.pem"), 4242, 4343)
	}
	if _, err := Install(filepath.Join(d, "live", "cert.pem"), filepath.Join(d, "live", "privkey.pem"), issued); err != nil {
		t.Fatal(err)
	}
	for _, l := range []string{"cert.pem", "privkey.pem"} {
		if fi, _ := os.Lstat(filepath.Join(d, "live", l)); fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("live/%s is no longer a link", l)
		}
	}
	if k, _ := os.ReadFile(filepath.Join(d, "live", "privkey.pem")); string(k) != "NEW KEY\n" {
		t.Fatalf("key through the link: %q", k)
	}
	fi, _ := os.Stat(filepath.Join(d, "archive", "key1.pem"))
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("key mode %v", fi.Mode().Perm())
	}
	if st := fi.Sys().(*syscall.Stat_t); os.Geteuid() == 0 && (st.Uid != 4242 || st.Gid != 4343) {
		t.Fatalf("key owner %d:%d, want 4242:4343", st.Uid, st.Gid)
	}
}

// MIG-6: a backup name someone created first is never written into.
func TestInstallBackupNeverReusesAFile(t *testing.T) {
	d := t.TempDir()
	cert, key := filepath.Join(d, "site.crt"), filepath.Join(d, "site.key")
	os.WriteFile(cert, []byte("OLD CHAIN\n"), 0o644)
	os.WriteFile(key, []byte("OLD KEY\n"), 0o600)
	// Plant every name the next few seconds could use, world-readable.
	for _, b := range []string{key, cert} {
		for s := 0; s < 5; s++ {
			os.WriteFile(b+".bak-"+stampIn(s), nil, 0o666)
		}
	}
	backups, err := Install(cert, key, issued)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range backups {
		fi, _ := os.Lstat(b)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup %s is %v: a planted file was reused", b, fi.Mode().Perm())
		}
	}
	matches, _ := filepath.Glob(key + ".bak-*")
	for _, m := range matches {
		if data, _ := os.ReadFile(m); bytes.Contains(data, []byte("OLD KEY")) {
			if fi, _ := os.Lstat(m); fi.Mode().Perm() != 0o600 {
				t.Fatalf("old key written into a planted file %s", m)
			}
		}
	}
}

func stampIn(s int) string {
	return time.Now().UTC().Add(time.Duration(s) * time.Second).Format("20060102150405")
}
