package store

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/johannesboyne/gofakes3"
	"github.com/johannesboyne/gofakes3/backend/s3mem"
)

// contract runs the same behavioural tests against every Store.
func contract(t *testing.T, st Store, seed func(key string, data []byte)) {
	ctx := context.Background()
	seed("a.txt", []byte("alpha"))
	seed("dir/b.bin", bytes.Repeat([]byte{7}, 1000))
	seed("dir/sub/c.pem", []byte("-----BEGIN CERTIFICATE-----"))

	var keys []string
	var sizes = map[string]int64{}
	err := st.Walk(ctx, func(o Object) error {
		keys = append(keys, o.Key)
		sizes[o.Key] = o.Size
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "a.txt,dir/b.bin,dir/sub/c.pem" {
		t.Fatalf("walk keys = %v", keys)
	}
	if sizes["dir/b.bin"] != 1000 {
		t.Fatalf("size = %d", sizes["dir/b.bin"])
	}

	head, _, err := st.ReadHead(ctx, "dir/b.bin", 10)
	if err != nil || len(head) != 10 {
		t.Fatalf("ReadHead: %d bytes, %v", len(head), err)
	}
	head, _, err = st.ReadHead(ctx, "a.txt", 4096)
	if err != nil || string(head) != "alpha" {
		t.Fatalf("ReadHead small: %q %v", head, err)
	}

	rc, err := st.Open(ctx, "dir/b.bin")
	if err != nil {
		t.Fatal(err)
	}
	all, _ := io.ReadAll(rc)
	rc.Close()
	if len(all) != 1000 {
		t.Fatalf("Open read %d bytes", len(all))
	}

	if err := st.Put(ctx, "dir/new.rwp", bytes.NewReader([]byte("RWP!")), 4); err != nil {
		t.Fatal(err)
	}
	head, _, _ = st.ReadHead(ctx, "dir/new.rwp", 100)
	if string(head) != "RWP!" {
		t.Fatalf("after Put: %q", head)
	}
	// Put replaces existing objects.
	if err := st.Put(ctx, "a.txt", strings.NewReader("replaced"), 8); err != nil {
		t.Fatal(err)
	}
	head, _, _ = st.ReadHead(ctx, "a.txt", 100)
	if string(head) != "replaced" {
		t.Fatalf("replace: %q", head)
	}
	if err := st.Delete(ctx, "dir/new.rwp"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ReadHead(ctx, "dir/new.rwp", 1); err == nil {
		t.Fatal("deleted object still readable")
	}
	if !strings.Contains(st.URL("x/y"), "x/y") {
		t.Fatalf("URL = %q", st.URL("x/y"))
	}
}

func TestFSStore(t *testing.T) {
	root := t.TempDir()
	st, err := Open(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	contract(t, st, func(key string, data []byte) {
		p := filepath.Join(root, filepath.FromSlash(key))
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, data, 0o644)
	})
}

func TestFSStoreRejectsEscapes(t *testing.T) {
	st, _ := Open(context.Background(), t.TempDir())
	if err := st.Put(context.Background(), "../evil", strings.NewReader("x"), 1); err == nil {
		t.Fatal("path traversal accepted")
	}
}

func TestFSStoreSkipsExcluded(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, ".git"), 0o755)
	os.WriteFile(filepath.Join(root, ".git", "HEAD"), []byte("x"), 0o644)
	os.MkdirAll(filepath.Join(root, "node_modules", "p"), 0o755)
	os.WriteFile(filepath.Join(root, "node_modules", "p", "k.pem"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(root, "keep.pem"), []byte("x"), 0o644)
	st, _ := Open(context.Background(), root)
	var keys []string
	st.Walk(context.Background(), func(o Object) error { keys = append(keys, o.Key); return nil })
	if len(keys) != 1 || keys[0] != "keep.pem" {
		t.Fatalf("keys = %v", keys)
	}
}

func TestSingleFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "one.pem")
	os.WriteFile(p, []byte("data"), 0o644)
	st, err := Open(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	st.Walk(context.Background(), func(o Object) error { keys = append(keys, o.Key); return nil })
	if len(keys) != 1 {
		t.Fatalf("single file walk = %v", keys)
	}
}

func newFakeS3(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(gofakes3.New(s3mem.New()).Server())
	t.Cleanup(srv.Close)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("REWRAP_S3_ENDPOINT", srv.URL)
	return srv.URL
}

func TestS3Store(t *testing.T) {
	newFakeS3(t)
	ctx := context.Background()
	st, err := Open(ctx, "s3://backups/prod/")
	if err != nil {
		t.Fatal(err)
	}
	s3st := st.(*S3)
	if err := s3st.CreateBucket(ctx); err != nil {
		t.Fatal(err)
	}
	contract(t, st, func(key string, data []byte) {
		if err := st.Put(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
			t.Fatal(err)
		}
	})
	if got := st.URL("a.txt"); got != "s3://backups/prod/a.txt" {
		t.Fatalf("URL = %q", got)
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open(context.Background(), "gs://nope"); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
	if _, err := Open(context.Background(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing path accepted")
	}
}

func TestFSWalkReportsUnreadableDirectories(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "locked"), 0o755)
	os.WriteFile(filepath.Join(dir, "locked", "a"), []byte("x"), 0o644)
	os.Chmod(filepath.Join(dir, "locked"), 0)
	defer os.Chmod(filepath.Join(dir, "locked"), 0o755)
	st, _ := OpenFS(dir)
	var errs int
	st.Walk(context.Background(), func(o Object) error {
		if o.Err != nil {
			errs++
		}
		return nil
	})
	if errs != 1 {
		t.Fatalf("unreadable directory reported %d times, want 1", errs)
	}
}

func TestFSWalkErrorIsReported(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	st, _ := OpenFS(dir)
	entries, _ := os.ReadDir(dir)
	var got []Object
	err := st.walkError(filepath.Join(dir, "sub"), entries[0], fs.ErrPermission, func(o Object) error { got = append(got, o); return nil })
	if err != filepath.SkipDir || len(got) != 1 || got[0].Key != "sub" || got[0].Err == nil {
		t.Fatalf("err %v objects %+v", err, got)
	}
	if err := st.walkError(st.root, nil, fs.ErrPermission, func(Object) error { return nil }); err == nil {
		t.Fatal("an unreadable root must fail the walk")
	}
}

func TestOpenFSResolvesSymlinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.gpg")
	os.WriteFile(real, []byte("data"), 0o644)
	link := filepath.Join(dir, "link.gpg")
	os.Symlink(real, link)
	st, err := OpenFS(link)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put(context.Background(), st.single, strings.NewReader("new"), 3); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("migrating through a symlink replaced the link itself")
	}
	if b, _ := os.ReadFile(real); string(b) != "new" {
		t.Fatalf("target not updated: %q", b)
	}
}
