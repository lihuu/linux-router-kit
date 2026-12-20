package nettxn

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

type runtimeStub struct {
	fail  string
	calls []string
}

func (r *runtimeStub) run(op string) error {
	r.calls = append(r.calls, op)
	if op == r.fail {
		return errors.New(op)
	}
	return nil
}
func (r *runtimeStub) Check(Snapshot) error        { return r.run("check") }
func (r *runtimeStub) Arm(string, time.Time) error { return r.run("arm") }
func (r *runtimeStub) Activate() error             { return r.run("activate") }
func (r *runtimeStub) Verify() error               { return r.run("verify") }
func (r *runtimeStub) Restore() error              { return r.run("restore") }

const src = "50-cloud-init.yaml"

func file(v string) File { return File{[]byte(v), 0600} }
func lab(t *testing.T) (Store, Snapshot, Snapshot) {
	t.Helper()
	s := Store{t.TempDir(), t.TempDir()}
	if e := os.Chmod(s.State, 0700); e != nil {
		t.Fatal(e)
	}
	base := Snapshot{src: file("original"), "other.yaml": file("unrelated")}
	for k, f := range base {
		if e := atomic(filepath.Join(s.Netplan, k), f); e != nil {
			t.Fatal(e)
		}
	}
	return s, base, Snapshot{Managed: file("v1"), "other.yaml": base["other.yaml"]}
}
func later() time.Time { return time.Now().Add(time.Minute) }
func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func TestLifecycle(t *testing.T) {
	s, b, a := lab(t)
	r := new(runtimeStub)
	if _, e := s.Begin(b, a, "", later(), r); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	token, e := s.Begin(b, a, src, later(), r)
	must(t, e)
	must(t, s.expect(a))
	if e := s.Confirm("other", r); e == nil {
		t.Fatal("wrong token")
	}
	must(t, s.Confirm(token, r))
	r.calls = nil
	tok, e := s.Begin(a, a, "", later(), r)
	must(t, e)
	if tok != "" || len(r.calls) != 2 {
		t.Fatal(r.calls)
	}
	next := Snapshot{Managed: file("v2"), "other.yaml": a["other.yaml"]}
	_, e = s.Begin(a, next, "", later(), r)
	must(t, e)
	must(t, s.Recover(token, false, r))
	must(t, s.expect(next))
	must(t, (Store{s.Netplan, s.State}).Recover("", true, r))
	must(t, s.expect(a))
	must(t, s.locked(func(j *journal) error {
		if !equal(j.Original, b) || !equal(j.Current, a) || j.Pending != nil {
			t.Fatal(j)
		}
		return nil
	}))
}
func TestFailures(t *testing.T) {
	for _, op := range []string{"check", "arm", "activate", "verify", "timeout", "partial", "restore", "drift"} {
		t.Run(op, func(t *testing.T) {
			s, b, a := lab(t)
			r := &runtimeStub{fail: op}
			token, e := s.Begin(b, a, src, later(), r)
			switch op {
			case "verify":
				must(t, e)
				e = s.Confirm(token, r)
			case "timeout":
				must(t, e)
				must(t, s.locked(func(j *journal) error { j.Pending.Deadline = time.Now().Add(-time.Second); return s.save(j) }))
				must(t, s.Recover(token, false, r))
				must(t, s.expect(b))
				return
			case "partial":
				must(t, e)
				must(t, atomic(filepath.Join(s.Netplan, src), b[src]))
				must(t, s.Recover("", true, r))
				must(t, s.expect(b))
				return
			case "restore", "drift":
				must(t, e)
				path := filepath.Join(s.Netplan, Managed)
				if op == "drift" {
					must(t, atomic(path, file("third party")))
				}
				if e = s.Recover("", true, r); !errors.Is(e, ErrManual) {
					t.Fatal(e)
				}
				if e = s.Recover("", true, r); !errors.Is(e, ErrManual) {
					t.Fatal(e)
				}
				if op == "drift" {
					f, e := read(path)
					must(t, e)
					if string(f.Data) != "third party" {
						t.Fatal(f)
					}
				}
				return
			}
			if e == nil {
				t.Fatal("expected failure")
			}
			must(t, s.expect(b))
		})
	}
}
func TestLockAndPreview(t *testing.T) {
	s, b, a := lab(t)
	r := new(runtimeStub)
	must(t, s.locked(func(*journal) error {
		_, e := s.Begin(b, a, src, later(), r)
		if !errors.Is(e, syscall.EWOULDBLOCK) {
			t.Fatal(e)
		}
		return nil
	}))
	must(t, atomic(filepath.Join(s.Netplan, src), file("changed")))
	if _, e := s.Begin(b, a, src, later(), r); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	must(t, os.Symlink(src, filepath.Join(s.Netplan, "bad.yaml")))
	if _, e := s.Snapshot(); e == nil {
		t.Fatal("symlink")
	}
}

func TestRestoreOriginal(t *testing.T) {
	s, b, a := lab(t)
	r := new(runtimeStub)
	token, e := s.Begin(b, a, src, later(), r)
	must(t, e)
	must(t, s.Confirm(token, r))
	second := Snapshot{Managed: file("v2"), "other.yaml": a["other.yaml"]}
	token, e = s.Begin(a, second, "", later(), r)
	must(t, e)
	must(t, s.Confirm(token, r))
	_, e = s.RestoreOriginal(later(), r)
	must(t, e)
	must(t, s.expect(b))
	must(t, s.Recover("", true, r))
	must(t, s.expect(second))
	token, e = s.RestoreOriginal(later(), r)
	must(t, e)
	must(t, s.Confirm(token, r))
	must(t, s.expect(b))
	must(t, atomic(filepath.Join(s.Netplan, src), file("external")))
	if _, e = s.RestoreOriginal(later(), r); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
}

func TestInspectChecksWriterState(t *testing.T) {
	s, b, a := lab(t)
	r := new(runtimeStub)
	token, e := s.Begin(b, a, src, later(), r)
	must(t, e)
	check := func(pending bool) error {
		return s.Inspect(func(got Snapshot, p bool) error {
			if p != pending || !equal(got, a) {
				t.Fatalf("unexpected pending=%t", p)
			}
			return nil
		})
	}
	must(t, check(true))
	must(t, s.Confirm(token, r))
	must(t, check(false))
	must(t, atomic(filepath.Join(s.Netplan, Managed), file("changed")))
	if e := check(false); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
}

func TestStoppedRetry(t *testing.T) {
	s, b, a := lab(t)
	r := new(runtimeStub)
	token, e := s.Begin(b, a, src, later(), r)
	must(t, e)
	r.fail = "restore"
	if !errors.Is(s.Recover("", true, r), ErrManual) {
		t.Fatal("restore must stop")
	}
	if s.Retry("stale", r) == nil {
		t.Fatal("wrong token")
	}
	r.fail = ""
	must(t, s.Retry(token, r))
	must(t, s.expect(b))
	if s.Retry(token, r) == nil {
		t.Fatal("token reused")
	}
}

func TestConfirmWaitsForLeaseInspection(t *testing.T) {
	s, b, a := lab(t)
	r := new(runtimeStub)
	token, e := s.Begin(b, a, src, later(), r)
	must(t, e)
	started := make(chan struct{})
	release := make(chan struct{})
	result := make(chan error, 1)
	go func() { result <- s.Inspect(func(Snapshot, bool) error { close(started); <-release; return nil }) }()
	<-started
	done := make(chan error, 1)
	go func() { done <- s.Confirm(token, r) }()
	select {
	case e := <-done:
		close(release)
		t.Fatalf("confirmation did not wait: %v", e)
	case <-time.After(20 * time.Millisecond):
		close(release)
	}
	must(t, <-result)
	must(t, <-done)
}
