package nettxn

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestWithLockedCompositeOperations(t *testing.T) {
	s, b, a := lab(t)
	r := new(runtimeStub)
	token, e := s.Begin(b, a, src, later(), r)
	must(t, e)
	must(t, s.Confirm(token, r))
	next := Snapshot{Managed: file("v2"), "other.yaml": a["other.yaml"]}

	sawPending := false
	e = s.WithLocked(func(l *LockedStore) error {
		if e := l.Inspect(func(files Snapshot, pending bool) error {
			if pending || !equal(files, a) {
				return errors.New("unexpected committed snapshot")
			}
			return nil
		}); e != nil {
			return e
		}
		tok, e := l.Begin(a, next, "", later(), r)
		if e != nil || tok == "" {
			return errors.New("begin under held lock failed")
		}
		if e := l.Inspect(func(files Snapshot, pending bool) error {
			if !pending || !equal(files, next) {
				return errors.New("unexpected pending snapshot")
			}
			sawPending = true
			return nil
		}); e != nil {
			return e
		}
		if e := l.Confirm(tok, r); e != nil {
			return e
		}
		return l.Inspect(func(files Snapshot, pending bool) error {
			if pending || !equal(files, next) {
				return errors.New("unexpected final snapshot")
			}
			return nil
		})
	})
	must(t, e)
	if !sawPending {
		t.Fatal("nested inspect did not observe pending transaction")
	}
	must(t, s.expect(next))
}

func TestLockedStoreSaveFailureKeepsMemoryMatchingJournal(t *testing.T) {
	s, b, a := lab(t)
	r := new(runtimeStub)
	token, e := s.Begin(b, a, src, later(), r)
	must(t, e)
	must(t, s.Confirm(token, r))
	next := Snapshot{Managed: file("v2"), "other.yaml": a["other.yaml"]}

	t.Run("confirm-save-fails-before-persist", func(t *testing.T) {
		var inject bool
		JournalWriteHook = func(path string, f File, write func(string, File) error) error {
			if inject {
				return errors.New("injected confirm save failure")
			}
			return write(path, f)
		}
		t.Cleanup(func() { JournalWriteHook = nil })

		var pendingID string
		e := s.WithLocked(func(l *LockedStore) error {
			tok, err := l.Begin(a, next, "", later(), r)
			if err != nil || tok == "" {
				return errors.New("begin failed")
			}
			pendingID = tok
			inject = true
			if err := l.Confirm(tok, r); err == nil {
				return errors.New("expected injected confirm failure")
			}
			inject = false
			// In-memory view must still match the persisted pending journal.
			return l.Inspect(func(files Snapshot, pending bool) error {
				if !pending || !equal(files, next) {
					return errors.New("memory view lost persisted pending transaction")
				}
				return nil
			})
		})
		must(t, e)
		var diskPending string
		must(t, s.withLock(syscall.LOCK_EX, func(j *journal) error {
			if j.Pending == nil {
				return errors.New("disk journal lost pending transaction")
			}
			if !equal(j.Current, a) {
				return errors.New("disk journal current changed before confirm persisted")
			}
			diskPending = j.Pending.ID
			return nil
		}))
		if diskPending != pendingID {
			t.Fatalf("disk pending id %q != %q", diskPending, pendingID)
		}
	})

	t.Run("begin-save-fails-before-persist", func(t *testing.T) {
		fresh, fb, fa := lab(t)
		freshR := new(runtimeStub)
		ftok, err := fresh.Begin(fb, fa, src, later(), freshR)
		must(t, err)
		must(t, fresh.Confirm(ftok, freshR))
		fnext := Snapshot{Managed: file("v3"), "other.yaml": fa["other.yaml"]}
		JournalWriteHook = func(path string, f File, write func(string, File) error) error {
			return errors.New("injected begin save failure")
		}
		t.Cleanup(func() { JournalWriteHook = nil })

		e := fresh.WithLocked(func(l *LockedStore) error {
			if _, err := l.Begin(fa, fnext, "", later(), freshR); err == nil {
				return errors.New("expected injected begin failure")
			}
			JournalWriteHook = nil
			return l.Inspect(func(files Snapshot, pending bool) error {
				if pending || !equal(files, fa) {
					return errors.New("memory view changed after failed begin save")
				}
				return nil
			})
		})
		must(t, e)
		must(t, fresh.withLock(syscall.LOCK_EX, func(j *journal) error {
			if j.Pending != nil || !equal(j.Current, fa) {
				return errors.New("disk journal changed after failed begin save")
			}
			return nil
		}))
	})

	t.Run("post-rename-save-error-keeps-actual-persisted-state", func(t *testing.T) {
		fresh, fb, fa := lab(t)
		freshR := new(runtimeStub)
		ftok, err := fresh.Begin(fb, fa, src, later(), freshR)
		must(t, err)
		must(t, fresh.Confirm(ftok, freshR))
		fnext := Snapshot{Managed: file("v4"), "other.yaml": fa["other.yaml"]}
		var inject bool
		JournalWriteHook = func(path string, f File, write func(string, File) error) error {
			if err := write(path, f); err != nil {
				return err
			}
			if inject {
				return errors.New("injected post-rename sync failure")
			}
			return nil
		}
		t.Cleanup(func() { JournalWriteHook = nil })

		e := fresh.WithLocked(func(l *LockedStore) error {
			tok, err := l.Begin(fa, fnext, "", later(), freshR)
			if err != nil || tok == "" {
				return errors.New("begin failed")
			}
			inject = true
			if err := l.Confirm(tok, freshR); err == nil {
				return errors.New("expected injected post-rename failure")
			}
			inject = false
			// The rename already persisted the committed journal, so memory
			// must reflect the actual persisted state rather than stale memory.
			return l.Inspect(func(files Snapshot, pending bool) error {
				if pending || !equal(files, fnext) {
					return errors.New("memory view diverged from persisted journal")
				}
				return nil
			})
		})
		must(t, e)
		must(t, fresh.withLock(syscall.LOCK_EX, func(j *journal) error {
			if j.Pending != nil || !equal(j.Current, fnext) {
				return errors.New("disk journal does not hold persisted commit")
			}
			return nil
		}))
	})
}

func TestLockedStoreCorruptJournalReloadFailsClosed(t *testing.T) {
	t.Run("confirm-save-fails-and-missing-original-fails-closed", func(t *testing.T) {
		s, b, a := lab(t)
		r := new(runtimeStub)
		tok, err := s.Begin(b, a, src, later(), r)
		must(t, err)
		must(t, s.Confirm(tok, r))
		next := Snapshot{Managed: file("v2"), "other.yaml": a["other.yaml"]}

		corrupt, err := json.Marshal(journal{Current: next})
		must(t, err)
		var inject bool
		JournalWriteHook = func(path string, f File, write func(string, File) error) error {
			if inject {
				if err := os.WriteFile(path, corrupt, 0600); err != nil {
					return err
				}
				return errors.New("injected confirm save failure")
			}
			return write(path, f)
		}
		t.Cleanup(func() { JournalWriteHook = nil })

		err = s.WithLocked(func(l *LockedStore) error {
			id, err := l.Begin(a, next, "", later(), r)
			if err != nil || id == "" {
				return errors.New("begin failed")
			}
			inject = true
			confirmErr := l.Confirm(id, r)
			inject = false
			if confirmErr == nil || !strings.Contains(confirmErr.Error(), "invalid journal") {
				t.Fatalf("expected invalid journal error from confirm reload, got %v", confirmErr)
			}
			called := false
			if err := l.Inspect(func(Snapshot, bool) error {
				called = true
				return nil
			}); err == nil || !strings.Contains(err.Error(), "invalid journal") {
				t.Fatalf("Inspect did not fail closed: %v", err)
			}
			if called {
				t.Fatal("Inspect invoked callback on corrupt reloaded journal")
			}
			if err := l.InspectGuard(func(Snapshot, bool, bool) error {
				called = true
				return nil
			}); err == nil || !strings.Contains(err.Error(), "invalid journal") {
				t.Fatalf("InspectGuard did not fail closed: %v", err)
			}
			if called {
				t.Fatal("InspectGuard invoked callback on corrupt reloaded journal")
			}
			if _, err := l.Begin(next, a, "", later(), r); err == nil || !strings.Contains(err.Error(), "invalid journal") {
				t.Fatalf("Begin did not fail closed: %v", err)
			}
			return nil
		})
		must(t, err)
	})

	t.Run("confirm-save-fails-and-malformed-json-fails-closed", func(t *testing.T) {
		s, b, a := lab(t)
		r := new(runtimeStub)
		tok, err := s.Begin(b, a, src, later(), r)
		must(t, err)
		must(t, s.Confirm(tok, r))
		next := Snapshot{Managed: file("v2"), "other.yaml": a["other.yaml"]}

		var inject bool
		JournalWriteHook = func(path string, f File, write func(string, File) error) error {
			if inject {
				if err := os.WriteFile(path, []byte("{not-json"), 0600); err != nil {
					return err
				}
				return errors.New("injected confirm save failure")
			}
			return write(path, f)
		}
		t.Cleanup(func() { JournalWriteHook = nil })

		err = s.WithLocked(func(l *LockedStore) error {
			id, err := l.Begin(a, next, "", later(), r)
			if err != nil || id == "" {
				return errors.New("begin failed")
			}
			inject = true
			confirmErr := l.Confirm(id, r)
			inject = false
			if confirmErr == nil {
				t.Fatal("expected confirm error on malformed journal")
			}
			called := false
			if err := l.Inspect(func(Snapshot, bool) error {
				called = true
				return nil
			}); err == nil {
				t.Fatal("Inspect did not fail closed on malformed journal")
			}
			if called {
				t.Fatal("Inspect invoked callback on malformed journal")
			}
			return nil
		})
		must(t, err)
	})

	t.Run("confirm-save-fails-and-missing-journal-fails-closed", func(t *testing.T) {
		s, b, a := lab(t)
		r := new(runtimeStub)
		tok, err := s.Begin(b, a, src, later(), r)
		must(t, err)
		must(t, s.Confirm(tok, r))
		next := Snapshot{Managed: file("v2"), "other.yaml": a["other.yaml"]}

		var inject bool
		JournalWriteHook = func(path string, f File, write func(string, File) error) error {
			if inject {
				if err := os.Remove(path); err != nil {
					return err
				}
				return errors.New("injected confirm save failure")
			}
			return write(path, f)
		}
		t.Cleanup(func() { JournalWriteHook = nil })

		err = s.WithLocked(func(l *LockedStore) error {
			id, err := l.Begin(a, next, "", later(), r)
			if err != nil || id == "" {
				return errors.New("begin failed")
			}
			inject = true
			confirmErr := l.Confirm(id, r)
			inject = false
			if confirmErr == nil || !errors.Is(confirmErr, os.ErrNotExist) {
				t.Fatalf("expected missing journal error from confirm reload, got %v", confirmErr)
			}
			called := false
			if err := l.Inspect(func(Snapshot, bool) error {
				called = true
				return nil
			}); err == nil || !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("Inspect did not fail closed on missing journal: %v", err)
			}
			if called {
				t.Fatal("Inspect invoked callback on missing journal")
			}
			return nil
		})
		must(t, err)
	})
}

func TestPendingInfo(t *testing.T) {
	t.Run("no-state-dir-is-read-only", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "does-not-exist")
		s := Store{Netplan: t.TempDir(), State: missing}
		got, err := s.PendingInfo()
		must(t, err)
		if got.Active || got.ID != "" || !got.Deadline.IsZero() || got.Stopped {
			t.Fatalf("expected empty pending status, got %+v", got)
		}
		if _, statErr := os.Stat(missing); !os.IsNotExist(statErr) {
			t.Fatalf("PendingInfo must not create state dir, stat err=%v", statErr)
		}
	})

	t.Run("committed-no-pending", func(t *testing.T) {
		s, b, a := lab(t)
		r := new(runtimeStub)
		tok, err := s.Begin(b, a, src, later(), r)
		must(t, err)
		must(t, s.Confirm(tok, r))
		got, err := s.PendingInfo()
		must(t, err)
		if got.Active || got.ID != "" || !got.Deadline.IsZero() || got.Stopped {
			t.Fatalf("expected no active pending after confirm, got %+v", got)
		}
	})

	t.Run("active-pending", func(t *testing.T) {
		s, b, a := lab(t)
		r := new(runtimeStub)
		dl := time.Now().Add(2 * time.Minute).Round(time.Second)
		tok, err := s.Begin(b, a, src, dl, r)
		must(t, err)
		got, err := s.PendingInfo()
		must(t, err)
		if !got.Active || got.ID != tok || !got.Deadline.Equal(dl) || got.Stopped {
			t.Fatalf("unexpected active pending status: got %+v want id=%q dl=%v", got, tok, dl)
		}
	})

	t.Run("stopped-pending", func(t *testing.T) {
		s, b, a := lab(t)
		r := new(runtimeStub)
		dl := time.Now().Add(2 * time.Minute).Round(time.Second)
		tok, err := s.Begin(b, a, src, dl, r)
		must(t, err)
		r.fail = "restore"
		if err := s.Recover("", true, r); !errors.Is(err, ErrManual) {
			t.Fatalf("expected ErrManual, got %v", err)
		}
		got, err := s.PendingInfo()
		must(t, err)
		if !got.Active || got.ID != tok || !got.Deadline.Equal(dl) || !got.Stopped {
			t.Fatalf("unexpected stopped pending status: got %+v want id=%q stopped=true", got, tok)
		}
	})

	t.Run("corrupt-journal-returns-error", func(t *testing.T) {
		s, _, _ := lab(t)
		raw := []byte("{broken")
		jpath := filepath.Join(s.State, "journal.json")
		must(t, os.WriteFile(jpath, raw, 0600))
		if _, err := s.PendingInfo(); err == nil {
			t.Fatal("expected error for corrupt journal")
		}
		after, err := os.ReadFile(jpath)
		must(t, err)
		if string(after) != string(raw) {
			t.Fatalf("PendingInfo mutated corrupt journal: %q", string(after))
		}
	})
}
