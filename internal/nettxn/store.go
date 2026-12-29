// Package nettxn journals Netplan file changes. System activation and recovery
// scheduling are supplied by the caller, never inferred from file contents.
package nettxn

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const Managed = "90-linux-router-kit.yaml"

var ErrConflict = errors.New("Netplan differs from expected state")
var ErrManual = errors.New("automatic recovery stopped; compare journal and live files at the console")

type File struct {
	Data []byte
	Mode fs.FileMode
}
type Snapshot map[string]File

// Dirs must be trusted, distinct directories. State is private to router-kit.
type Store struct{ Netplan, State string }

// PendingStatus describes the currently pending transaction without mutating state.
type PendingStatus struct {
	Active   bool      `json:"active"`
	ID       string    `json:"id,omitempty"`
	Deadline time.Time `json:"deadline,omitempty"`
	Stopped  bool      `json:"stopped,omitempty"`
}

// PendingInfo reads journal.json in read-only mode without creating directories or acquiring locks.
func (s Store) PendingInfo() (PendingStatus, error) {
	j, err := s.loadJournal(false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return PendingStatus{}, nil
		}
		return PendingStatus{}, err
	}
	if j.Pending == nil {
		return PendingStatus{}, nil
	}
	return PendingStatus{
		Active:   true,
		ID:       j.Pending.ID,
		Deadline: j.Pending.Deadline,
		Stopped:  j.Pending.Stopped,
	}, nil
}

// LockedStore represents journal operations scoped to an already-held store lock.
type LockedStore struct {
	s   Store
	j   *journal
	err error
}
type change struct {
	ID            string
	Deadline      time.Time
	Before, After Snapshot
	Stopped       bool
}
type journal struct {
	Original, Current Snapshot
	Pending           *change
}
type Runtime interface {
	// Check validates the merged candidate and rechecks identity and writers.
	Check(Snapshot) error
	// Arm installs an independent recovery job before any live file changes.
	Arm(string, time.Time) error
	Activate() error
	Verify() error
	Restore() error
}

func read(path string) (File, error) {
	i, e := os.Lstat(path)
	if e != nil {
		return File{}, e
	}
	if !i.Mode().IsRegular() || i.Mode() != i.Mode().Perm() || i.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return File{}, fmt.Errorf("unsafe file: %s", path)
	}
	b, e := os.ReadFile(path)
	return File{b, i.Mode()}, e
}
func (s Store) Snapshot() (Snapshot, error) {
	entries, e := os.ReadDir(s.Netplan)
	if e != nil {
		return nil, e
	}
	files := Snapshot{}
	for _, d := range entries {
		if !strings.HasSuffix(d.Name(), ".yaml") {
			continue
		}
		f, e := read(filepath.Join(s.Netplan, d.Name()))
		if e != nil {
			return nil, e
		}
		files[d.Name()] = f
	}
	return files, nil
}
func equal(a, b Snapshot) bool {
	if len(a) != len(b) {
		return false
	}
	for k, x := range a {
		y, ok := b[k]
		if !ok || x.Mode != y.Mode || !bytes.Equal(x.Data, y.Data) {
			return false
		}
	}
	return true
}
func syncDir(dir string) error {
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func atomic(path string, f File) error {
	dir := filepath.Dir(path)
	t, e := os.CreateTemp(dir, ".lrk-")
	if e != nil {
		return e
	}
	defer t.Close()
	if _, e = t.Write(f.Data); e != nil {
		return e
	}
	if e = t.Chmod(f.Mode); e != nil {
		return e
	}
	if e = t.Sync(); e != nil {
		return e
	}
	if e = t.Close(); e != nil {
		return e
	}
	if e = os.Rename(t.Name(), path); e != nil {
		return e
	}
	return syncDir(dir)
}

// JournalWriteHook lets tests inject journal persistence failures while keeping
// the real atomic writer as the next function. Production leaves it nil.
var JournalWriteHook func(path string, f File, write func(string, File) error) error

func (s Store) loadJournal(requireExists bool) (journal, error) {
	f, e := read(filepath.Join(s.State, "journal.json"))
	if e != nil {
		if !requireExists && errors.Is(e, fs.ErrNotExist) {
			return journal{}, nil
		}
		return journal{}, e
	}
	var j journal
	if e = json.Unmarshal(f.Data, &j); e != nil {
		return journal{}, e
	}
	if j.Original == nil || j.Current == nil || (j.Pending != nil && (j.Pending.ID == "" || j.Pending.After == nil || !equal(j.Current, j.Pending.Before))) {
		return journal{}, errors.New("invalid journal")
	}
	return j, nil
}

func (l *LockedStore) reload(requireExists bool) error {
	j, e := l.s.loadJournal(requireExists)
	if e != nil {
		*l.j = journal{}
		l.err = e
		return e
	}
	*l.j = j
	l.err = nil
	return nil
}

func (s Store) save(j *journal) error {
	b, e := json.Marshal(j)
	if e != nil {
		return e
	}
	path := filepath.Join(s.State, "journal.json")
	if JournalWriteHook != nil {
		return JournalWriteHook(path, File{b, 0600}, atomic)
	}
	return atomic(path, File{b, 0600})
}
func (s Store) locked(fn func(*journal) error) error {
	return s.withLock(syscall.LOCK_EX|syscall.LOCK_NB, fn)
}
func (s Store) withLock(flags int, fn func(*journal) error) error {
	d, e := os.Open(s.State)
	if e != nil {
		return e
	}
	defer d.Close()
	info, e := d.Stat()
	if e != nil {
		return e
	}
	if !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("state directory must be private (0700)")
	}
	if e = syscall.Flock(int(d.Fd()), flags); e != nil {
		return fmt.Errorf("transaction lock: %w", e)
	}
	j, e := s.loadJournal(false)
	if e != nil {
		return e
	}
	return fn(&j)
}

// WithoutPending holds the same lock as Begin until the write completes.
// Fail fast if a systemd pre-start hook runs under an existing transaction.
func (s Store) WithoutPending(write func() error) error {
	return s.locked(func(j *journal) error {
		if j.Pending != nil {
			return errors.New("pending network transaction")
		}
		if j.Current != nil {
			if err := s.expect(j.Current); err != nil {
				return err
			}
		}
		return write()
	})
}

// WithLocked runs fn while holding the exclusive store lock and exposes the
// already-locked journal operations on LockedStore. Callers must not retain the
// LockedStore after fn returns. This lets composite operations keep the
// documented lock ownership without reacquiring the OS lock.
func (s Store) WithLocked(fn func(*LockedStore) error) error {
	return s.withLock(syscall.LOCK_EX, func(j *journal) error {
		return fn(&LockedStore{s: s, j: j})
	})
}

// A crash can leave either version of each file. Refuse any third version
// before touching even one file. Unselected definitions remain byte-identical.
func (s Store) transition(from, to Snapshot) error {
	live, e := s.Snapshot()
	if e != nil {
		return e
	}
	names := map[string]bool{}
	for _, m := range []Snapshot{from, to, live} {
		for k := range m {
			names[k] = true
		}
	}
	same := func(a, b Snapshot, k string) bool {
		x, ok := a[k]
		y, yes := b[k]
		return ok == yes && x.Mode == y.Mode && bytes.Equal(x.Data, y.Data)
	}
	for k := range names {
		if !filepath.IsLocal(k) || filepath.Base(k) != k || !strings.HasSuffix(k, ".yaml") || (!same(live, from, k) && !same(live, to, k)) {
			return fmt.Errorf("%w: %s", ErrConflict, k)
		}
	}
	for k := range names {
		if same(live, to, k) {
			continue
		}
		path := filepath.Join(s.Netplan, k)
		if f, ok := to[k]; ok {
			e = atomic(path, f)
		} else {
			// Preserve the old file outside the Netplan glob, on the same filesystem.
			e = os.Rename(path, filepath.Join(s.Netplan, ".lrk-saved-"+id()))
			if e == nil {
				e = syncDir(s.Netplan)
			}
		}
		if e != nil {
			return e
		}
	}
	return s.expect(to)
}
func id() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
func (s Store) expect(want Snapshot) error {
	got, e := s.Snapshot()
	if e != nil {
		return e
	}
	if !equal(got, want) {
		return ErrConflict
	}
	return nil
}
func (s Store) rollback(j *journal, r Runtime) error {
	p := j.Pending
	if p.Stopped {
		return ErrManual
	}
	e := s.transition(p.After, p.Before)
	if e == nil {
		e = r.Restore()
	}
	if e == nil {
		e = s.expect(p.Before)
	}
	if e != nil {
		p.Stopped = true
		return errors.Join(ErrManual, e, s.save(j))
	}
	j.Pending = nil
	return s.save(j)
}

// Begin accepts a reviewed file set. Only Managed and a single explicitly
// confirmed source can change. Empty ID indicates an already active plan.
func (s Store) Begin(before, after Snapshot, confirmedSource string, deadline time.Time, r Runtime) (string, error) {
	var token string
	err := s.locked(func(j *journal) error {
		var e error
		token, e = (&LockedStore{s: s, j: j}).Begin(before, after, confirmedSource, deadline, r)
		return e
	})
	return token, err
}

// Begin performs the same validation and activation as Store.Begin while the
// caller already holds the store lock.
func (l *LockedStore) Begin(before, after Snapshot, confirmedSource string, deadline time.Time, r Runtime) (string, error) {
	if l.err != nil {
		return "", l.err
	}
	s, j := l.s, l.j
	var token string
	if j.Pending != nil {
		return "", errors.New("pending transaction")
	}
	if !deadline.After(time.Now()) {
		return "", errors.New("expired deadline")
	}
	if e := s.expect(before); e != nil {
		return "", e
	}
	if j.Current != nil && !equal(j.Current, before) {
		return "", ErrConflict
	}
	if _, ok := before[Managed]; ok && j.Current == nil {
		return "", errors.New("unowned project file")
	}
	if f, ok := after[Managed]; !ok || f.Mode != 0600 || len(f.Data) == 0 {
		return "", errors.New("invalid project file")
	}
	for k, f := range before {
		if k == Managed || k == confirmedSource {
			continue
		}
		g, ok := after[k]
		if !ok || g.Mode != f.Mode || !bytes.Equal(g.Data, f.Data) {
			return "", ErrConflict
		}
	}
	for k := range after {
		if _, ok := before[k]; !ok && k != Managed {
			return "", ErrConflict
		}
	}
	if confirmedSource != "" {
		if _, ok := before[confirmedSource]; !ok || confirmedSource == Managed {
			return "", ErrConflict
		}
		if f, ok := after[confirmedSource]; ok && f.Mode != before[confirmedSource].Mode {
			return "", ErrConflict
		}
	}
	wasInitialized := j.Current != nil
	if e := s.start(j, before, after, deadline, r, &token); e != nil {
		reloadErr := l.reload(wasInitialized)
		return "", errors.Join(e, reloadErr)
	}
	return token, nil
}

// RestoreOriginal starts a confirmable transaction back to the pre-takeover
// files. A failed or unconfirmed restore goes back to the last working plan.
func (s Store) RestoreOriginal(deadline time.Time, r Runtime) (string, error) {
	var token string
	err := s.locked(func(j *journal) error {
		if j.Pending != nil || j.Current == nil || !deadline.After(time.Now()) {
			return errors.New("no restorable committed transaction")
		}
		if e := s.expect(j.Current); e != nil {
			return e
		}
		return s.start(j, j.Current, j.Original, deadline, r, &token)
	})
	return token, err
}

func (s Store) start(j *journal, before, after Snapshot, deadline time.Time, r Runtime, token *string) error {
	if before == nil || after == nil {
		return errors.New("missing snapshot")
	}
	if e := r.Check(after); e != nil {
		return e
	}
	if equal(before, after) {
		return r.Verify()
	}
	if j.Original == nil {
		j.Original = before
		j.Current = before
	}
	p := &change{ID: id(), Before: before, After: after, Deadline: deadline}
	if e := r.Arm(p.ID, deadline); e != nil {
		return e
	}
	if e := s.expect(before); e != nil {
		return e
	}
	if !time.Now().Before(deadline) {
		return errors.New("expired before activation")
	}
	j.Pending = p
	if e := s.save(j); e != nil {
		return e
	}
	e := s.transition(before, after)
	if e == nil {
		e = r.Activate()
	}
	if e == nil && !time.Now().Before(deadline) {
		e = errors.New("activation timed out")
	}
	if e != nil {
		return errors.Join(e, s.rollback(j, r))
	}
	*token = p.ID
	return nil
}

func (s Store) Confirm(token string, r Runtime) error {
	// A networkd event may be auditing the change just made. Wait for its
	// short inspection, then recheck the deadline under the same lock.
	return s.withLock(syscall.LOCK_EX, func(j *journal) error {
		return (&LockedStore{s: s, j: j}).Confirm(token, r)
	})
}

// Confirm performs the same verification and rollback as Store.Confirm while
// the caller already holds the store lock.
func (l *LockedStore) Confirm(token string, r Runtime) error {
	if l.err != nil {
		return l.err
	}
	s, j := l.s, l.j
	p := j.Pending
	if p == nil || p.ID != token || token == "" {
		return errors.New("unknown transaction")
	}
	if p.Stopped {
		return ErrManual
	}
	e := s.expect(p.After)
	if e == nil {
		e = r.Verify()
	}
	if e == nil {
		e = s.expect(p.After)
	}
	if !time.Now().Before(p.Deadline) {
		e = errors.Join(e, errors.New("confirmation timed out"))
	}
	if e != nil {
		e = errors.Join(e, s.rollback(j, r))
		reloadErr := l.reload(true)
		return errors.Join(e, reloadErr)
	}
	j.Current = p.After
	j.Pending = nil
	if e := s.save(j); e != nil {
		reloadErr := l.reload(true)
		return errors.Join(e, reloadErr)
	}
	return nil
}

// Recover is invoked by the timeout job with its token, or at boot with
// boot=true. A stale timer must never roll back a later transaction.
func (s Store) Recover(token string, boot bool, r Runtime) error {
	// A timer racing a foreground operation must wait for the lock, not lose its only recovery attempt.
	return s.withLock(syscall.LOCK_EX, func(j *journal) error {
		p := j.Pending
		if p == nil || (!boot && p.ID != token) {
			return nil
		}
		if !boot && time.Now().Before(p.Deadline) {
			return errors.New("recovery timer fired early")
		}
		return s.rollback(j, r)
	})
}

// Inspect holds the writer lock while a system hook checks the expected files.
// Never consume a third-party replacement as committed policy.
func (s Store) Inspect(check func(Snapshot, bool) error) error {
	return s.WithLocked(func(l *LockedStore) error {
		return l.Inspect(check)
	})
}

// Inspect performs the same journal/file consistency check as Store.Inspect
// while the caller already holds the store lock.
func (l *LockedStore) Inspect(check func(Snapshot, bool) error) error {
	if l.err != nil {
		return l.err
	}
	s, j := l.s, l.j
	if j.Current == nil {
		return nil
	}
	want := j.Current
	if j.Pending != nil {
		if j.Pending.Stopped {
			return ErrManual
		}
		want = j.Pending.After
	}
	if e := s.expect(want); e != nil {
		return e
	}
	return check(want, j.Pending != nil)
}

// InspectGuard validates the committed/pending snapshot while the store lock is
// already held. Unlike Inspect, an uninitialized store (no journal/Current)
// still invokes check with the live Netplan snapshot and initialized=false, so
// component guards can keep the store->component lock order on unmanaged hosts
// and see concurrent first-takeover as an ordinary locked transaction.
func (l *LockedStore) InspectGuard(check func(files Snapshot, initialized, pending bool) error) error {
	if l.err != nil {
		return l.err
	}
	s, j := l.s, l.j
	if j.Current == nil {
		files, e := s.Snapshot()
		if e != nil {
			return e
		}
		return check(files, false, j.Pending != nil)
	}
	want := j.Current
	if j.Pending != nil {
		if j.Pending.Stopped {
			return ErrManual
		}
		want = j.Pending.After
	}
	if e := s.expect(want); e != nil {
		return e
	}
	return check(want, true, j.Pending != nil)
}

// Retry is an explicit operator action after fixing a failed restoration.
// A stale ID cannot release another transaction's recovery interlock.
func (s Store) Retry(token string, r Runtime) error {
	return s.locked(func(j *journal) error {
		if j.Pending == nil || !j.Pending.Stopped || j.Pending.ID != token {
			return errors.New("no matching stopped transaction")
		}
		j.Pending.Stopped = false
		return s.rollback(j, r)
	})
}
