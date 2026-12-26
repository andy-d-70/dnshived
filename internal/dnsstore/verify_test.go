package dnsstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func checkedStore(t *testing.T, opts Options, rows int) (*Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "s")
	st, err := Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	for i := range rows {
		if _, err := st.Commit(put(i)); err != nil {
			t.Fatal(err)
		}
	}
	return st, dir
}

func flipByte(t *testing.T, path string, at int64) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := []byte{0}
	if _, err := f.ReadAt(b, at); err != nil {
		t.Fatal(err)
	}
	b[0] ^= 0x40
	if _, err := f.WriteAt(b, at); err != nil {
		t.Fatal(err)
	}
}

func put(i int) Batch {
	return Batch{Ops: []Op{{Kind: OpPut, Type: 1, ID: idN(i), Body: []byte("a row body to damage")}}}
}

func verifyOpts() Options {
	return Options{Keys: testKeys(), Create: true, SegmentSize: 4096, SnapshotBytes: 1 << 40}
}

func TestVerifyDisk_CleanStoreWithSnapshotsAndSegments(t *testing.T) {
	st, _ := checkedStore(t, verifyOpts(), 100)
	if err := st.Snapshot(); err != nil {
		t.Fatal(err)
	}
	for i := 100; i < 200; i++ {
		if _, err := st.Commit(put(i)); err != nil {
			t.Fatal(err)
		}
	}
	if len(st.segs) < 2 || len(st.snaps) == 0 {
		t.Fatalf("test needs segments and a snapshot: %d, %d", len(st.segs), len(st.snaps))
	}
	if err := st.VerifyDisk(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyDisk_FindsDamage(t *testing.T) {
	cases := []struct {
		name   string
		damage func(t *testing.T, st *Store, dir string)
	}{
		{"log record", func(t *testing.T, st *Store, dir string) {
			flipByte(t, filepath.Join(dir, st.segs[0].name), headerSize+50)
		}},
		{"last log record", func(t *testing.T, st *Store, dir string) {
			flipByte(t, filepath.Join(dir, st.seg.info.name), st.seg.off-3)
		}},
		{"snapshot block", func(t *testing.T, st *Store, dir string) {
			flipByte(t, filepath.Join(dir, st.snaps[len(st.snaps)-1].name), headerSize+20)
		}},
		{"log cut short", func(t *testing.T, st *Store, dir string) {
			if err := os.Truncate(filepath.Join(dir, st.seg.info.name), headerSize); err != nil {
				t.Fatal(err)
			}
		}},
		{"log file gone", func(t *testing.T, st *Store, dir string) {
			if err := os.Remove(filepath.Join(dir, st.seg.info.name)); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, dir := checkedStore(t, verifyOpts(), 40)
			if err := st.Snapshot(); err != nil {
				t.Fatal(err)
			}
			for i := 40; i < 90; i++ {
				if _, err := st.Commit(put(i)); err != nil {
					t.Fatal(err)
				}
			}
			c.damage(t, st, dir)
			if err := st.VerifyDisk(context.Background()); err == nil || errors.Is(err, ErrBusy) {
				t.Fatalf("damage not found: %v", err)
			}
		})
	}
}

func TestVerifyDisk_StopsWithItsContext(t *testing.T) {
	st, _ := checkedStore(t, verifyOpts(), 10)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := st.VerifyDisk(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestMarks_SameHistorySameMarkAndOtherContentDiffers(t *testing.T) {
	opts := verifyOpts()
	opts.StoreID = ID{7}
	a, _ := checkedStore(t, opts, 20)
	b, _ := checkedStore(t, opts, 20)
	am, bm := a.LastMark(), b.LastMark()
	if am.Rev != 20 || am != bm {
		t.Fatalf("same history, marks %d %d differ", am.Rev, bm.Rev)
	}
	if m, ok := a.MarkAt(7); !ok || m.Rev != 7 {
		t.Fatal("earlier mark not kept")
	}
	if _, ok := a.MarkAt(21); ok {
		t.Fatal("mark of a revision that does not exist")
	}
	if _, err := a.Commit(put(100)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Commit(put(101)); err != nil {
		t.Fatal(err)
	}
	am, bm = a.LastMark(), b.LastMark()
	if am.Rev != bm.Rev || am.Manifest == bm.Manifest || am.Chain == bm.Chain {
		t.Fatal("different content gives the same mark")
	}
}

func BenchmarkPublishMark(b *testing.B) {
	v := genesisView([32]byte{}, 1)
	s := &Store{}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		v.rev = uint64(i + 1)
		s.publishLocked(v)
	}
}

func TestVerifyDisk_SoundAfterAnInstalledSnapshotAndAReopen(t *testing.T) {
	opts := verifyOpts()
	opts.StoreID = ID{9}
	leader, _ := checkedStore(t, opts, 60)
	_, data, err := leader.ExportSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	follower, dir := checkedStore(t, opts, 5)
	if err := follower.InstallSnapshot(data); err != nil {
		t.Fatal(err)
	}
	if err := follower.VerifyDisk(context.Background()); err != nil {
		t.Fatalf("after install: %v", err)
	}
	if follower.LastMark() != leader.LastMark() {
		t.Fatal("the installed copy has another mark than the leader")
	}
	for i := 60; i < 70; i++ {
		if _, err := follower.Commit(put(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := follower.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if err := again.VerifyDisk(context.Background()); err != nil {
		t.Fatalf("after reopen: %v", err)
	}
}

func BenchmarkVerifyStore(b *testing.B) {
	st, err := Open(filepath.Join(b.TempDir(), "s"), Options{Keys: testKeys(), Create: true, SnapshotBytes: 1 << 40})
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	for start := 0; start < 100_000; start += 1000 {
		var batch Batch
		for i := start; i < start+1000; i++ {
			batch.Ops = append(batch.Ops, put(i).Ops[0])
		}
		if _, err := st.Commit(batch); err != nil {
			b.Fatal(err)
		}
	}
	if err := st.Snapshot(); err != nil {
		b.Fatal(err)
	}
	b.Run("rows", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := st.Verify(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("files", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if err := st.VerifyDisk(context.Background()); err != nil {
				b.Fatal(err)
			}
		}
	})
}
