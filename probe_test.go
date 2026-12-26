package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// Upstream unit-test cases from src/f3probe.c ftype_to_params:
// real size, announced size, wrap, block order, cache order,
// strict cache.
type fakeCase struct {
	name       string
	realSize   uint64
	fakeSize   uint64
	wrap       int
	blockOrder uint
	cacheOrder int
	strict     bool
}

var upstreamCases = []fakeCase{
	{"smallest good", 2 << 20, 2 << 20, 21, 9, -1, false},
	{"good 1GB 4K blocks", 1 << 30, 1 << 30, 30, 12, -1, false},
	{"bad", 0, 1 << 30, 30, 9, -1, false},
	{"limbo real geometry", 1777645568, 32505331712, 35, 9, -1, false},
	{"wraparound", 2 << 30, 16 << 30, 31, 9, -1, false},
	{"chain", 2 << 30, 16 << 30, 32, 9, -1, false},
	{"extreme limbo", (1 << 20) + 512, 1 << 40, 40, 9, -1, false},
	{"limbo strict cache", 7600799744, 67108864000, 36, 9, 19, true},
	{"limbo non-strict cache", 7600799744, 67108864000, 36, 9, 19, false},
	{"devil I strict", 0, 1 << 40, 40, 9, 21, true},
	{"devil II non-strict", 0, 1 << 40, 40, 9, 21, false},
}

func testTempDir(t *testing.T) string {
	t.Helper()
	// Keep large sparse backing files off tmpfs.
	dir, err := os.MkdirTemp(".", ".test-tmp-")
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(abs) })
	return abs
}

func TestUpstreamFakeCases(t *testing.T) {
	for _, tc := range upstreamCases {
		t.Run(tc.name, func(t *testing.T) {
			dir := testTempDir(t)
			path := filepath.Join(dir, "fake.img")
			dev, err := createFakeDevice(path, tc.realSize, tc.fakeSize,
				tc.wrap, tc.blockOrder, tc.cacheOrder, tc.strict, false)
			if err != nil {
				t.Fatal(err)
			}
			defer dev.Close()
			safe := newSafeDevice(dev)
			rng := rand.New(rand.NewSource(42))
			res, err := probeDevice(safe, 0x123456789abcdef, rng, nil, nil)
			if err != nil {
				t.Fatalf("probe: %v", err)
			}
			// Restore like the CLI: up to usable size.
			if res.RealSize > 0 {
				if _, failed, err := safe.Restore((res.RealSize >> res.BlockOrder) - 1); err != nil {
					t.Fatalf("restore failed blocks %v: %v", failed, err)
				}
			}
			if res.RealSize != tc.realSize {
				t.Errorf("real size = %d, want %d", res.RealSize, tc.realSize)
			}
			if res.Announced != tc.fakeSize {
				t.Errorf("announced = %d, want %d", res.Announced, tc.fakeSize)
			}
			if res.Wrap != tc.wrap {
				t.Errorf("wrap = %d, want %d", res.Wrap, tc.wrap)
			}
			if res.BlockOrder != tc.blockOrder {
				t.Errorf("block order = %d, want %d", res.BlockOrder, tc.blockOrder)
			}
			// Upstream assertion: case cache bytes <= reported
			// cache (probe returns an upper bound).
			var caseCache uint64
			if tc.cacheOrder >= 0 {
				caseCache = 1 << uint(tc.cacheOrder+int(tc.blockOrder))
			}
			if caseCache > res.CacheBlocks<<res.BlockOrder {
				t.Errorf("cache bound: case %d bytes > reported %d blocks",
					caseCache, res.CacheBlocks)
			}
			t.Logf("real=%d announced=%d wrap=%d cacheBlocks=%d savedHeaders=%d intervals=%d",
				res.RealSize, res.Announced, res.Wrap, res.CacheBlocks,
				safe.arena.count, len(safe.index.ivs))
		})
	}
}

// recordingDevice wraps a Device and checks that every write
// preserves bytes [16:] of each block as currently stored.
type recordingDevice struct {
	shadow   Device
	t        *testing.T
	buf      []byte
	violated int
	writes   uint64
}

func (r *recordingDevice) SizeByte() uint64 { return r.shadow.SizeByte() }
func (r *recordingDevice) BlockOrder() uint { return r.shadow.BlockOrder() }
func (r *recordingDevice) Filename() string { return r.shadow.Filename() }
func (r *recordingDevice) Reset() error     { return r.shadow.Reset() }
func (r *recordingDevice) Sync() error      { return r.shadow.Sync() }
func (r *recordingDevice) Close() error     { return r.shadow.Close() }
func (r *recordingDevice) ReadBlocks(buf []byte, first, last uint64) error {
	return r.shadow.ReadBlocks(buf, first, last)
}
func (r *recordingDevice) WriteBlocks(buf []byte, first, last uint64) error {
	blockSize := uint64(1) << r.BlockOrder()
	n := (last - first + 1) * blockSize
	if uint64(cap(r.buf)) < n {
		r.buf = make([]byte, n)
	}
	cur := r.buf[:n]
	if err := r.shadow.ReadBlocks(cur, first, last); err != nil {
		return err
	}
	for pos := first; pos <= last; pos++ {
		off := (pos - first) * blockSize
		if !bytes.Equal(buf[off+headerSize:off+blockSize],
			cur[off+headerSize:off+blockSize]) {
			r.violated++
			if r.violated <= 3 {
				r.t.Errorf("write to block %d modified bytes beyond header", pos)
			}
		}
	}
	r.writes += last - first + 1
	return r.shadow.WriteBlocks(buf, first, last)
}

func fillImage(t *testing.T, path string, size uint64) []byte {
	t.Helper()
	data := make([]byte, size)
	rng := rand.New(rand.NewSource(7))
	// Mix: first quarter zeros, rest random, some 0xFF runs.
	for i := size / 4; i < size; i++ {
		data[i] = byte(rng.Intn(256))
	}
	for i := uint64(0); i < size; i += 1 << 20 {
		for j := uint64(0); j < 4096 && i+j < size; j++ {
			data[i+j] = 0xff
		}
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestConservativeRestoreByteIdentical(t *testing.T) {
	dir := testTempDir(t)
	path := filepath.Join(dir, "image.img")
	const size = 256 << 20
	orig := fillImage(t, path, size)
	origHash := sha256.Sum256(orig)

	base, err := openDevice(path, 9, "none")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	rec := &recordingDevice{shadow: base, t: t}
	safe := newSafeDevice(rec)
	rng := rand.New(rand.NewSource(99))
	res, err := probeDevice(safe, 0xdeadbeefcafe, rng, nil, nil)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.RealSize != size {
		t.Fatalf("real size = %d, want %d", res.RealSize, size)
	}
	if rec.violated != 0 {
		t.Fatalf("%d writes modified bytes beyond the 16-byte header", rec.violated)
	}
	restored, failed, err := safe.Restore((res.RealSize >> res.BlockOrder) - 1)
	if err != nil {
		t.Fatalf("restore: failed=%v err=%v", failed, err)
	}
	if err := safe.VerifyRestored((res.RealSize >> res.BlockOrder) - 1); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(after) != origHash || !bytes.Equal(after, orig) {
		t.Fatal("image not byte-identical after conservative probe + restore")
	}
	t.Logf("restored %d headers, writes checked %d blocks, intervals %d",
		restored, rec.writes, len(safe.index.ivs))
}

func TestInterruptedRestore(t *testing.T) {
	// Simulate SIGINT mid-probe: interrupt after some writes, then
	// restore everything saved and require byte-identical image.
	dir := testTempDir(t)
	path := filepath.Join(dir, "image.img")
	const size = 64 << 20
	orig := fillImage(t, path, size)

	base, err := openDevice(path, 9, "none")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	safe := newSafeDevice(base)
	calls := 0
	interrupt := func() bool {
		calls++
		return calls > 50
	}
	rng := rand.New(rand.NewSource(5))
	_, err = probeDevice(safe, 0xabcdef, rng, nil, interrupt)
	if err != errInterrupted {
		t.Fatalf("probe err = %v, want errInterrupted", err)
	}
	if safe.arena.count == 0 {
		t.Fatal("no headers saved before interrupt")
	}
	if _, failed, err := safe.Restore(^uint64(0)); err != nil {
		t.Fatalf("restore after interrupt: failed=%v err=%v", failed, err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, orig) {
		t.Fatal("image not byte-identical after interrupted probe + restore")
	}
	t.Logf("saved %d headers before interrupt, restored byte-identical", safe.arena.count)
}

// countingDevice counts read/write blocks at the device boundary.
type countingDevice struct {
	shadow     Device
	readBlocks uint64
	writeBlk   uint64
}

func (c *countingDevice) SizeByte() uint64 { return c.shadow.SizeByte() }
func (c *countingDevice) BlockOrder() uint { return c.shadow.BlockOrder() }
func (c *countingDevice) Filename() string { return c.shadow.Filename() }
func (c *countingDevice) Reset() error     { return c.shadow.Reset() }
func (c *countingDevice) Sync() error      { return c.shadow.Sync() }
func (c *countingDevice) Close() error     { return c.shadow.Close() }
func (c *countingDevice) ReadBlocks(buf []byte, first, last uint64) error {
	c.readBlocks += last - first + 1
	return c.shadow.ReadBlocks(buf, first, last)
}
func (c *countingDevice) WriteBlocks(buf []byte, first, last uint64) error {
	c.writeBlk += last - first + 1
	return c.shadow.WriteBlocks(buf, first, last)
}

// Destructive mode must match upstream semantics: full-block
// pattern written directly, no read-modify-write backup reads.
// Reads are classification reads only, far fewer than writes.
func TestDestructiveWriteOnly(t *testing.T) {
	dir := testTempDir(t)
	path := filepath.Join(dir, "image.img")
	const size = 256 << 20
	fillImage(t, path, size)

	base, err := openDevice(path, 9, "none")
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	cnt := &countingDevice{shadow: base}
	rng := rand.New(rand.NewSource(99))
	const salt = 0xdeadbeefcafe
	res, err := probeDeviceMode(cnt, salt, rng, nil, nil, true)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if res.RealSize != size {
		t.Fatalf("real size = %d, want %d", res.RealSize, size)
	}
	if cnt.writeBlk == 0 {
		t.Fatal("no blocks written")
	}
	// Classification reads only: upstream destructive read 4,816
	// blocks vs 4,192,321 written on the real device. Any
	// read-modify-write would make reads ~= writes.
	if cnt.readBlocks > cnt.writeBlk/10 {
		t.Fatalf("reads %d vs writes %d: destructive mode is doing backup reads",
			cnt.readBlocks, cnt.writeBlk)
	}
	// A probed block must hold the full-block pattern, not just
	// a patched header over original data.
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Last block is in the cache-probe range.
	last := after[len(after)-512:]
	want := make([]byte, 512)
	fillBlockPattern(want, uint64(size-512), salt)
	if !bytes.Equal(last, want) {
		t.Fatal("last block does not hold the full-block destructive pattern")
	}
	t.Logf("destructive: read %d blocks, wrote %d blocks", cnt.readBlocks, cnt.writeBlk)
}

func TestHeaderValidation(t *testing.T) {
	buf := make([]byte, 512)
	const salt = 0x1122334455667788
	fillHeader(buf, 12345<<9, salt)
	if st, _ := validateHeader(buf, 12345<<9, salt); st != bsGood {
		t.Errorf("good header classified %s", st)
	}
	if st, found := validateHeader(buf, 999<<9, salt); st != bsOverwritten || found != 12345<<9 {
		t.Errorf("overwritten header classified %s found=%d", st, found)
	}
	// Flip 3 bits in check value: changed.
	buf[8] ^= 0x07
	if st, _ := validateHeader(buf, 12345<<9, salt); st != bsChanged {
		t.Errorf("3-bit error classified %s, want Changed", st)
	}
	// Flip many bits: bad.
	buf[8] ^= 0xff
	buf[9] ^= 0xff
	if st, _ := validateHeader(buf, 12345<<9, salt); st != bsBad {
		t.Errorf("16-bit error classified %s, want Bad", st)
	}
	// Zero block: bad (unless salt makes check of 0 match, it does not).
	zero := make([]byte, 512)
	if st, _ := validateHeader(zero, 0, salt); st == bsGood {
		t.Error("zero block classified good")
	}
}

func TestMemoryEstimate62GB(t *testing.T) {
	// The nanopi-r5c KIOXIA TransMemory in question.
	est := estimateMemory(62474158080, 9)
	t.Logf("maxBlocks=%d headerMiB=%.2f totalMiB=%.2f",
		est.MaxBlocks, float64(est.HeaderBytes)/(1<<20),
		float64(est.TotalBytes)/(1<<20))
	// Upstream 9.0 probe_device_max_blocks for this device:
	// 2^30>>8 + 1 + 128*((27<<10)/10 + 64) = 4556289.
	if est.MaxBlocks != 4556289 {
		t.Errorf("maxBlocks = %d, want 4556289", est.MaxBlocks)
	}
	if est.TotalBytes > 100<<20 {
		t.Errorf("estimate %.1f MiB exceeds 100 MiB budget",
			float64(est.TotalBytes)/(1<<20))
	}
	// Much larger device: bound grows only logarithmically.
	big := estimateMemory(4<<40, 9)
	t.Logf("4TiB: maxBlocks=%d totalMiB=%.2f", big.MaxBlocks,
		float64(big.TotalBytes)/(1<<20))
	if big.TotalBytes > 100<<20 {
		t.Errorf("4TiB estimate %.1f MiB exceeds 100 MiB",
			float64(big.TotalBytes)/(1<<20))
	}
	fmt.Println()
}
