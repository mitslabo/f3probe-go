// Probe algorithm: a Go port of upstream F3 9.0 src/libprobe.c
// (find_cache_size, find_wrap, bisect, find_a_bad_block), with the
// full-block pattern replaced by the 16-byte header from
// pattern.go in conservative mode.
//
// Why 9.0 and not current master: master replaced bisect +
// 64-sample find_a_bad_block with sampling_probe (8..1024 samples,
// ~2,224 random single-block writes on a good drive). On the
// KIOXIA TransMemory tested on nanopi-r5c each random O_DIRECT
// write takes ~1.67s, so master-style sampling alone would take
// ~62 minutes, while installed upstream f3probe 9.0 finishes the
// whole destructive probe in ~270s because a good drive needs
// only 64 sampling writes + 1 wrap-reference write. The IO path
// itself is identical in both versions and in this port:
// O_RDWR|O_DIRECT, 512B blocks, 1MiB sequential chunks; upstream
// additionally fsyncs + fadvise(DONTNEED) after every write call,
// this port batches syncs to phase boundaries (fewer flushes).
//
// F3 is GPLv3; see LICENSE and pattern.go for attribution.
package main

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"sort"
	"time"
)

const (
	minCacheSizeOrder = 20 // 1MiB, upstream MIN_CACHE_SIZE_BYTE
	maxCacheSizeOrder = 30 // 1GiB, upstream MAX_CACHE_SIZE_BYTE
	nBlockSamples     = 64 // upstream N_BLOCK_SAMPLES
	probabilisticN    = 64
	maxNBlockOrder    = 10 // upstream MAX_N_BLOCK_ORDER
)

var errInterrupted = errors.New("interrupted")

// errBadDrive mirrors upstream goto bad: results real size 0,
// wrap = ceiling_log2(announced), probe itself succeeds.
var errBadDrive = errors.New("bad drive")

type probeStats struct {
	SeqWriteBlocks  uint64
	SeqWriteTime    time.Duration
	SeqReadBlocks   uint64
	SeqReadTime     time.Duration
	RandWriteBlocks uint64
	RandWriteTime   time.Duration
	RandReadBlocks  uint64
	RandReadTime    time.Duration
}

type probeResults struct {
	RealSize    uint64 // usable size in bytes
	Announced   uint64
	Wrap        int
	CacheBlocks uint64
	NeedReset   bool
	BlockOrder  uint
	Stats       probeStats
	ProbeTime   time.Duration
}

func (r *probeResults) FakeType() fakeType {
	return devParamToType(r.RealSize, r.Announced, r.Wrap, r.BlockOrder)
}

type prober struct {
	dev       Device
	salt      uint64
	rng       *rand.Rand
	verbose   func(format string, args ...any)
	interrupt func() bool
	// fullPattern selects destructive semantics: write the
	// full-block pattern directly (write-only, no backup read),
	// like upstream --destructive. Conservative mode writes only
	// the 16-byte header and relies on patchDevice to preserve
	// the rest of each block.
	fullPattern bool

	cachePos    uint64
	cacheBlocks uint64
	needReset   bool
	stats       probeStats
	bisectStats bisectStats

	seqBuf  []byte // ioChunkBytes, for sequential writes/reads
	oneBuf  []byte // one block
	release func()
}

func newProber(dev Device, salt uint64, rng *rand.Rand,
	verbose func(string, ...any), interrupt func() bool) *prober {
	seqBuf, rel1 := alignedBuffer(ioChunkBytes)
	oneBuf, rel2 := alignedBuffer(int(1) << dev.BlockOrder())
	return &prober{
		dev: dev, salt: salt, rng: rng, verbose: verbose,
		interrupt: interrupt, seqBuf: seqBuf, oneBuf: oneBuf,
		release: func() { rel1(); rel2() },
	}
}

func (p *prober) logf(format string, args ...any) {
	if p.verbose != nil {
		p.verbose(format, args...)
	}
}

func (p *prober) checkInterrupt() error {
	if p.interrupt != nil && p.interrupt() {
		return errInterrupted
	}
	return nil
}

func (p *prober) blockSize() uint64 { return 1 << p.dev.BlockOrder() }

// fillWriteBuffer prepares one block of write buffer: full-block
// pattern in destructive mode, 16-byte header otherwise.
func (p *prober) fillWriteBuffer(buf []byte, pos uint64) {
	if p.fullPattern {
		fillBlockPattern(buf, pos<<p.dev.BlockOrder(), p.salt)
	} else {
		fillHeader(buf, pos<<p.dev.BlockOrder(), p.salt)
	}
}

// writeBlock writes the probe pattern for one block (upstream
// write_blocks(pos,pos)). In conservative mode the rest of the
// block is preserved by patchDevice; in destructive mode the
// full block is overwritten.
func (p *prober) writeBlock(pos uint64) error {
	if err := p.checkInterrupt(); err != nil {
		return err
	}
	p.fillWriteBuffer(p.oneBuf, pos)
	t := time.Now()
	err := p.dev.WriteBlocks(p.oneBuf, pos, pos)
	if err != nil {
		// Upstream retries once.
		err = p.dev.WriteBlocks(p.oneBuf, pos, pos)
	}
	p.stats.RandWriteTime += time.Since(t)
	p.stats.RandWriteBlocks++
	return err
}

// readBlock reads one block and classifies its header (upstream
// is_block_good / read_block).
func (p *prober) readBlock(pos uint64) (blockState, uint64, error) {
	if err := p.checkInterrupt(); err != nil {
		return bsUnknown, 0, err
	}
	t := time.Now()
	err := p.dev.ReadBlocks(p.oneBuf, pos, pos)
	if err != nil {
		err = p.dev.ReadBlocks(p.oneBuf, pos, pos)
	}
	p.stats.RandReadTime += time.Since(t)
	p.stats.RandReadBlocks++
	if err != nil {
		return bsUnknown, 0, err
	}
	state, found := validateHeader(p.oneBuf, pos<<p.dev.BlockOrder(), p.salt)
	return state, found, nil
}

func (p *prober) isBlockGood(pos uint64) (bool, error) {
	state, _, err := p.readBlock(pos)
	return state == bsGood, err
}

// writeRange writes the probe pattern to every block in
// [first,last] sequentially, in 1MiB chunks (upstream
// write_blocks / BIG_BLOCK_SIZE_BYTE). In conservative mode only
// the headers in the buffer are meaningful and patchDevice
// preserves the rest of each block; in destructive mode the
// full-block pattern is written directly.
func (p *prober) writeRange(first, last uint64) error {
	if first > last {
		return nil
	}
	blockSize := p.blockSize()
	blocksPerChunk := uint64(ioChunkBytes) / blockSize
	if blocksPerChunk == 0 {
		blocksPerChunk = 1
	}
	for pos := first; pos <= last; {
		if err := p.checkInterrupt(); err != nil {
			return err
		}
		n := blocksPerChunk
		if pos+n-1 > last {
			n = last - pos + 1
		}
		chunk := p.seqBuf[:n*blockSize]
		for i := uint64(0); i < n; i++ {
			p.fillWriteBuffer(chunk[i*blockSize:(i+1)*blockSize], pos+i)
		}
		t := time.Now()
		err := p.dev.WriteBlocks(chunk, pos, pos+n-1)
		if err != nil {
			err = p.dev.WriteBlocks(chunk, pos, pos+n-1)
		}
		p.stats.SeqWriteTime += time.Since(t)
		p.stats.SeqWriteBlocks += n
		if err != nil {
			return err
		}
		pos += n
	}
	// Flush before any read-back / probabilistic test. Upstream
	// fsyncs after every write call; batching to phase
	// boundaries preserves detection semantics with far fewer
	// flushes (O_DIRECT already bypasses the host page cache).
	return p.dev.Sync()
}

// highLevelReset ports upstream high_level_reset: overwhelm the
// controller cache by rewriting the cache range, then reset the
// device if the probe determined a reset is needed.
func (p *prober) highLevelReset() error {
	if p.cacheBlocks > 0 {
		if err := p.writeRange(p.cachePos, p.cachePos+p.cacheBlocks-1); err != nil {
			return err
		}
	}
	if p.needReset {
		if err := p.dev.Reset(); err != nil {
			return p.dev.Reset()
		}
	}
	return nil
}

// sampleRange returns n unique random positions in [first,last]
// (upstream fill_samples); if the range is no larger than n, all
// positions linearly (isLinear, except a single block counts as
// random like upstream).
func (p *prober) sampleRange(first, last, n uint64, sorted bool) ([]uint64, bool) {
	gap := last - first + 1
	if gap <= n {
		pos := make([]uint64, 0, gap)
		for i := first; i <= last; i++ {
			pos = append(pos, i)
		}
		return pos, gap > 1
	}
	seen := make(map[uint64]bool, n)
	pos := make([]uint64, 0, n)
	for uint64(len(pos)) < n {
		cand := first + uint64(p.rng.Int63n(int64(gap)))
		if !seen[cand] {
			seen[cand] = true
			pos = append(pos, cand)
		}
	}
	if sorted {
		sort.Slice(pos, func(i, j int) bool { return pos[i] < pos[j] })
	}
	return pos, false
}

// probabilisticTest samples 64 blocks in [first,last] and reports
// whether any is not good (upstream probabilistic_test). With
// Pr(good) <= 95% and 64 samples, Pr(find a bad) >= 96.2%.
// Positions are sorted for read locality (upstream 9.0 reads them
// unsorted; the semantics — any bad means found — are unchanged).
func (p *prober) probabilisticTest(first, last uint64) (bool, error) {
	if first > last {
		return false, nil
	}
	positions, _ := p.sampleRange(first, last, probabilisticN, true)
	for _, pos := range positions {
		good, err := p.isBlockGood(pos)
		if err != nil {
			return false, err
		}
		if !good {
			return true, nil
		}
	}
	return false, nil
}

// countGoodBlocks ports upstream count_good_blocks: sequential
// read of [first,last] in 1MiB chunks, counting blocks whose
// header validates for their own offset.
func (p *prober) countGoodBlocks(first, last uint64) (uint64, error) {
	blockSize := p.blockSize()
	blocksPerChunk := uint64(ioChunkBytes) / blockSize
	if blocksPerChunk == 0 {
		blocksPerChunk = 1
	}
	var count uint64
	for pos := first; pos <= last; {
		if err := p.checkInterrupt(); err != nil {
			return 0, err
		}
		n := blocksPerChunk
		if pos+n-1 > last {
			n = last - pos + 1
		}
		chunk := p.seqBuf[:n*blockSize]
		t := time.Now()
		err := p.dev.ReadBlocks(chunk, pos, pos+n-1)
		if err != nil {
			err = p.dev.ReadBlocks(chunk, pos, pos+n-1)
		}
		p.stats.SeqReadTime += time.Since(t)
		p.stats.SeqReadBlocks += n
		if err != nil {
			return 0, err
		}
		for i := uint64(0); i < n; i++ {
			blk := chunk[i*blockSize : (i+1)*blockSize]
			state, _ := validateHeader(blk, (pos+i)<<p.dev.BlockOrder(), p.salt)
			if state == bsGood {
				count++
			}
		}
		pos += n
	}
	return count, nil
}

// assessResetEffect ports upstream assess_reset_effect: count
// good blocks in the just-written range before and after a device
// reset to determine cache size and whether resets are needed.
// done=true means the cache question is settled (bad drive path).
func (p *prober) assessResetEffect(first, last uint64) (done bool, err error) {
	writeTarget := last + 1 - first
	b4, err := p.countGoodBlocks(first, last)
	if err != nil {
		return false, err
	}
	if b4 == 0 {
		// The drive has no cache whatsoever.
		p.cacheBlocks = 0
		p.needReset = false
		return true, nil
	}
	if err := p.dev.Reset(); err != nil {
		if err := p.dev.Reset(); err != nil {
			return false, err
		}
	}
	after, err := p.countGoodBlocks(first, last)
	if err != nil {
		return false, err
	}
	if b4 < writeTarget || after < writeTarget {
		p.needReset = after < b4
		if p.needReset {
			p.cacheBlocks = after
		} else {
			p.cacheBlocks = writeTarget
		}
		return true, nil
	}
	return false, nil
}

// findCacheSize ports upstream 9.0 find_cache_size: basis writes
// 1MiB at the end and assesses the reset effect; the inductive
// step doubles the written range leftwards (to 1GiB) with a
// probabilistic test after each write. goodDrive=true means the
// full range tested clean (no cache effect).
func (p *prober) findCacheSize(leftPos uint64, right *uint64) (goodDrive bool, err error) {
	blockOrder := p.dev.BlockOrder()
	writeTarget := uint64(1<<minCacheSizeOrder) >> blockOrder
	finalWriteTarget := uint64(1<<maxCacheSizeOrder) >> blockOrder
	endPos := *right - 1
	var firstPos uint64
	if *right > leftPos+writeTarget {
		firstPos = *right - writeTarget
	} else if *right > leftPos+1 {
		firstPos = leftPos + 1
	} else {
		*right = endPos + 1
		p.cacheBlocks = 0
		p.needReset = false
		return true, nil
	}
	p.logf("### Testing cache size: blocks [%d, %d]", firstPos, endPos)
	if err := p.writeRange(firstPos, endPos); err != nil {
		return false, err
	}
	done, err := p.assessResetEffect(firstPos, endPos)
	if err != nil {
		return false, err
	}
	if done {
		*right = firstPos
		return false, nil
	}
	for writeTarget < finalWriteTarget {
		writeTarget <<= 1
		lastPos := firstPos - 1
		if firstPos > leftPos+writeTarget {
			firstPos -= writeTarget
		} else if firstPos > leftPos+1 {
			firstPos = leftPos + 1
		} else {
			break
		}
		p.logf("### Testing cache size: blocks [%d, %d]", firstPos, endPos)
		if err := p.writeRange(firstPos, lastPos); err != nil {
			return false, err
		}
		bad, err := p.probabilisticTest(firstPos, endPos)
		if err != nil {
			return false, err
		}
		if bad {
			done, err := p.assessResetEffect(firstPos, endPos)
			if err != nil {
				return false, err
			}
			if !done {
				return false, fmt.Errorf("assess_reset_effect: expected done after bad probabilistic test")
			}
			*right = firstPos
			return false, nil
		}
	}
	*right = endPos + 1
	p.cacheBlocks = 0
	p.needReset = false
	return true, nil
}

// findWrap ports upstream 9.0 find_wrap: write a reference block
// at leftPos+1, reset/overwhelm, verify it reads back good, then
// read positions highBit+leftPos+1 for doubling highBit; a header
// validating for the reference offset means addresses wrap.
func (p *prober) findWrap(leftPos uint64, right *uint64) error {
	pos := leftPos + 1
	if pos >= *right {
		return nil
	}
	if err := p.writeBlock(pos); err != nil {
		return err
	}
	if err := p.dev.Sync(); err != nil {
		return err
	}
	if err := p.highLevelReset(); err != nil {
		return err
	}
	good, err := p.isBlockGood(pos)
	if err != nil {
		return err
	}
	if !good {
		return fmt.Errorf("%w: reference block %d is not good", errBadDrive, pos)
	}
	offset := pos << p.dev.BlockOrder()
	highBit := clp2(pos)
	if highBit <= pos {
		highBit <<= 1
	}
	pos += highBit
	for pos < *right {
		if err := p.checkInterrupt(); err != nil {
			return err
		}
		t := time.Now()
		err := p.dev.ReadBlocks(p.oneBuf, pos, pos)
		if err != nil {
			err = p.dev.ReadBlocks(p.oneBuf, pos, pos)
		}
		p.stats.RandReadTime += time.Since(t)
		p.stats.RandReadBlocks++
		if err != nil {
			return err
		}
		state, found := validateHeader(p.oneBuf, offset, p.salt)
		if state == bsGood && found == offset {
			*right = highBit
			p.logf("INFO: Block %d overwrites reference block %d", pos, leftPos+1)
			return nil
		}
		highBit <<= 1
		pos = highBit + leftPos + 1
	}
	return nil
}

// ---------------------------------------------------------------------
// bisect (upstream 9.0)
// ---------------------------------------------------------------------

type bisectStats struct {
	writeCount  int
	resetCount  int
	writeTimeUs uint64
	resetTimeUs uint64
}

// estimateNBisectBlocks ports upstream estimate_n_bisect_blocks.
func (s *bisectStats) estimateNBisectBlocks() uint64 {
	if s.writeCount < 10 || s.resetCount < 1 {
		return (1 << 4) - 1
	}
	tW := float64(s.writeTimeUs) / float64(s.writeCount)
	tR := float64(s.resetTimeUs) / float64(s.resetCount)
	t2W := 2 * tW
	if t2W == 0 {
		t2W = 1
	}
	nOrder := ilog2(uint64(math.Round(tR/t2W + 3)))
	if nOrder > maxNBlockOrder {
		nOrder = maxNBlockOrder
	}
	if nOrder < 0 {
		nOrder = 0
	}
	return (1 << uint(nOrder)) - 1
}

// writeBisectBlocks ports upstream write_bisect_blocks: write
// nBlocks test blocks evenly spaced in (leftPos,rightPos).
func (p *prober) writeBisectBlocks(leftPos, rightPos, nBlocks uint64) (a, b, maxIdx uint64, err error) {
	b = leftPos + 1
	a = uint64(math.Round(float64(rightPos-b-1) / float64(nBlocks+1)))
	if a == 0 {
		a = 1
	}
	maxIdx = (rightPos - b - 1) / a
	if maxIdx >= nBlocks {
		b += a
		maxIdx = nBlocks - 1
	}
	lastPos := a*maxIdx + b
	for pos := b; pos <= lastPos; pos += a {
		if err := p.writeBlock(pos); err != nil {
			return a, b, maxIdx, err
		}
	}
	return a, b, maxIdx, nil
}

// probeBisectBlocks ports upstream probe_bisect_blocks.
func (p *prober) probeBisectBlocks(leftPos, rightPos *uint64, a, b, maxIdx uint64) error {
	leftIdx := int64(0)
	rightIdx := int64(maxIdx)
	for leftIdx <= rightIdx {
		idx := (leftIdx + rightIdx) / 2
		pos := a*uint64(idx) + b
		good, err := p.isBlockGood(pos)
		if err != nil {
			return err
		}
		if good {
			leftIdx = idx + 1
			*leftPos = pos
		} else {
			rightIdx = idx - 1
			*rightPos = pos
		}
	}
	return nil
}

// bisect ports upstream bisect: assumes leftPos good, *rightPos
// bad; narrows the gap to 1.
func (p *prober) bisect(leftPos uint64, rightPos *uint64) error {
	gap := *rightPos - leftPos
	for gap >= 2 {
		nBlocks := p.bisectStats.estimateNBisectBlocks()
		t := time.Now()
		a, b, maxIdx, err := p.writeBisectBlocks(leftPos, *rightPos, nBlocks)
		if err != nil {
			return err
		}
		p.bisectStats.writeCount += int(maxIdx + 1)
		p.bisectStats.writeTimeUs += uint64(time.Since(t).Microseconds())
		if err := p.dev.Sync(); err != nil {
			return err
		}
		t = time.Now()
		if err := p.highLevelReset(); err != nil {
			return err
		}
		p.bisectStats.resetCount++
		p.bisectStats.resetTimeUs += uint64(time.Since(t).Microseconds())
		if err := p.probeBisectBlocks(&leftPos, rightPos, a, b, maxIdx); err != nil {
			return err
		}
		gap = *rightPos - leftPos
	}
	return nil
}

// findABadBlock ports upstream 9.0 find_a_bad_block: write 64
// sampled blocks in (left,right), reset/overwhelm, read back; if
// any is bad, move right to the leftmost bad sample.
func (p *prober) findABadBlock(leftPos uint64, right *uint64) (bool, error) {
	if *right <= leftPos+1 {
		return false, nil
	}
	positions, linear := p.sampleRange(leftPos+1, *right-1, nBlockSamples, true)
	if len(positions) == 0 {
		return false, nil
	}
	if linear {
		if err := p.writeRange(leftPos+1, *right-1); err != nil {
			return false, err
		}
	} else {
		for _, pos := range positions {
			if err := p.writeBlock(pos); err != nil {
				return false, err
			}
		}
		if err := p.dev.Sync(); err != nil {
			return false, err
		}
	}
	if err := p.highLevelReset(); err != nil {
		return false, err
	}
	for _, pos := range positions {
		good, err := p.isBlockGood(pos)
		if err != nil {
			return false, err
		}
		if !good {
			*right = pos
			return true, nil
		}
	}
	return false, nil
}

// probeDevice ports upstream 9.0 probe_device (conservative
// header mode; dev is expected to be a safeDevice).
func probeDevice(dev Device, salt uint64, rng *rand.Rand,
	verbose func(string, ...any), interrupt func() bool) (*probeResults, error) {
	return probeDeviceMode(dev, salt, rng, verbose, interrupt, false)
}

// probeDeviceMode is probeDevice with destructive selecting
// upstream --destructive semantics: full-block pattern written
// directly, no backup, no restore (dev is the raw/perf device).
func probeDeviceMode(dev Device, salt uint64, rng *rand.Rand,
	verbose func(string, ...any), interrupt func() bool,
	destructive bool) (*probeResults, error) {
	p := newProber(dev, salt, rng, verbose, interrupt)
	p.fullPattern = destructive
	defer p.release()
	start := time.Now()

	announced := dev.SizeByte()
	blockOrder := dev.BlockOrder()
	numBlocks := announced >> blockOrder
	if numBlocks < 4 {
		return nil, fmt.Errorf("device too small: %d blocks", numBlocks)
	}
	// Avoid the partition-table area (first 1MiB).
	leftPos := (uint64(1) << (20 - blockOrder)) - 1
	if blockOrder >= 20 {
		leftPos = 0
	}
	rightPos := numBlocks
	midDrivePos := clp2(numBlocks / 2)
	if midDrivePos == 0 {
		midDrivePos = 1
	}

	res := &probeResults{Announced: announced, BlockOrder: blockOrder}
	finish := func() *probeResults {
		res.CacheBlocks = p.cacheBlocks
		res.NeedReset = p.needReset
		res.Stats = p.stats
		res.ProbeTime = time.Since(start)
		return res
	}
	badDrive := func() (*probeResults, error) {
		res.RealSize = 0
		res.Wrap = ceilingLog2(announced)
		return finish(), nil
	}

	goodDrive, err := p.findCacheSize(midDrivePos-1, &rightPos)
	if err != nil {
		if errors.Is(err, errBadDrive) {
			return badDrive()
		}
		return nil, err
	}
	p.cachePos = rightPos

	if err := p.findWrap(leftPos, &rightPos); err != nil {
		if errors.Is(err, errBadDrive) {
			return badDrive()
		}
		return nil, err
	}
	res.Wrap = ceilingLog2(rightPos << blockOrder)

	if !goodDrive {
		if midDrivePos < rightPos {
			rightPos = midDrivePos
		}
		if err := p.bisect(leftPos, &rightPos); err != nil {
			return nil, err
		}
	}
	for {
		found, err := p.findABadBlock(leftPos, &rightPos)
		if err != nil {
			return nil, err
		}
		if !found {
			break
		}
		if err := p.bisect(leftPos, &rightPos); err != nil {
			return nil, err
		}
	}

	if rightPos == leftPos+1 {
		// Bad drive (upstream keeps the wrap computed above).
		rightPos = 0
	}
	res.RealSize = rightPos << blockOrder
	return finish(), nil
}
