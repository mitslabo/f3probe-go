// Header-patch device and conservative (safe) wrapper.
//
// The probe algorithm writes "pattern blocks" whose only meaningful
// bytes are the 16-byte header (pattern.go). patchDevice turns
// every such write into a read-modify-write against the real
// device: read the current blocks, patch in the new headers, write
// the full blocks back with all other bytes untouched.
//
// safeDevice adds conservative mode on top: before a block's header
// is patched for the first time, its original 16 bytes are saved in
// a chunked in-memory arena. Restore reads each saved range back,
// puts the original headers in, and writes the full blocks back.
//
// Memory bound: unique written blocks are bounded by upstream's
// probe_max_written_blocks() (cache probe capped at 1GiB, plus a
// logarithmic sampling term). At 16 bytes per saved header that is
// ~64.5MiB for a 64GB-class device at 512B blocks and stays ~68MB
// even for much larger devices. The saved-block index is a sorted
// list of coalesced intervals (the cache-probe range is a handful
// of intervals; sampled blocks are few), never a whole-device
// bitmap or a per-block position slice.
//
// Crash safety tradeoff (same as upstream conservative mode): the
// backup lives only in RAM, so a crash or power loss mid-probe
// cannot restore the patched headers. SIGINT/SIGTERM are handled
// and attempt restore before exiting.
package main

import (
	"bytes"
	"fmt"
	"sort"
)

// ioChunkBytes bounds every transfer buffer (read-modify-write and
// restore) regardless of device size.
const ioChunkBytes = 1 << 20 // 1MiB

// ---------------------------------------------------------------------
// patchDevice: read-modify-write header patching
// ---------------------------------------------------------------------

type patchDevice struct {
	shadow  Device
	buf     []byte
	release func()
	// onFirstPatch, if set, is called with the current (original)
	// block contents of a chunk before its headers are patched;
	// safeDevice uses it to save original headers. It must not
	// retain the slice.
	onFirstPatch func(first uint64, current []byte) error
}

func newPatchDevice(shadow Device) *patchDevice {
	buf, release := alignedBuffer(ioChunkBytes)
	return &patchDevice{shadow: shadow, buf: buf, release: release}
}

func (p *patchDevice) SizeByte() uint64 { return p.shadow.SizeByte() }
func (p *patchDevice) BlockOrder() uint { return p.shadow.BlockOrder() }
func (p *patchDevice) Filename() string { return p.shadow.Filename() }
func (p *patchDevice) Reset() error     { return p.shadow.Reset() }
func (p *patchDevice) Sync() error      { return p.shadow.Sync() }
func (p *patchDevice) Close() error {
	p.release()
	return p.shadow.Close()
}
func (p *patchDevice) ReadBlocks(buf []byte, first, last uint64) error {
	return p.shadow.ReadBlocks(buf, first, last)
}

// WriteBlocks patches the 16-byte header of each block in
// [first,last] from the corresponding block of buf, preserving all
// other bytes as currently on the device.
func (p *patchDevice) WriteBlocks(buf []byte, first, last uint64) error {
	blockSize := uint64(1) << p.BlockOrder()
	blocksPerChunk := uint64(ioChunkBytes) / blockSize
	if blocksPerChunk == 0 {
		blocksPerChunk = 1
	}
	for pos := first; pos <= last; {
		n := blocksPerChunk
		if pos+n-1 > last {
			n = last - pos + 1
		}
		chunk := p.buf[:n*blockSize]
		if err := p.shadow.ReadBlocks(chunk, pos, pos+n-1); err != nil {
			return err
		}
		if p.onFirstPatch != nil {
			if err := p.onFirstPatch(pos, chunk); err != nil {
				return err
			}
		}
		src := buf[(pos-first)*blockSize:]
		for i := uint64(0); i < n; i++ {
			copy(chunk[i*blockSize:i*blockSize+headerSize],
				src[i*blockSize:i*blockSize+headerSize])
		}
		if err := p.shadow.WriteBlocks(chunk, pos, pos+n-1); err != nil {
			return err
		}
		pos += n
	}
	return nil
}

// ---------------------------------------------------------------------
// Header arena: chunked storage, 16 bytes per saved block
// ---------------------------------------------------------------------

const arenaChunkBytes = 4 << 20 // 4MiB, a multiple of headerSize

type headerArena struct {
	chunks [][]byte
	count  uint64 // headers stored
}

func (a *headerArena) appendHeader(h []byte) {
	off := a.count * headerSize
	ci := off / arenaChunkBytes
	if ci >= uint64(len(a.chunks)) {
		a.chunks = append(a.chunks, make([]byte, arenaChunkBytes))
	}
	copy(a.chunks[ci][off%arenaChunkBytes:], h)
	a.count++
}

// header returns the i-th saved header. Headers never straddle a
// chunk boundary because the chunk size is a multiple of 16.
func (a *headerArena) header(i uint64) []byte {
	off := i * headerSize
	return a.chunks[off/arenaChunkBytes][off%arenaChunkBytes:][:headerSize]
}

func (a *headerArena) bytesAllocated() uint64 {
	return uint64(len(a.chunks)) * arenaChunkBytes
}

// ---------------------------------------------------------------------
// Saved-block interval index
//
// Each interval is a contiguous run of saved blocks whose headers
// occupy a contiguous run of the arena starting at arenaStart
// (header for position p is at arenaStart + (p-first)). Intervals
// are sorted by first and never overlap. Adjacent intervals are
// merged only when their arena runs are also adjacent in the same
// order; the cache-probe phase adds ranges right-to-left, so its
// intervals typically stay separate (~22 of them) — still trivial.
// ---------------------------------------------------------------------

type savedInterval struct {
	first, last uint64
	arenaStart  uint64
}

type intervalIndex struct {
	ivs []savedInterval
}

// unsavedRanges returns the sub-ranges of [first,last] not yet saved.
func (ix *intervalIndex) unsavedRanges(first, last uint64) [][2]uint64 {
	var out [][2]uint64
	pos := first
	i := sort.Search(len(ix.ivs), func(i int) bool { return ix.ivs[i].last >= pos })
	for pos <= last {
		if i >= len(ix.ivs) || ix.ivs[i].first > last {
			out = append(out, [2]uint64{pos, last})
			break
		}
		iv := ix.ivs[i]
		if iv.first > pos {
			end := iv.first - 1
			if end > last {
				end = last
			}
			out = append(out, [2]uint64{pos, end})
			pos = end + 1
			continue
		}
		// pos is inside iv.
		if iv.last >= last {
			pos = last + 1
			break
		}
		pos = iv.last + 1
		i++
	}
	return out
}

func (ix *intervalIndex) contains(pos uint64) bool {
	i := sort.Search(len(ix.ivs), func(i int) bool { return ix.ivs[i].last >= pos })
	return i < len(ix.ivs) && ix.ivs[i].first <= pos
}

// add records [first,last] as saved with headers starting at
// arenaStart. The range must not overlap existing intervals.
func (ix *intervalIndex) add(first, last, arenaStart uint64) {
	i := sort.Search(len(ix.ivs), func(i int) bool { return ix.ivs[i].first > first })
	// Merge with previous if adjacent in both position and arena.
	if i > 0 {
		prev := &ix.ivs[i-1]
		if prev.last+1 == first &&
			prev.arenaStart+(prev.last-prev.first+1) == arenaStart {
			prev.last = last
			// Merge with next too if it now connects.
			if i < len(ix.ivs) {
				next := ix.ivs[i]
				if last+1 == next.first &&
					arenaStart+(last-first+1) == next.arenaStart {
					prev.last = next.last
					ix.ivs = append(ix.ivs[:i], ix.ivs[i+1:]...)
				}
			}
			return
		}
	}
	// Merge with next if adjacent in both.
	if i < len(ix.ivs) {
		next := &ix.ivs[i]
		if last+1 == next.first && arenaStart+(last-first+1) == next.arenaStart {
			next.first = first
			next.arenaStart = arenaStart
			return
		}
	}
	ix.ivs = append(ix.ivs, savedInterval{})
	copy(ix.ivs[i+1:], ix.ivs[i:])
	ix.ivs[i] = savedInterval{first: first, last: last, arenaStart: arenaStart}
}

func (ix *intervalIndex) savedBlocks() uint64 {
	var n uint64
	for _, iv := range ix.ivs {
		n += iv.last - iv.first + 1
	}
	return n
}

// ---------------------------------------------------------------------
// safeDevice: conservative mode
// ---------------------------------------------------------------------

type safeDevice struct {
	*patchDevice
	arena headerArena
	index intervalIndex
}

func newSafeDevice(shadow Device) *safeDevice {
	s := &safeDevice{patchDevice: newPatchDevice(shadow)}
	s.patchDevice.onFirstPatch = s.saveHeaders
	return s
}

// saveHeaders records the original 16-byte header of every
// not-yet-saved block in the chunk about to be patched. Blocks
// already saved (e.g. cache-overwhelm rewrites) are skipped, so
// their current contents — which contain our probe header — never
// overwrite the saved original.
func (s *safeDevice) saveHeaders(first uint64, current []byte) error {
	blockSize := uint64(1) << s.BlockOrder()
	n := uint64(len(current)) / blockSize
	last := first + n - 1
	for _, r := range s.index.unsavedRanges(first, last) {
		arenaStart := s.arena.count
		for pos := r[0]; pos <= r[1]; pos++ {
			off := (pos - first) * blockSize
			s.arena.appendHeader(current[off : off+headerSize])
		}
		s.index.add(r[0], r[1], arenaStart)
	}
	return nil
}

// Restore writes the saved original headers back, range by range in
// fixed-size chunks: read current blocks, put the saved 16 bytes
// back, write the full blocks. Only blocks at positions <=
// endAtBlock are restored (upstream recovers only up to the usable
// size so aliasing on fake drives cannot clobber low blocks; pass
// ^uint64(0) to restore everything). Failures are collected per
// block and reported without aborting the rest of the restore.
func (s *safeDevice) Restore(endAtBlock uint64) (restored uint64, failed []uint64, err error) {
	blockSize := uint64(1) << s.BlockOrder()
	blocksPerChunk := uint64(ioChunkBytes) / blockSize
	if blocksPerChunk == 0 {
		blocksPerChunk = 1
	}
	buf := s.patchDevice.buf
	for _, iv := range s.index.ivs {
		if iv.first > endAtBlock {
			continue
		}
		last := iv.last
		if last > endAtBlock {
			last = endAtBlock
		}
		for pos := iv.first; pos <= last; {
			n := blocksPerChunk
			if pos+n-1 > last {
				n = last - pos + 1
			}
			chunk := buf[:n*blockSize]
			if rerr := s.shadow.ReadBlocks(chunk, pos, pos+n-1); rerr != nil {
				// Never write a chunk we could not read:
				// the bytes beyond the 16-byte header are
				// not backed up, so writing anything
				// (e.g. zeros) would destroy them. Retry
				// per block; blocks that still cannot be
				// read are recorded as failed and left
				// untouched.
				for i := uint64(0); i < n; i++ {
					one := chunk[i*blockSize : (i+1)*blockSize]
					if err1 := s.shadow.ReadBlocks(one, pos+i, pos+i); err1 != nil {
						failed = append(failed, pos+i)
						continue
					}
					copy(one[:headerSize],
						s.arena.header(iv.arenaStart+(pos+i-iv.first)))
					if err1 := s.shadow.WriteBlocks(one, pos+i, pos+i); err1 != nil {
						failed = append(failed, pos+i)
					} else {
						restored++
					}
				}
				pos += n
				continue
			}
			for i := uint64(0); i < n; i++ {
				copy(chunk[i*blockSize:i*blockSize+headerSize],
					s.arena.header(iv.arenaStart+(pos+i-iv.first)))
			}
			if werr := s.shadow.WriteBlocks(chunk, pos, pos+n-1); werr != nil {
				// Retry per block, collecting failures.
				for i := uint64(0); i < n; i++ {
					one := chunk[i*blockSize : (i+1)*blockSize]
					if err1 := s.shadow.WriteBlocks(one, pos+i, pos+i); err1 != nil {
						failed = append(failed, pos+i)
					} else {
						restored++
					}
				}
			} else {
				restored += n
			}
			pos += n
		}
	}
	if serr := s.shadow.Sync(); serr != nil && err == nil {
		err = serr
	}
	if len(failed) > 0 {
		err = fmt.Errorf("restore failed for %d block(s)", len(failed))
	}
	return restored, failed, err
}

// VerifyRestored reads back a sample of restored ranges and checks
// the headers match the saved originals. Used by tests; the CLI
// relies on write errors plus this spot check being available.
func (s *safeDevice) VerifyRestored(endAtBlock uint64) error {
	blockSize := uint64(1) << s.BlockOrder()
	buf, release := alignedBuffer(int(blockSize))
	defer release()
	for _, iv := range s.index.ivs {
		if iv.first > endAtBlock {
			continue
		}
		last := iv.last
		if last > endAtBlock {
			last = endAtBlock
		}
		for _, pos := range []uint64{iv.first, last} {
			if err := s.shadow.ReadBlocks(buf, pos, pos); err != nil {
				return err
			}
			want := s.arena.header(iv.arenaStart + (pos - iv.first))
			if !bytes.Equal(buf[:headerSize], want) {
				return fmt.Errorf("block %d header not restored", pos)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// Memory bound / preflight estimate
// ---------------------------------------------------------------------

// probeMaxWrittenBlocks ports upstream 9.0
// probe_device_max_blocks(): the worst-case number of unique
// blocks the probe algorithm can write (and therefore the number
// of headers conservative mode may have to save).
func probeMaxWrittenBlocks(numBlocks uint64, blockOrder uint) uint64 {
	if numBlocks <= 1 || blockOrder == 0 {
		return numBlocks
	}
	// find_cache_size()
	maxBlocks := (uint64(1) << maxCacheSizeOrder) >> (blockOrder - 1)
	// find_wrap()
	maxBlocks++
	// bisect() + find_a_bad_block() (educated guess upstream).
	n := uint64(ceilingLog2(numBlocks))
	maxBlocks += 128 * ((n<<maxNBlockOrder)/maxNBlockOrder + nBlockSamples)
	if maxBlocks > numBlocks {
		maxBlocks = numBlocks
	}
	return maxBlocks
}

// memoryEstimate is the preflight worst-case RAM estimate printed
// before the device is touched.
type memoryEstimate struct {
	MaxBlocks   uint64 // worst-case unique written blocks
	HeaderBytes uint64 // MaxBlocks * 16, arena-rounded
	BufferBytes uint64 // fixed IO buffers
	IndexBytes  uint64 // interval index allowance
	RuntimeByte uint64 // Go runtime allowance
	TotalBytes  uint64
}

func estimateMemory(sizeByte uint64, blockOrder uint) memoryEstimate {
	numBlocks := sizeByte >> blockOrder
	maxBlocks := probeMaxWrittenBlocks(numBlocks, blockOrder)
	headerBytes := maxBlocks * headerSize
	// Arena is allocated in 4MiB chunks.
	headerBytes = (headerBytes + arenaChunkBytes - 1) / arenaChunkBytes * arenaChunkBytes
	est := memoryEstimate{
		MaxBlocks:   maxBlocks,
		HeaderBytes: headerBytes,
		BufferBytes: 4 << 20,  // patch buffer + probe buffers + slack
		IndexBytes:  1 << 20,  // intervals: thousands at most
		RuntimeByte: 16 << 20, // Go runtime, stacks, GC headroom
	}
	est.TotalBytes = est.HeaderBytes + est.BufferBytes + est.IndexBytes + est.RuntimeByte
	return est
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}
