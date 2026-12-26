// f3probe-go: a low-memory Go reimplementation of f3probe.
//
// This file is a derivative port of parts of F3 (Fight Flash Fraud)
// by Michel Machado / Digirati Internet LTDA, specifically the block
// pattern fill/validate logic and size formatting in src/libutils.c
// and the fake-type classification in src/libdevs.c.
// F3 is licensed under the GNU General Public License v3; see LICENSE.
package main

import (
	"encoding/binary"
	"fmt"
	"math/bits"
)

const (
	sectorOrder   = 9
	kilobyteOrder = 10
	megabyteOrder = 20
	gigabyteOrder = 30
	terabyteOrder = 40

	sectorSize   = 1 << sectorOrder
	megabyteSize = 1 << megabyteOrder
	gigabyteSize = 1 << gigabyteOrder
)

// ilog2 returns floor(log2(x)) for x > 0, like upstream ilog2().
func ilog2(x uint64) int {
	return bits.Len64(x) - 1
}

// clp2 returns the least power of two >= x, like upstream clp2().
// clp2(0) is 0 in upstream's implementation (x-1 wraps, then +1 wraps
// back to 0); preserve that behaviour for the call sites that rely on
// it only through ceilingLog2 of positive values.
func clp2(x uint64) uint64 {
	if x == 0 {
		return 0
	}
	return 1 << bits.Len64(x-1)
}

func ceilingLog2(x uint64) int {
	return ilog2(clp2(x))
}

func adjustUnit(bytes float64) (float64, string) {
	units := []string{"Bytes", "KB", "MB", "GB", "TB", "PB", "EB"}
	i := 0
	final := bytes
	for i < len(units)-1 && final >= 1024 {
		final /= 1024
		i++
	}
	if i == 0 && final == 1.0 {
		return final, "Byte"
	}
	return final, units[i]
}

// formatSize mirrors upstream report_probed_size().
func formatSize(prefix string, bytes uint64, blockOrder uint) string {
	f, unit := adjustUnit(float64(bytes))
	blocks := bytes >> blockOrder
	s := ""
	if blocks != 1 {
		s = "s"
	}
	return fmt.Sprintf("%s %.2f %s (%d block%s)", prefix, f, unit, blocks, s)
}

// formatOrder mirrors upstream report_probed_order().
func formatOrder(prefix string, order int) string {
	f, unit := adjustUnit(float64(uint64(1) << uint(order)))
	s := ""
	if order != 0 {
		s = "s"
	}
	return fmt.Sprintf("%s %.2f %s (2^%d Byte%s)", prefix, f, unit, order, s)
}

// formatCache mirrors upstream report_probed_cache(), with an added
// need-reset field as printed by f3probe 9.0 (the version measured on
// nanopi-r5c). Current upstream (10.0) dropped the field and never
// resets during probing; see README for how needReset is derived here.
func formatCache(prefix string, cacheBlocks uint64, blockOrder uint, needReset string) string {
	f, unit := adjustUnit(float64(cacheBlocks << blockOrder))
	s := ""
	if cacheBlocks != 1 {
		s = "s"
	}
	return fmt.Sprintf("%s %.2f %s (%d block%s), need-reset=%s",
		prefix, f, unit, cacheBlocks, s, needReset)
}

// nsecToStr is a port of upstream nsec_to_str().
func nsecToStr(nsec uint64) string {
	const (
		usec = 1000
		msec = 1000 * usec
		sec  = 1000 * msec
		min  = 60 * sec
		hour = 60 * min
		day  = 24 * hour
		week = 7 * day
	)
	out := ""
	hasPrv := false
	hasW := nsec >= week
	if hasW {
		q := nsec / week
		nsec %= week
		s := ""
		if q != 1 {
			s = "s"
		}
		out += fmt.Sprintf("%d week%s", q, s)
		hasPrv = true
	}
	hasD := nsec >= day
	if hasD {
		q := nsec / day
		nsec %= day
		sep := ""
		if hasPrv {
			sep = " "
		}
		s := ""
		if q != 1 {
			s = "s"
		}
		out += fmt.Sprintf("%s%d day%s", sep, q, s)
		hasPrv = true
	}
	hasH := nsec >= hour
	if hasH {
		q := nsec / hour
		nsec %= hour
		sep := ""
		if hasPrv {
			sep = " "
		}
		out += fmt.Sprintf("%s%d:", sep, q)
		hasPrv = true
	}
	hasM := hasH || nsec >= min
	if hasM {
		q := nsec / min
		nsec %= min
		if hasH {
			out += fmt.Sprintf("%02d", q)
		} else {
			sep := ""
			if hasPrv {
				sep = " "
			}
			out += fmt.Sprintf("%s%d'", sep, q)
		}
		hasPrv = true
	}
	hasS := nsec >= sec
	if hasS {
		q := nsec / sec
		nsec %= sec
		switch {
		case hasH:
			out += fmt.Sprintf(":%02d", q)
		case hasM:
			out += fmt.Sprintf("%02d\"", q)
		case hasPrv:
			out += fmt.Sprintf(" %ds", q)
		default:
			out += fmt.Sprintf("%d.%02ds", q, nsec/(10*msec))
		}
		hasPrv = true
	}
	if hasPrv {
		return out
	}
	switch {
	case nsec >= msec:
		return fmt.Sprintf("%d.%dms", nsec/msec, (nsec%msec)/(100*usec))
	case nsec >= usec:
		return fmt.Sprintf("%d.%dus", nsec/usec, (nsec%usec)/100)
	default:
		return fmt.Sprintf("%dns", nsec)
	}
}

func reportSpeed(prefix string, blocks, timeNs uint64, blockOrder uint) string {
	if timeNs == 0 {
		return fmt.Sprintf("%s -- (no time measured)", prefix)
	}
	speed := float64(blocks<<blockOrder) * 1e9 / float64(timeNs)
	f, unit := adjustUnit(speed)
	// adjustUnit returns e.g. "MB"; upstream prints "MB/s" style via
	// report_io_speed(). Keep it simple and explicit.
	return fmt.Sprintf("%s %.2f %s/s", prefix, f, unit)
}

// Probe header: this is the central adaptation from upstream.
//
// Upstream fills the whole block with a salted pattern derived from
// its offset, and conservative mode therefore has to back up whole
// blocks in RAM (the ~2GiB preallocation that made f3probe swap on
// nanopi-r5c). Here only the first 16 bytes of each probed block are
// patched: a uint64 little-endian block offset plus a uint64 salted
// check value. The remaining bytes of the block are read, left
// untouched, and written back, so conservative mode only has to
// remember the original 16 bytes per probed block.
//
// Fake-flash mapping is block-granular (limbo / wraparound / chain
// controllers alias or discard whole blocks), so a 16-byte header
// still detects it exactly where a full-block pattern would, and
// full blocks are still transferred, preserving cache-overwhelm
// behaviour. The tradeoff is bit-level damage detection: upstream
// validates every 64-bit word of the block, we validate only the
// header (with the same 7-bit error tolerance on the check value).

const headerSize = 16

// splitmix64 finalizer, used as the salted check function.
func splitmix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func headerCheck(offset, salt uint64) uint64 {
	return splitmix64(offset ^ salt)
}

// fillHeader writes the 16-byte probe header for the block at the
// given byte offset into buf[:16]. No fixed magic is used: a drive
// that tries to fake the header would have to guess the salt.
func fillHeader(buf []byte, offset, salt uint64) {
	// DO NOT add salt to the offset field: drives know the offset,
	// so applying salt to it would leak the salt (upstream's
	// reasoning for its first pattern word, kept deliberately).
	binary.LittleEndian.PutUint64(buf[0:8], offset)
	binary.LittleEndian.PutUint64(buf[8:16], headerCheck(offset, salt))
}

// fillBlockPattern fills a whole block with the probe pattern for
// destructive mode: the 16-byte header followed by salted check
// words derived from the offset, like upstream's full-block
// pattern. Destructive mode writes this directly, with no
// read-modify-write and no backup.
func fillBlockPattern(buf []byte, offset, salt uint64) {
	fillHeader(buf, offset, salt)
	for i := headerSize; i+8 <= len(buf); i += 8 {
		binary.LittleEndian.PutUint64(buf[i:i+8],
			splitmix64(offset^salt^uint64(i)))
	}
}

type blockState int

const (
	bsUnknown blockState = iota
	bsGood
	bsBad
	bsChanged
	bsOverwritten
)

func (bs blockState) String() string {
	switch bs {
	case bsGood:
		return "Good"
	case bsBad:
		return "Bad"
	case bsChanged:
		return "Changed"
	case bsOverwritten:
		return "Overwritten"
	default:
		return "Unknown"
	}
}

// validateHeader classifies a block from its 16-byte header,
// mirroring upstream validate_buffer_with_block():
//   - offset matches, check exact            -> good
//   - offset matches, check within 7 bits    -> changed
//   - offset differs, check valid for the
//     found offset (exact or within 7 bits)  -> overwritten
//   - otherwise                              -> bad
func validateHeader(buf []byte, expectedOffset, salt uint64) (blockState, uint64) {
	foundOffset := binary.LittleEndian.Uint64(buf[0:8])
	foundCheck := binary.LittleEndian.Uint64(buf[8:16])
	bitErrors := bits.OnesCount64(foundCheck ^ headerCheck(foundOffset, salt))
	const bitErrorTolerance = 7
	if expectedOffset == foundOffset {
		switch {
		case bitErrors == 0:
			return bsGood, foundOffset
		case bitErrors <= bitErrorTolerance:
			return bsChanged, foundOffset
		default:
			return bsBad, foundOffset
		}
	}
	if bitErrors <= bitErrorTolerance {
		return bsOverwritten, foundOffset
	}
	return bsBad, foundOffset
}

// Fake-type classification: port of dev_param_valid/dev_param_to_type
// and fake_type_to_name from libdevs.c.

type fakeType int

const (
	fkGood fakeType = iota
	fkBad
	fkLimbo
	fkWraparound
	fkChain
)

func (t fakeType) String() string {
	switch t {
	case fkGood:
		return "good"
	case fkBad:
		return "bad"
	case fkLimbo:
		return "limbo"
	case fkWraparound:
		return "wraparound"
	case fkChain:
		return "chain"
	default:
		return "unknown"
	}
}

func devParamValid(realSize, announcedSize uint64, wrap int, blockOrder uint) bool {
	if realSize > announcedSize || wrap < 0 || wrap >= 64 ||
		blockOrder < sectorOrder || blockOrder > megabyteOrder {
		return false
	}
	blockSize := uint64(1) << blockOrder
	if realSize&(blockSize-1) != 0 || announcedSize&(blockSize-1) != 0 {
		return false
	}
	if realSize == announcedSize {
		return announcedSize <= uint64(1)<<uint(wrap)
	}
	return true
}

func devParamToType(realSize, announcedSize uint64, wrap int, blockOrder uint) fakeType {
	if realSize == announcedSize {
		return fkGood
	}
	if realSize == 0 {
		return fkBad
	}
	twoWrap := uint64(1) << uint(wrap)
	if twoWrap <= realSize {
		return fkWraparound
	}
	if twoWrap < announcedSize {
		return fkChain
	}
	return fkLimbo
}
