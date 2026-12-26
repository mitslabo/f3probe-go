// Device layer: a Go port of the device model in upstream
// src/libdevs.c (block device, file-backed fake device, perf
// wrapper), with the safe/conservative wrapper replaced by the
// header-only in-memory version in safe.go.
//
// F3 is GPLv3; see LICENSE and pattern.go for attribution.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Device is the abstract block device the probe algorithm runs on,
// mirroring upstream struct device. Positions are block numbers;
// buffers passed to ReadBlocks/WriteBlocks must hold exactly
// (last-first+1) blocks.
type Device interface {
	SizeByte() uint64
	BlockOrder() uint
	Filename() string
	ReadBlocks(buf []byte, first, last uint64) error
	WriteBlocks(buf []byte, first, last uint64) error
	Reset() error
	Sync() error
	Close() error
}

func blockSizeOf(dev Device) uint64 { return 1 << dev.BlockOrder() }

// alignedBuffer allocates a page-aligned buffer (via mmap) so it can
// be used with O_DIRECT on block devices. The returned release
// function must be called when done. Falls back to a plain heap
// allocation if mmap fails (fine for regular files).
func alignedBuffer(size int) ([]byte, func()) {
	if size <= 0 {
		size = 4096
	}
	buf, err := syscall.Mmap(-1, 0, size,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		b := make([]byte, size)
		return b, func() {}
	}
	return buf, func() { _ = syscall.Munmap(buf) }
}

// ---------------------------------------------------------------------
// Regular file / block device
// ---------------------------------------------------------------------

type fileDevice struct {
	name       string
	f          *os.File
	sizeByte   uint64
	blockOrder uint
	isBlock    bool
	resetType  string
}

func (d *fileDevice) SizeByte() uint64 { return d.sizeByte }
func (d *fileDevice) BlockOrder() uint { return d.blockOrder }
func (d *fileDevice) Filename() string { return d.name }
func (d *fileDevice) Close() error     { return d.f.Close() }
func (d *fileDevice) rangeBytes(first, last uint64) (off int64, length int) {
	return int64(first << d.blockOrder), int((last - first + 1) << d.blockOrder)
}

func (d *fileDevice) ReadBlocks(buf []byte, first, last uint64) error {
	off, length := d.rangeBytes(first, last)
	if len(buf) < length {
		return fmt.Errorf("read buffer too small: %d < %d", len(buf), length)
	}
	_, err := d.f.ReadAt(buf[:length], off)
	return err
}

func (d *fileDevice) WriteBlocks(buf []byte, first, last uint64) error {
	off, length := d.rangeBytes(first, last)
	if len(buf) < length {
		return fmt.Errorf("write buffer too small: %d < %d", len(buf), length)
	}
	if _, err := d.f.WriteAt(buf[:length], off); err != nil {
		return err
	}
	return nil
}

// Sync flushes written data to the device. Upstream fsyncs after
// every write call; on the KIOXIA TransMemory tested on nanopi-r5c
// each fsync of a random 512B write took ~1.4s, making sampling
// take tens of minutes. We therefore batch: the probe syncs at
// phase boundaries, always before any read-back or cache-overwhelm
// that could be masked by the controller cache, preserving the
// detection semantics with far fewer flushes. O_DIRECT already
// bypasses the host page cache.
func (d *fileDevice) Sync() error { return d.f.Sync() }

// Reset is best-effort. Current upstream probe_device() never calls
// reset (reset count is asserted to be 0 and the CLI creates the
// block device with RT_NONE), so this exists for parity/future use
// and is not exercised by the probe algorithm. For --reset-type=usb
// it issues USBDEVFS_RESET to the USB device backing the block
// device, like upstream bdev_usb_reset(); the device node may be
// renamed by the kernel afterwards, which this implementation does
// not track (documented limitation).
func (d *fileDevice) Reset() error {
	if d.resetType != "usb" || !d.isBlock {
		return nil
	}
	usbPath, err := usbDevNodeForBlock(d.f)
	if err != nil {
		return err
	}
	uf, err := os.OpenFile(usbPath, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer uf.Close()
	const usbdevfsReset = 0x5514 // _IO('U', 20)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uf.Fd(),
		uintptr(usbdevfsReset), 0)
	if errno != 0 {
		return errno
	}
	return nil
}

// usbDevNodeForBlock walks sysfs from the block device up to the
// USB device ancestor and returns its /dev/bus/usb/BBB/DDD node.
func usbDevNodeForBlock(f *os.File) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	rdev := st.Sys().(*syscall.Stat_t).Rdev
	major := (rdev >> 8) & 0xfff
	minor := (rdev & 0xff) | ((rdev >> 12) & 0xfff00)
	link := fmt.Sprintf("/sys/dev/block/%d:%d", major, minor)
	real, err := filepath.EvalSymlinks(link)
	if err != nil {
		return "", err
	}
	for dir := real; dir != "/" && dir != "."; dir = filepath.Dir(dir) {
		busnum, err1 := os.ReadFile(filepath.Join(dir, "busnum"))
		devnum, err2 := os.ReadFile(filepath.Join(dir, "devnum"))
		if err1 == nil && err2 == nil {
			b, _ := strconv.Atoi(strings.TrimSpace(string(busnum)))
			dn, _ := strconv.Atoi(strings.TrimSpace(string(devnum)))
			if b > 0 && dn > 0 {
				return fmt.Sprintf("/dev/bus/usb/%03d/%03d", b, dn), nil
			}
		}
	}
	return "", fmt.Errorf("no USB ancestor found in sysfs for %s", link)
}

const (
	blkGetSize64 = 0x80081272 // BLKGETSIZE64
	blkSszGet    = 0x1268     // BLKSSZGET
)

func ioctlUint64(fd uintptr, req uintptr) (uint64, error) {
	var v uint64
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req,
		uintptr(unsafe.Pointer(&v)))
	if errno != 0 {
		return 0, errno
	}
	return v, nil
}

func ioctlInt(fd uintptr, req uintptr) (int, error) {
	var v int32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, req,
		uintptr(unsafe.Pointer(&v)))
	if errno != 0 {
		return 0, errno
	}
	return int(v), nil
}

// openDevice opens a block device (O_RDWR|O_DIRECT, size and logical
// block size via BLKGETSIZE64/BLKSSZGET, like upstream
// create_block_device) or a regular file image (size from stat,
// block order from the flag, default 512B). blockOrderOverride 0
// means "use the device's own".
func openDevice(path string, blockOrderOverride uint, resetType string) (Device, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	isBlock := st.Mode()&os.ModeDevice != 0 && st.Mode()&os.ModeCharDevice == 0
	if !isBlock {
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is neither a block device nor a regular file", path)
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			return nil, err
		}
		order := blockOrderOverride
		if order == 0 {
			order = sectorOrder
		}
		return &fileDevice{name: path, f: f, sizeByte: uint64(st.Size()),
			blockOrder: order, resetType: resetType}, nil
	}

	// Block device: refuse partitions and mounted devices. Upstream
	// refuses partitions (via udev); the mount check is an added
	// safety net, documented in README.
	if err := checkNotPartition(st); err != nil {
		return nil, err
	}
	if err := checkNotMounted(path); err != nil {
		return nil, err
	}
	// O_DIRECT like upstream create_block_device, so reads and
	// writes bypass the page cache and classification reads
	// reach the device. (A buffered-IO variant was tried on
	// nanopi-r5c and stalled >15 minutes in kernel writeback
	// wait during sampling; reverted.)
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_DIRECT, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	size, err := ioctlUint64(f.Fd(), blkGetSize64)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("BLKGETSIZE64 %s: %w", path, err)
	}
	logical, err := ioctlInt(f.Fd(), blkSszGet)
	if err != nil || logical <= 0 || logical&(logical-1) != 0 {
		f.Close()
		return nil, fmt.Errorf("BLKSSZGET %s: logical block size %d, err %v", path, logical, err)
	}
	order := uint(ilog2(uint64(logical)))
	if blockOrderOverride != 0 {
		if blockOrderOverride < order {
			f.Close()
			return nil, fmt.Errorf("--block-order %d is smaller than the device logical block size 2^%d",
				blockOrderOverride, order)
		}
		order = blockOrderOverride
	}
	return &fileDevice{name: path, f: f, sizeByte: size,
		blockOrder: order, isBlock: true, resetType: resetType}, nil
}

func checkNotPartition(st os.FileInfo) error {
	rdev := st.Sys().(*syscall.Stat_t).Rdev
	major := (rdev >> 8) & 0xfff
	minor := (rdev & 0xff) | ((rdev >> 12) & 0xfff00)
	partFile := fmt.Sprintf("/sys/dev/block/%d:%d/partition", major, minor)
	if _, err := os.Stat(partFile); err == nil {
		return fmt.Errorf("device is a partition; run on the whole disk device instead")
	}
	return nil
}

func checkNotMounted(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		resolved = path
	}
	// Collect the disk itself plus all its partitions from sysfs,
	// so a mounted /dev/sda1 refuses a probe of /dev/sda.
	names := map[string]bool{path: true, resolved: true}
	if st, err := os.Stat(resolved); err == nil {
		rdev := st.Sys().(*syscall.Stat_t).Rdev
		major := (rdev >> 8) & 0xfff
		minor := (rdev & 0xff) | ((rdev >> 12) & 0xfff00)
		if real, err := filepath.EvalSymlinks(
			fmt.Sprintf("/sys/dev/block/%d:%d", major, minor)); err == nil {
			if entries, err := os.ReadDir(real); err == nil {
				for _, e := range entries {
					if _, err := os.Stat(filepath.Join(real, e.Name(), "partition")); err == nil {
						names["/dev/"+e.Name()] = true
					}
				}
			}
		}
	}
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil // best effort only
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && names[fields[0]] {
			return fmt.Errorf("device %s is mounted at %s; unmount it first", fields[0], fields[1])
		}
	}
	// Swap devices are not in /proc/mounts.
	if data, err := os.ReadFile("/proc/swaps"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 1 && names[fields[0]] {
				return fmt.Errorf("device %s is in use as swap; swapoff it first", fields[0])
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// Perf wrapper (upstream create_perf_device)
// ---------------------------------------------------------------------

type perfDevice struct {
	shadow     Device
	readBlocks uint64
	readTime   time.Duration
	writeBlk   uint64
	writeTime  time.Duration
	resets     uint64
	resetTime  time.Duration
}

func (p *perfDevice) SizeByte() uint64 { return p.shadow.SizeByte() }
func (p *perfDevice) BlockOrder() uint { return p.shadow.BlockOrder() }
func (p *perfDevice) Filename() string { return p.shadow.Filename() }
func (p *perfDevice) Close() error     { return p.shadow.Close() }

// Sync is timed and charged to write time: on this class of USB
// stick an fsync can take seconds, and hiding it made --time-ops
// unable to separate slow writes from slow syncs.
func (p *perfDevice) Sync() error {
	t := time.Now()
	err := p.shadow.Sync()
	p.writeTime += time.Since(t)
	return err
}
func (p *perfDevice) ReadBlocks(buf []byte, first, last uint64) error {
	t := time.Now()
	err := p.shadow.ReadBlocks(buf, first, last)
	p.readTime += time.Since(t)
	p.readBlocks += last - first + 1
	return err
}
func (p *perfDevice) WriteBlocks(buf []byte, first, last uint64) error {
	t := time.Now()
	err := p.shadow.WriteBlocks(buf, first, last)
	p.writeTime += time.Since(t)
	p.writeBlk += last - first + 1
	return err
}
func (p *perfDevice) Reset() error {
	t := time.Now()
	err := p.shadow.Reset()
	p.resetTime += time.Since(t)
	p.resets++
	return err
}

// ---------------------------------------------------------------------
// File-backed fake device (upstream create_file_device)
//
// The backing file holds the "real" memory (sparse). Addresses are
// masked by the wrap module; accesses beyond the real size go to a
// simulated cache (file-backed here, so a 1GiB cache does not cost
// 1GiB of RAM) or are discarded / read as zeros. Strict cache
// remembers which block each cache slot holds; non-strict returns
// whatever was last written to the slot. One deliberate difference
// from upstream: unwritten cache slots read as zeros here, whereas
// upstream returns uninitialized malloc memory.
// ---------------------------------------------------------------------

type fakeDevice struct {
	name       string
	f          *os.File // real memory backing (sparse)
	cacheF     *os.File // cache backing (sparse, unlinked)
	realSize   uint64
	sizeByte   uint64
	blockOrder uint
	addrMask   uint64
	cacheMask  uint64
	hasCache   bool
	strict     bool
	entries    []uint64 // strict cache: block pos per slot, ^0 = empty
}

func createFakeDevice(path string, realSize, fakeSize uint64, wrap int,
	blockOrder uint, cacheOrder int, strictCache, keepFile bool) (*fakeDevice, error) {
	if !devParamValid(realSize, fakeSize, wrap, blockOrder) {
		return nil, fmt.Errorf("invalid fake device parameters")
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	if !keepFile {
		// Unlink now so it cannot survive a crash (upstream).
		_ = os.Remove(path)
	}
	if realSize > 0 {
		if err := f.Truncate(int64(realSize)); err != nil {
			f.Close()
			return nil, err
		}
	}
	d := &fakeDevice{
		name: path, f: f, realSize: realSize, sizeByte: fakeSize,
		blockOrder: blockOrder, strict: strictCache,
	}
	if wrap >= 64 {
		d.addrMask = ^uint64(0)
	} else if wrap == 0 {
		d.addrMask = 0
	} else {
		d.addrMask = (uint64(1) << uint(wrap)) - 1
	}
	if cacheOrder >= 0 {
		d.hasCache = true
		d.cacheMask = (uint64(1) << uint(cacheOrder)) - 1
		cf, err := os.CreateTemp(filepath.Dir(path), ".f3probe-go-cache-*")
		if err != nil {
			f.Close()
			return nil, err
		}
		_ = os.Remove(cf.Name())
		cacheBytes := int64(1) << uint(cacheOrder+int(blockOrder))
		if err := cf.Truncate(cacheBytes); err != nil {
			cf.Close()
			f.Close()
			return nil, err
		}
		d.cacheF = cf
		if strictCache {
			d.entries = make([]uint64, 1<<uint(cacheOrder))
			for i := range d.entries {
				d.entries[i] = ^uint64(0)
			}
		}
	}
	return d, nil
}

func (d *fakeDevice) SizeByte() uint64 { return d.sizeByte }
func (d *fakeDevice) BlockOrder() uint { return d.blockOrder }
func (d *fakeDevice) Filename() string { return d.name }
func (d *fakeDevice) Reset() error     { return nil }
func (d *fakeDevice) Sync() error      { return nil }
func (d *fakeDevice) Close() error {
	if d.cacheF != nil {
		d.cacheF.Close()
	}
	return d.f.Close()
}

const (
	destReal = iota
	destCache
	destNone // discarded on write, zeros on read
)

// destOf resolves a block position to (kind, byte offset in the
// backing/cache file), applying the wrap address mask and the
// real-size/cache rules exactly as upstream fdev_read/write_block.
func (d *fakeDevice) destOf(pos uint64, forWrite bool) (int, int64) {
	offset := (pos << d.blockOrder) & d.addrMask
	if offset < d.realSize {
		return destReal, int64(offset)
	}
	if !d.hasCache {
		return destNone, 0
	}
	slot := pos & d.cacheMask
	if !forWrite && d.strict && d.entries[slot] != pos {
		return destNone, 0
	}
	return destCache, int64(slot << d.blockOrder)
}

// ioRange performs a read or write over [first,last], coalescing
// physically contiguous runs so sequential transfers stay sequential
// (upstream's file device loops per block; the semantics are the
// same, the syscall count is not).
func (d *fakeDevice) ioRange(buf []byte, first, last uint64, write bool) error {
	blockSize := uint64(1) << d.blockOrder
	pos := first
	for pos <= last {
		kind, off := d.destOf(pos, write)
		run := uint64(1)
		for pos+run <= last {
			k2, o2 := d.destOf(pos+run, write)
			if k2 != kind {
				break
			}
			if kind != destNone && o2 != off+int64(run*blockSize) {
				break
			}
			run++
		}
		start := (pos - first) * blockSize
		chunk := buf[start : start+run*blockSize]
		switch {
		case kind == destNone && !write:
			for i := range chunk {
				chunk[i] = 0
			}
		case kind == destNone && write:
			// Discarded.
		case write:
			f := d.f
			if kind == destCache {
				f = d.cacheF
			}
			if _, err := f.WriteAt(chunk, off); err != nil {
				return err
			}
			if kind == destCache && d.strict {
				for i := uint64(0); i < run; i++ {
					d.entries[(pos+i)&d.cacheMask] = pos + i
				}
			}
		default:
			f := d.f
			if kind == destCache {
				f = d.cacheF
			}
			if _, err := f.ReadAt(chunk, off); err != nil {
				return err
			}
		}
		pos += run
	}
	return nil
}

func (d *fakeDevice) ReadBlocks(buf []byte, first, last uint64) error {
	return d.ioRange(buf, first, last, false)
}
func (d *fakeDevice) WriteBlocks(buf []byte, first, last uint64) error {
	return d.ioRange(buf, first, last, true)
}
