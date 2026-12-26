// f3probe-go: low-memory Go reimplementation of f3probe.
//
// Conservative mode patches only a 16-byte header per probed block
// and keeps the original headers in RAM (~64.5MiB worst case for a
// 64GB-class device), instead of upstream's worst-case whole-block
// backup preallocation (~2.01GiB for the same device).
//
// Derivative of F3 (Fight Flash Fraud) by Michel Machado /
// Digirati Internet LTDA, GPLv3; see LICENSE and README.md.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	mathrand "math/rand"
	"os"
	"os/signal"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"time"
)

const version = "f3probe-go 1.0 (low-memory Go port of F3 f3probe, GPLv3)"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(argv []string) int {
	fs := flag.NewFlagSet("f3probe-go", flag.ContinueOnError)
	var (
		destructive = fs.Bool("destructive", false, "write full-block pattern directly, no backup/restore (upstream --destructive semantics)")
		timeOps     = fs.Bool("time-ops", false, "time reads, writes, and resets")
		verbose     = fs.Bool("verbose", false, "verbose probe progress")
		blockOrder  = fs.Uint("block-order", 0, "block size as 2^N bytes (0 = device default)")
		maxMemMB    = fs.Uint64("max-memory-mb", 100, "abort before writing if the worst-case memory estimate exceeds this many MiB")
		resetType   = fs.String("reset-type", "none", "reset type: none|usb (probe algorithm does not reset; see README)")
		minMemory   = fs.Bool("min-memory", false, "accepted for upstream compatibility; this port is always low-memory")
		seed        = fs.Int64("seed", 0, "random seed for sampling/salt (0 = random)")
		showVersion = fs.Bool("version", false, "print version and exit")
		// Debug fake-device flags, mirroring upstream --debug-*.
		dbgReal   = fs.Uint64("debug-real-size", 0, "debug: fake device real size in bytes (enables fake device)")
		dbgFake   = fs.Uint64("debug-fake-size", 0, "debug: fake device announced size in bytes")
		dbgWrap   = fs.Int("debug-wrap", 0, "debug: fake device wrap (module order)")
		dbgCache  = fs.Int("debug-cache-order", -1, "debug: fake device cache order (-1 = no cache)")
		dbgStrict = fs.Bool("debug-strict-cache", false, "debug: fake device strict cache")
		dbgKeep   = fs.Bool("debug-keep-file", false, "debug: keep fake backing file")
	)
	fs.BoolVar(destructive, "n", false, "alias of --destructive")
	fs.BoolVar(timeOps, "t", false, "alias of --time-ops")
	fs.BoolVar(verbose, "v", false, "alias of --verbose")
	fs.BoolVar(minMemory, "l", false, "alias of --min-memory")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: f3probe-go [--destructive] [--time-ops] [--block-order N] [--max-memory-mb N] <device>\n\n")
		fmt.Fprintf(fs.Output(), "Probe a flash device for counterfeit capacity, patching only a\n16-byte header per probed block and keeping original headers in\nRAM (worst case ~64.5MiB for a 64GB-class device). Conservative\nmode is the default; --destructive writes the full-block pattern\ndirectly with no backup or restore, like upstream.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(argv); err != nil {
		return 1
	}
	if *showVersion {
		fmt.Println(version)
		return 0
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 1
	}
	path := fs.Arg(0)
	_ = *minMemory
	if *resetType != "none" && *resetType != "usb" {
		fmt.Fprintf(os.Stderr, "invalid --reset-type %q (none|usb)\n", *resetType)
		return 1
	}
	if *blockOrder != 0 && (*blockOrder < sectorOrder || *blockOrder > megabyteOrder) {
		fmt.Fprintf(os.Stderr, "invalid --block-order %d (9..20)\n", *blockOrder)
		return 1
	}

	// Open the underlying device.
	var base Device
	var err error
	if *dbgReal > 0 || *dbgFake > 0 {
		order := *blockOrder
		if order == 0 {
			order = sectorOrder
		}
		base, err = createFakeDevice(path, *dbgReal, *dbgFake, *dbgWrap,
			order, *dbgCache, *dbgStrict, *dbgKeep)
	} else {
		base, err = openDevice(path, *blockOrder, *resetType)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nApplication cannot continue, finishing... (%v)\n", err)
		return 1
	}
	defer base.Close()

	// Preflight memory estimate, before touching the device.
	est := estimateMemory(base.SizeByte(), base.BlockOrder())
	budget := *maxMemMB << 20
	if *destructive {
		fmt.Printf("Destructive mode: full-block pattern written directly, no backup/restore (memory estimate %.1f MiB of fixed buffers/runtime).\n",
			float64(est.BufferBytes+est.RuntimeByte)/(1<<20))
	} else {
		fmt.Printf("Memory estimate (worst case): %d blocks x 16B headers = %.1f MiB, "+
			"buffers %.1f MiB, index %.1f MiB, runtime %.1f MiB, total %.1f MiB (budget %d MiB)\n",
			est.MaxBlocks,
			float64(est.HeaderBytes)/(1<<20),
			float64(est.BufferBytes)/(1<<20),
			float64(est.IndexBytes)/(1<<20),
			float64(est.RuntimeByte)/(1<<20),
			float64(est.TotalBytes)/(1<<20),
			*maxMemMB)
		if est.TotalBytes > budget {
			fmt.Fprintf(os.Stderr, "Estimated worst-case memory %.1f MiB exceeds --max-memory-mb %d; aborting before any writes.\n",
				float64(est.TotalBytes)/(1<<20), *maxMemMB)
			return 1
		}
	}
	// Keep the Go heap inside the budget; the header arena is the
	// only large live allocation.
	if budget > 12<<20 {
		debug.SetMemoryLimit(int64(budget - 12<<20))
	}
	debug.SetGCPercent(20)

	// Wrap: [safe] -> patch -> [perf] -> device. Upstream order is
	// safe -> perf -> device; our patch layer's read-modify-write
	// traffic is counted by perf (documented difference).
	var perf *perfDevice
	inner := base
	if *timeOps {
		perf = &perfDevice{shadow: base}
		inner = perf
	}
	var safe *safeDevice
	var dev Device
	if *destructive {
		// Upstream --destructive semantics: write-only
		// full-block pattern, no patchDevice
		// read-modify-write, no backup, no restore.
		dev = inner
	} else {
		safe = newSafeDevice(inner)
		dev = safe
	}

	// Signal handling: first SIGINT/SIGTERM aborts the probe and
	// attempts restore from in-memory headers; a second forces
	// immediate exit (headers then cannot be restored, same as a
	// crash — documented tradeoff).
	var interrupted atomic.Bool
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		interrupted.Store(true)
		fmt.Fprintf(os.Stderr, "\nInterrupted; aborting probe and attempting to restore headers...\n")
		<-sigCh
		fmt.Fprintf(os.Stderr, "Second signal; exiting without restore.\n")
		os.Exit(130)
	}()
	defer signal.Stop(sigCh)

	// Salt and sampling RNG.
	var salt uint64
	rngSeed := *seed
	if rngSeed == 0 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err == nil {
			salt = binary.LittleEndian.Uint64(b[:])
			rngSeed = int64(salt)
		} else {
			rngSeed = time.Now().UnixNano()
			salt = uint64(rngSeed)
		}
	} else {
		salt = splitmix64(uint64(rngSeed))
	}
	rng := mathrand.New(mathrand.NewSource(rngSeed))

	var verboseFn func(string, ...any)
	if *verbose {
		verboseFn = func(format string, args ...any) {
			fmt.Printf(format+"\n", args...)
		}
	}

	fmt.Printf("WARNING: Probing normally takes from a few seconds to 15 minutes, but\n")
	fmt.Printf("         it can take longer. Please be patient.\n\n")

	start := time.Now()
	results, probeErr := probeDeviceMode(dev, salt, rng, verboseFn, interrupted.Load, *destructive)
	probeTime := time.Since(start)

	// Sample perf counters before restore, like upstream, so
	// restore traffic is not counted in --time-ops.
	var readBlocks, writeBlocks, resetCount uint64
	var readTime, writeTime, resetTime time.Duration
	if perf != nil {
		readBlocks, readTime = perf.readBlocks, perf.readTime
		writeBlocks, writeTime = perf.writeBlk, perf.writeTime
		resetCount, resetTime = perf.resets, perf.resetTime
	}

	// Restore original headers (conservative mode). After a
	// completed probe, restore only up to the usable size like
	// upstream, so aliasing on fake drives cannot clobber low
	// blocks. After an error/interrupt, restore everything saved.
	if safe != nil {
		endAt := ^uint64(0)
		if probeErr == nil && results != nil {
			if results.RealSize == 0 {
				endAt = 0
				// Restore nothing above block 0 on a bad
				// drive, mirroring upstream (very_last_pos
				// stays 0 and recovery is skipped); use a
				// sentinel by setting endAt below first.
				endAt = ^uint64(0)
				// ...but that would restore all. Upstream
				// skips recovery entirely when real size
				// is 0; do the same via a flag.
				fmt.Printf("Probe finished, recovering blocks... Done (bad drive: recovery skipped like upstream)\n")
				goto restored
			}
			endAt = (results.RealSize >> results.BlockOrder) - 1
		}
		{
			fmt.Printf("Probe finished, recovering blocks...")
			restored, failed, rerr := safe.Restore(endAt)
			if rerr != nil {
				fmt.Printf(" %d restored, %d FAILED (first failed blocks: %v)\n",
					restored, len(failed), firstN(failed, 10))
			} else {
				fmt.Printf(" Done (%d block headers restored)\n", restored)
			}
		}
	restored:
		fmt.Println()
	}

	if probeErr != nil {
		if probeErr == errInterrupted {
			if *destructive {
				fmt.Fprintf(os.Stderr, "Probe interrupted; destructive mode, no restore.\n")
			} else {
				fmt.Fprintf(os.Stderr, "Probe interrupted; headers restored from memory where possible.\n")
			}
			return 130
		}
		fmt.Fprintf(os.Stderr, "Probe failed: %v\n", probeErr)
		return 1
	}

	fake := results.FakeType()
	switch fake {
	case fkGood:
		fmt.Printf("Good news: The device `%s' is the real thing\n", path)
	case fkBad:
		fmt.Printf("Bad news: The device `%s' is damaged\n", path)
	default:
		lastGoodBlock := (results.RealSize >> results.BlockOrder) - 1
		lastGoodSector := (results.RealSize >> sectorOrder) - 1
		fmt.Printf("Bad news: The device `%s' is a counterfeit of type %s\n\n"+
			"Use the command below to check all blocks in the usable area:\n"+
			"f3brew --fix-cmd --end-at=%d %s\n"+
			"If you prefer checking with f3write/f3read, use the following command:\n"+
			"f3fix --last-sec=%d %s\n",
			path, fake, lastGoodBlock, path, lastGoodSector, path)
	}

	needReset := "no"
	if results.NeedReset {
		needReset = "yes"
	}
	fmt.Printf("\nDevice geometry:\n")
	fmt.Printf("\t%s\n", formatSize("         *Usable* size:", results.RealSize, results.BlockOrder))
	fmt.Printf("\t%s\n", formatSize("        Announced size:", results.Announced, results.BlockOrder))
	fmt.Printf("\t%s\n", formatOrder("                Module:", results.Wrap))
	fmt.Printf("\t%s\n", formatCache("Approximate cache size:", results.CacheBlocks, results.BlockOrder, needReset))
	fmt.Printf("\t%s\n", formatOrder("   Physical block size:", int(results.BlockOrder)))

	if *destructive {
		fmt.Printf("\nI/O average speeds:\n")
		fmt.Printf("\t%s\n", reportSpeed("Sequential write:", results.Stats.SeqWriteBlocks,
			uint64(results.Stats.SeqWriteTime), results.BlockOrder))
		fmt.Printf("\t%s\n", reportSpeed("    Random write:", results.Stats.RandWriteBlocks,
			uint64(results.Stats.RandWriteTime), results.BlockOrder))
		fmt.Printf("\t%s\n", reportSpeed("     Random read:", results.Stats.RandReadBlocks,
			uint64(results.Stats.RandReadTime), results.BlockOrder))
	}

	fmt.Printf("\nProbe time: %s\n", nsecToStr(uint64(probeTime)))

	if *timeOps {
		fmt.Printf(" Operation: total time / blocks = avg time\n")
		reportOps("Read", readBlocks, readTime)
		reportOps("Write", writeBlocks, writeTime)
		if resetCount > 0 {
			reportOps("Reset", resetCount, resetTime)
		}
	}

	if fake == fkGood {
		return 0
	}
	return 100 + int(fake)
}

func reportOps(op string, blocks uint64, d time.Duration) {
	avg := uint64(0)
	if blocks > 0 {
		avg = uint64(d) / blocks
	}
	fmt.Printf("%10s: %s / %d = %s\n", op, nsecToStr(uint64(d)), blocks, nsecToStr(avg))
}

func firstN(v []uint64, n int) []uint64 {
	if len(v) > n {
		return v[:n]
	}
	return v
}
