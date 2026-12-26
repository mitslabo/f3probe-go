package main

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Peak-RSS test: run a conservative probe of a simulated good
// 62,474,158,080-byte device (the nanopi-r5c KIOXIA geometry) in a
// child process and read its VmHWM (peak RSS) from
// /proc/self/status. The backing file is sparse; the probe still
// writes ~2GiB of headers in the cache-size phase, which is the
// worst case for saved-header count.
func TestPeakRSS62GBGoodDevice(t *testing.T) {
	if os.Getenv("F3PROBE_GO_RSS_HELPER") == "1" {
		runRSSHelper()
		return
	}
	dir := testTempDir(t)
	cmd := exec.Command(os.Args[0], "-test.run", "^TestPeakRSS62GBGoodDevice$", "-test.v")
	cmd.Env = append(os.Environ(),
		"F3PROBE_GO_RSS_HELPER=1",
		"F3PROBE_GO_RSS_DIR="+dir)
	out, err := cmd.CombinedOutput()
	t.Logf("helper output:\n%s", out)
	if err != nil {
		t.Fatalf("helper failed: %v", err)
	}
	var peakKiB uint64
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(line, "PEAK_RSS_KIB=") {
			peakKiB, _ = strconv.ParseUint(strings.TrimSpace(
				strings.TrimPrefix(line, "PEAK_RSS_KIB=")), 10, 64)
		}
	}
	if peakKiB == 0 {
		t.Fatal("helper did not report peak RSS")
	}
	t.Logf("peak RSS = %d KiB (%.1f MiB)", peakKiB, float64(peakKiB)/1024)
	if peakKiB > 100*1024 {
		t.Errorf("peak RSS %.1f MiB exceeds ~100 MiB target", float64(peakKiB)/1024)
	}
}

func runRSSHelper() {
	dir := os.Getenv("F3PROBE_GO_RSS_DIR")
	path := filepath.Join(dir, "fake62.img")
	const size = 62474158080
	dev, err := createFakeDevice(path, size, size, 36, 9, -1, false, false)
	if err != nil {
		fmt.Println("helper create:", err)
		os.Exit(1)
	}
	defer dev.Close()
	safe := newSafeDevice(dev)
	rng := rand.New(rand.NewSource(1234))
	res, err := probeDevice(safe, 0xfeedface12345678, rng, nil, nil)
	if err != nil {
		fmt.Println("helper probe:", err)
		os.Exit(1)
	}
	if res.RealSize != size {
		fmt.Printf("helper real size %d != %d\n", res.RealSize, size)
		os.Exit(1)
	}
	restored, failed, err := safe.Restore((res.RealSize >> res.BlockOrder) - 1)
	if err != nil {
		fmt.Println("helper restore failed", failed, err)
		os.Exit(1)
	}
	fmt.Printf("savedHeaders=%d restored=%d intervals=%d arenaMiB=%.1f\n",
		safe.arena.count, restored, len(safe.index.ivs),
		float64(safe.arena.bytesAllocated())/(1<<20))
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		fmt.Println("helper status:", err)
		os.Exit(1)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmHWM:") {
			fields := strings.Fields(line)
			fmt.Printf("PEAK_RSS_KIB=%s\n", fields[1])
		}
	}
}
