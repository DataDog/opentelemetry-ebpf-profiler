// Maps a file (optionally), then grows the Go heap, to observe RLIMIT_AS failures.
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

func vmSizeMB() int {
	data, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "VmSize:") {
			kb, _ := strconv.Atoi(strings.Fields(l)[1])
			return kb / 1024
		}
	}
	return -1
}

func main() {
	file, allocMB := os.Args[1], 0
	allocMB, _ = strconv.Atoi(os.Args[2])
	if file != "-" {
		f, err := os.Open(file)
		if err != nil {
			panic(err)
		}
		fi, _ := f.Stat()
		if _, err := syscall.Mmap(int(f.Fd()), 0, int(fi.Size()), syscall.PROT_READ, syscall.MAP_SHARED); err != nil {
			fmt.Println("mmap failed:", err)
			os.Exit(3)
		}
		fmt.Printf("mapped %d MiB, VmSize %d MiB\n", fi.Size()>>20, vmSizeMB())
	} else {
		fmt.Printf("no mapping, VmSize %d MiB\n", vmSizeMB())
	}
	var keep [][]byte
	for i := 0; i < allocMB; i += 16 {
		b := make([]byte, 16<<20)
		for j := range b {
			b[j] = 1
		}
		keep = append(keep, b)
	}
	fmt.Printf("allocated %d MiB, VmSize %d MiB\n", allocMB, vmSizeMB())
}
