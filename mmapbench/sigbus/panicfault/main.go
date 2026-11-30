// Checks that debug.SetPanicOnFault turns a mapped-file SIGBUS into a recoverable panic.
package main

import (
	"fmt"
	"os"
	"runtime/debug"
	"syscall"
)

func read(m []byte, off int) (b byte, err error) {
	old := debug.SetPanicOnFault(true)
	defer func() {
		debug.SetPanicOnFault(old)
		if r := recover(); r != nil {
			addr := ""
			if a, ok := r.(interface{ Addr() uintptr }); ok {
				addr = fmt.Sprintf(" addr=%#x", a.Addr())
			}
			err = fmt.Errorf("recovered: %v%s", r, addr)
		}
	}()
	return m[off], nil
}

func main() {
	p := os.Args[1]
	f, _ := os.Create(p)
	f.Write(make([]byte, 1<<20))
	m, err := syscall.Mmap(int(f.Fd()), 0, 1<<20, syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		panic(err)
	}
	f.Truncate(4096)
	_, err = read(m, 512*1024)
	fmt.Println("truncated read:", err)
	b, err := read(m, 100)
	fmt.Println("in-bounds read after recovery:", b, err)
	os.Remove(p)
}
