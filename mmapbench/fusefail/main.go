// fusefail serves one file over FUSE and fails every read with EIO while a flag file exists.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

var (
	src    *os.File
	size   int64
	broken string
)

type root struct{ fs.Inode }

func (r *root) OnAdd(ctx context.Context) {
	ch := r.NewPersistentInode(ctx, &file{}, fs.StableAttr{Mode: fuse.S_IFREG, Ino: 2})
	r.AddChild("bx", ch, false)
}

type file struct{ fs.Inode }

var (
	_ fs.NodeGetattrer = (*file)(nil)
	_ fs.NodeOpener    = (*file)(nil)
	_ fs.NodeReader    = (*file)(nil)
)

func (f *file) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode = 0o755
	out.Size = uint64(size)
	return 0
}

func (f *file) Open(_ context.Context, _ uint32) (fs.FileHandle, uint32, syscall.Errno) {
	return nil, fuse.FOPEN_KEEP_CACHE, 0
}

func (f *file) Read(_ context.Context, _ fs.FileHandle, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	if _, err := os.Stat(broken); err == nil {
		return nil, syscall.EIO
	}
	n, _ := src.ReadAt(dest, off)
	return fuse.ReadResultData(dest[:n]), 0
}

func main() {
	srcPath := flag.String("src", "", "file to serve as bx")
	mnt := flag.String("mnt", "", "mount point")
	flag.StringVar(&broken, "broken", "", "reads fail with EIO while this file exists")
	flag.Parse()
	var err error
	if src, err = os.Open(*srcPath); err != nil {
		log.Fatal(err)
	}
	fi, _ := src.Stat()
	size = fi.Size()
	srv, err := fs.Mount(*mnt, &root{}, &fs.Options{
		MountOptions: fuse.MountOptions{DirectMount: true, AllowOther: true, FsName: "mmvfuse"},
	})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, syscall.SIGTERM, syscall.SIGINT)
		<-c
		_ = srv.Unmount()
	}()
	srv.Wait()
}
