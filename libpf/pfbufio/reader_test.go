// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pfbufio // import "go.opentelemetry.io/ebpf-profiler/libpf/pfbufio"

import (
	"bytes"
	"io"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReader_BasicRead(t *testing.T) {
	data := []byte("0123456789abcdefghij")
	source := bytes.NewReader(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	buf := make([]byte, 5)
	n, err := r.Read(buf)

	// Assertions
	require.NoError(t, err)
	assert.Equal(t, 5, n)
	assert.Equal(t, data[:5], buf)
	assert.Equal(t, int64(5), r.Tell())
}

func TestReader_SearchSlice(t *testing.T) {
	data := make([]byte, 10000)
	pattern := []byte("TARGET_DATA_HERE")
	copy(data[5000:], pattern)
	source := bytes.NewReader(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	offset, err := r.SearchSlice(pattern)

	require.NoError(t, err)
	assert.Equal(t, int64(5000), offset)
	// Verify cursor is moved past the pattern
	assert.Equal(t, int64(5000+len(pattern)), r.Tell())
}

func TestReader_ReadByteAndDiscard(t *testing.T) {
	data := []byte("Hello World")
	source := bytes.NewReader(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	// Read 'H'
	b, err := r.ReadByte()
	require.NoError(t, err)
	assert.Equal(t, byte('H'), b)

	// Discard "ello "
	discarded, err := r.Discard(5)
	require.NoError(t, err)
	assert.Equal(t, 5, discarded)

	// Should be at 'W'
	b, err = r.ReadByte()
	require.NoError(t, err)
	assert.Equal(t, byte('W'), b)
}

func TestReader_EOF(t *testing.T) {
	data := []byte("Short")
	source := bytes.NewReader(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	_, err := r.Discard(5)
	require.NoError(t, err)

	_, err = r.ReadByte()
	assert.ErrorIs(t, err, io.EOF)
}

func TestReader_ReadString(t *testing.T) {
	data := []byte("part1,part2,part3")
	source := bytes.NewReader(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()

	str, err := r.ReadString(',')
	require.NoError(t, err)
	assert.Equal(t, "part1", str)
}

func TestReadSlice_CrossBoundary(t *testing.T) {
	const bufferSize = 256
	a := bytes.Repeat([]byte("a"), bufferSize-10)
	b := bytes.Repeat([]byte("b"), 100)
	comma := []byte(",")
	data := slices.Concat(a, comma, b, comma)
	source := bytes.NewReader(data)

	r := NewReader(source, 0, int64(len(data)))
	defer r.Release()
	r.SetBufferSize(bufferSize)

	slice, err := r.ReadSlice(',')
	require.NoError(t, err)
	assert.Equal(t, a, slice)

	slice, err = r.ReadSlice(',')
	require.NoError(t, err)
	assert.Equal(t, b, slice)
}

type countingReaderAt struct {
	r     io.ReaderAt
	reads int
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.reads++
	return c.r.ReadAt(p, off)
}

func TestReader_SeekInBuffer(t *testing.T) {
	data := make([]byte, 8192)
	for i := range data {
		data[i] = byte(i % 251)
	}
	src := &countingReaderAt{r: bytes.NewReader(data)}
	r := NewReader(src, 100, int64(len(data)-100))
	defer r.Release()
	r.SetBufferSize(1024)

	// Initial read populates [0, 1024) relative to start.
	b, err := r.ReadByte()
	require.NoError(t, err)
	assert.Equal(t, data[100], b)
	assert.Equal(t, 1, src.reads)

	// Forward and backward seeks inside the buffer do not issue new reads.
	for _, pos := range []int64{500, 0, 1023, 256} {
		gotPos, err := r.Seek(pos, io.SeekStart)
		require.NoError(t, err)
		assert.Equal(t, pos, gotPos)
		b, err = r.ReadByte()
		require.NoError(t, err)
		assert.Equal(t, data[100+pos], b)
	}
	assert.Equal(t, 1, src.reads)

	// Seeking outside the buffer triggers a new read.
	_, err = r.Seek(2000, io.SeekStart)
	require.NoError(t, err)
	b, err = r.ReadByte()
	require.NoError(t, err)
	assert.Equal(t, data[2100], b)
	assert.Equal(t, 2, src.reads)

	// A direct read bypassing buf must not leave a stale buffer for Seek.
	_, err = r.Seek(1023, io.SeekStart)
	require.NoError(t, err)
	_, err = r.ReadByte()
	require.NoError(t, err)
	_, err = io.ReadFull(&r, make([]byte, 2048))
	require.NoError(t, err)
	_, err = r.Seek(2500, io.SeekStart)
	require.NoError(t, err)
	b, err = r.ReadByte()
	require.NoError(t, err)
	assert.Equal(t, data[2600], b)
}
