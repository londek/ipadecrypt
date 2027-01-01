package appstore

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"os"
	"testing"

	"github.com/go-compressions/lzfse"
)

func TestReplicateZipNormalizesAppleLZFSE(t *testing.T) {
	payload := bytes.Repeat([]byte("TestFlight package data\n"), 1024)

	compressed, err := lzfse.Compress(payload)
	if err != nil {
		t.Fatal(err)
	}

	sourcePath := t.TempDir() + "/apple.zip"

	source, err := os.Create(sourcePath)
	if err != nil {
		t.Fatal(err)
	}

	zw := zip.NewWriter(source)
	header := &zip.FileHeader{
		Name:               "Payload/Test.app/Test",
		Method:             appleLZFSEMethod,
		CRC32:              crc32.ChecksumIEEE(payload),
		CompressedSize64:   uint64(len(compressed)),
		UncompressedSize64: uint64(len(payload)),
	}

	w, err := zw.CreateRaw(header)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := w.Write(compressed); err != nil {
		t.Fatal(err)
	}

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	if err := source.Close(); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.OpenReader(sourcePath)
	if err != nil {
		t.Fatal(err)
	}

	registerAppleZIPDecompressor(&zr.Reader)

	destinationPath := t.TempDir() + "/normalized.zip"

	destination, err := os.Create(destinationPath)
	if err != nil {
		t.Fatal(err)
	}

	output := zip.NewWriter(destination)
	if err := replicateZip(zr, output, sourcePath); err != nil {
		t.Fatal(err)
	}

	if err := output.Close(); err != nil {
		t.Fatal(err)
	}

	if err := destination.Close(); err != nil {
		t.Fatal(err)
	}

	if err := zr.Close(); err != nil {
		t.Fatal(err)
	}

	normalized, err := zip.OpenReader(destinationPath)
	if err != nil {
		t.Fatal(err)
	}
	defer normalized.Close()

	if len(normalized.File) != 1 || normalized.File[0].Method != zip.Deflate {
		t.Fatalf("normalized files = %#v", normalized.File)
	}

	r, err := normalized.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}

	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, payload) {
		t.Fatal("normalized member differs from its Apple LZFSE source")
	}
}

func TestAppleZIPReadsShortLZFSEStreams(t *testing.T) {
	payload := bytes.Repeat([]byte("abba"), 6)
	compressed := shortStreamLZFSE()

	var archive bytes.Buffer

	zw := zip.NewWriter(&archive)

	w, err := zw.CreateRaw(&zip.FileHeader{
		Name:               "Payload/Test.app/Test",
		Method:             appleLZFSEMethod,
		CRC32:              crc32.ChecksumIEEE(payload),
		CompressedSize64:   uint64(len(compressed)),
		UncompressedSize64: uint64(len(payload)),
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := w.Write(compressed); err != nil {
		t.Fatal(err)
	}

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	zr, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
	if err != nil {
		t.Fatal(err)
	}

	registerAppleZIPDecompressor(zr)

	r, err := zr.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got, payload) {
		t.Fatalf("decoded member = %q, want %q", got, payload)
	}
}

// shortStreamLZFSE hand-assembles a bvx2 block that decodes to "abba" six
// times: four literals, then one match of length 20 at distance 4. Its literal
// and match streams each take 4 bits, so both are a single byte long.
func shortStreamLZFSE() []byte {
	// The first literal state of 'b'; those of 'a' start at zero.
	const bState = 512

	// Each stream leaves 4 bits of its last byte unused, stored biased by 7.
	const streamBits = 7 - 4

	// Symbol frequencies, in header order: 20 L, 20 M, 64 D, 256 literals.
	var freq [20 + 20 + 64 + 256]uint32

	freq[4] = 64        // L = 4
	freq[20+16] = 64    // M = 16 plus 3 extra bits
	freq[40+4] = 256    // D = 4 plus 1 extra bit
	freq[104+'a'] = 512 // 1 bit per literal
	freq[104+'b'] = 512 // 1 bit per literal

	var (
		tables []byte
		accum  uint32
		nbits  int
	)

	for _, f := range freq {
		if f == 0 {
			nbits += 2
		} else {
			accum |= (15 | (f-24)<<4) << nbits
			nbits += 14
		}

		for ; nbits >= 8; nbits -= 8 {
			tables = append(tables, byte(accum))
			accum >>= 8
		}
	}

	if nbits > 0 {
		tables = append(tables, byte(accum))
	}

	block := []byte("bvx2")
	block = binary.LittleEndian.AppendUint32(block, 24)
	// Literal count, literal stream size, match count, literal stream bits.
	block = binary.LittleEndian.AppendUint64(block, 4|1<<20|1<<40|streamBits<<60)
	// Literal states for "abba", match stream size, match stream bits.
	block = binary.LittleEndian.AppendUint64(block, bState<<10|bState<<20|1<<40|streamBits<<60)
	// Header size; the initial L, M and D states are all zero.
	block = binary.LittleEndian.AppendUint64(block, uint64(32+len(tables)))
	block = append(block, tables...)
	block = append(block, 0x00) // literal stream
	block = append(block, 0x08) // match stream: M extra 0b100, D extra 0b0

	return append(block, "bvx$"...)
}
