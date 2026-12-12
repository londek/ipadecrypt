package pipeline

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/londek/ipadecrypt/internal/macho"
)

type VerifyMismatch struct {
	Name   string
	Reason string
}

type VerifyResult struct {
	Scanned        int              // Mach-Os parsed in output IPA
	Compared       int              // additionally byte-checked against source
	StillEncrypted []string         // cryptid != 0 (decrypt didn't write through)
	AllZeroCrypt   []string         // cryptid == 0 but crypt region all zeros (decrypt-on-fault never fired)
	Mismatches     []VerifyMismatch // bytes outside crypt region differ from source
	Missing        []string         // output entry has no source counterpart (only when source given)
	Skipped        []string         // output Mach-O failed to parse
}

func (r VerifyResult) OK() bool {
	return len(r.StillEncrypted) == 0 &&
		len(r.AllZeroCrypt) == 0 &&
		len(r.Mismatches) == 0
}

// Verify scans every Mach-O in the decrypted output IPA, asserting
// cryptid==0 and that the FairPlay crypt region isn't a zero-fill (a
// signal that decryption produced no plaintext). When
// sourceIPA is non-empty, each output is also byte-compared against
// its source slice outside the cryptid byte and the encrypted region,
// catching cryptid-zeroed-without-decrypting and any out-of-band byte
// corruption. When skipAppex is true, entries under Payload/<App>.app
// /PlugIns/ are ignored - decryption left them encrypted on purpose.
//
// A decrypted binary comes out thin - fat siblings are dropped - unless
// --all-slices kept it fat, so an output entry maps either to one specific
// slice of a (possibly fat) source or, when fat, slice-for-slice to it.
func Verify(outputIPA, sourceIPA string, skipAppex bool) (VerifyResult, error) {
	var res VerifyResult

	out, err := zip.OpenReader(outputIPA)
	if err != nil {
		return res, fmt.Errorf("open output %s: %w", outputIPA, err)
	}
	defer out.Close()

	var srcByName map[string]*zip.File

	if sourceIPA != "" {
		src, err := zip.OpenReader(sourceIPA)
		if err != nil {
			return res, fmt.Errorf("open source %s: %w", sourceIPA, err)
		}
		defer src.Close()

		srcByName = make(map[string]*zip.File, len(src.File))
		for _, f := range src.File {
			srcByName[f.Name] = f
		}
	}

	for _, of := range out.File {
		if !strings.HasPrefix(of.Name, "Payload/") || of.FileInfo().IsDir() {
			continue
		}

		if skipAppex && isAppExtPath(of.Name) {
			continue
		}

		outData, isMacho, err := readMachO(of)
		if err != nil {
			return res, fmt.Errorf("read %s: %w", of.Name, err)
		}

		if !isMacho {
			continue
		}

		res.Scanned++

		encrypted, err := macho.SliceHasCryptid(outData)
		if err != nil {
			res.Skipped = append(res.Skipped, of.Name)
			continue
		}

		if encrypted {
			res.StillEncrypted = append(res.StillEncrypted, of.Name)
			continue
		}

		// Source-bearing path: precise compare (handles its own all-zero
		// check, gated on srcCrypt.Cryptid to avoid false positives on
		// legitimately-plaintext passthrough slices).
		if sf := srcByName[of.Name]; sf != nil {
			srcData, srcIsMacho, err := readMachO(sf)
			if err != nil {
				return res, fmt.Errorf("read source %s: %w", of.Name, err)
			}

			// Source isn't Mach-O (TBD stubs, .a archives, resolved
			// symlinks) - nothing FairPlay touches, skip.
			if !srcIsMacho {
				continue
			}

			if reason := compareMachOSlice(outData, srcData); reason != "" {
				res.Mismatches = append(res.Mismatches, VerifyMismatch{Name: of.Name, Reason: reason})
				continue
			}

			res.Compared++

			continue
		}

		if srcByName != nil {
			res.Missing = append(res.Missing, of.Name)
		}

		// Source-free fallback: flag thin outputs whose entire crypt
		// region is zeros. False positives are possible if the source
		// shipped LC_ENCRYPTION_INFO with cryptid==0 over a genuinely
		// zero region - rare, and source-aware verify catches it.
		if cryptZeroed(outData) {
			res.AllZeroCrypt = append(res.AllZeroCrypt, of.Name)
		}
	}

	return res, nil
}

// cryptZeroed reports whether any encrypted slice's crypt region is an
// all-zero fill - the signal that decryption produced no plaintext. Handles
// both thin and fat (in-place) output.
func cryptZeroed(data []byte) bool {
	slices, err := macho.FatSlices(data)
	if err != nil {
		return false
	}

	for _, s := range slices {
		slice := data[s.Offset : s.Offset+s.Size]

		info, err := macho.ReadEncryptionInfo(slice)
		if err != nil || info.CryptSize == 0 {
			continue
		}

		if s.Offset+info.CryptOff+info.CryptSize > uint64(len(data)) {
			continue
		}

		if isAllZero(slice[info.CryptOff : info.CryptOff+info.CryptSize]) {
			return true
		}
	}

	return false
}

// readMachO returns the file's bytes if it begins with a Mach-O / fat magic.
// (nil, false, nil) signals "not a Mach-O, skip".
func readMachO(f *zip.File) ([]byte, bool, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, false, err
	}
	defer rc.Close()

	head := make([]byte, 4)
	if n, _ := io.ReadFull(rc, head); n < 4 || !macho.IsMagic(head) {
		return nil, false, nil
	}

	rest, err := io.ReadAll(rc)
	if err != nil {
		return nil, false, err
	}

	return append(head, rest...), true, nil
}

// compareMachOSlice returns "" when the output is consistent with the
// source. Two cases:
//   - Output fat → decrypted in place (--all-slices) or untouched; each slice
//     is compared against the source slice at the same position, and
//     everything outside the slices (fat header, padding) must be verbatim.
//   - Output thin → a decrypted slice whose fat siblings were dropped (or a
//     thin passthrough); pick the matching cputype slice in source, which
//     must be equal everywhere except the cryptid word (zeroed) and the
//     crypt bytes (plaintext).
func compareMachOSlice(outData, srcData []byte) string {
	if macho.IsFat(outData) {
		return compareFatSlices(outData, srcData)
	}

	outSlices, err := macho.FatSlices(outData)
	if err != nil {
		return "parse output: " + err.Error()
	}

	srcSlice, err := macho.PickSlice(srcData, outSlices[0].Cpu, outSlices[0].Sub)
	if err != nil {
		return "match source slice: " + err.Error()
	}

	return compareThinSlice(outData, srcSlice)
}

// compareFatSlices compares a fat output against its fat source slice by
// slice. Slices the decryptor left alone must be byte-equal; decrypted ones
// follow compareThinSlice.
func compareFatSlices(outData, srcData []byte) string {
	if len(outData) != len(srcData) {
		return fmt.Sprintf("size differs: output=%d source=%d", len(outData), len(srcData))
	}

	outSlices, err := macho.FatSlices(outData)
	if err != nil {
		return "parse output: " + err.Error()
	}

	srcSlices, err := macho.FatSlices(srcData)
	if err != nil {
		return "parse source: " + err.Error()
	}

	if len(outSlices) != len(srcSlices) {
		return "fat architecture count differs from source"
	}

	// Blank the slices in copies of both files; what remains (fat header,
	// alignment padding) must be identical.
	outRest := bytes.Clone(outData)
	srcRest := bytes.Clone(srcData)

	for i, os := range outSlices {
		ss := srcSlices[i]

		if os.Cpu != ss.Cpu || os.Sub != ss.Sub || os.Offset != ss.Offset || os.Size != ss.Size {
			return "fat architecture table differs from source"
		}

		if os.Offset+os.Size > uint64(len(outData)) {
			return "fat slice exceeds file"
		}

		clear(outRest[os.Offset : os.Offset+os.Size])
		clear(srcRest[ss.Offset : ss.Offset+ss.Size])
	}

	if !bytes.Equal(outRest, srcRest) {
		return "fat header or padding differs from source"
	}

	for i, os := range outSlices {
		ss := srcSlices[i]

		if reason := compareThinSlice(outData[os.Offset:os.Offset+os.Size], srcData[ss.Offset:ss.Offset+ss.Size]); reason != "" {
			return fmt.Sprintf("slice cputype=0x%x cpusubtype=0x%x: %s", os.Cpu, os.Sub, reason)
		}
	}

	return ""
}

// compareThinSlice compares one decrypted (or passthrough) thin slice
// against its source slice.
func compareThinSlice(outData, srcSlice []byte) string {
	if len(outData) != len(srcSlice) {
		return fmt.Sprintf("size differs: output=%d source=%d", len(outData), len(srcSlice))
	}

	// Nothing FairPlay-encrypted in the source → nothing should have changed.
	srcCrypt, err := macho.ReadEncryptionInfo(srcSlice)
	if err != nil || srcCrypt.Cryptid == 0 {
		if bytes.Equal(outData, srcSlice) {
			return ""
		}

		return "output differs from unencrypted source"
	}

	cryptidOff := srcCrypt.CryptidOffset
	cryptStart := srcCrypt.CryptOff
	cryptEnd := cryptStart + srcCrypt.CryptSize

	if cryptEnd > uint64(len(outData)) {
		return "crypt region exceeds file"
	}

	if !bytes.Equal(outData[:cryptidOff], srcSlice[:cryptidOff]) {
		return "bytes before cryptid differ"
	}

	if binary.LittleEndian.Uint32(outData[cryptidOff:cryptidOff+4]) != 0 {
		return "cryptid not zeroed"
	}

	if !bytes.Equal(outData[cryptidOff+4:cryptStart], srcSlice[cryptidOff+4:cryptStart]) {
		return "load-commands between cryptid and cryptoff differ"
	}

	if !bytes.Equal(outData[cryptEnd:], srcSlice[cryptEnd:]) {
		return "bytes after encrypted region differ (LINKEDIT/etc)"
	}

	outCrypt := outData[cryptStart:cryptEnd]

	if isAllZero(outCrypt) {
		return "crypt region is all zeros (decrypt produced no plaintext)"
	}

	if bytes.Equal(outCrypt, srcSlice[cryptStart:cryptEnd]) {
		return "crypt region byte-equal to source ciphertext (cryptid zeroed without decrypting)"
	}

	return ""
}

func isAllZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}

	return true
}
