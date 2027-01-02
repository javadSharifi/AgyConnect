package rtl

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/javadSharifi/AgyConnect/v2/internal/config"
)

const (
	asarIntegrityBlockSize = 4 * 1024 * 1024
	maxASARHeaderLen       = 64 * 1024 * 1024
	maxASARFileBytes       = 64 * 1024 * 1024
)

type asarIntegrity struct {
	Algorithm string   `json:"algorithm"`
	Hash      string   `json:"hash"`
	BlockSize int      `json:"blockSize"`
	Blocks    []string `json:"blocks"`
}

type asarEntry struct {
	Files      map[string]*asarEntry `json:"files,omitempty"`
	Size       int64                 `json:"size,omitempty"`
	Offset     string                `json:"offset,omitempty"`
	Unpacked   bool                  `json:"unpacked,omitempty"`
	Executable bool                  `json:"executable,omitempty"`
	Link       string                `json:"link,omitempty"`
	Integrity  *asarIntegrity        `json:"integrity,omitempty"`
}

// MarshalJSON preserves empty directories ("files":{}) and zero-size files ("size":0)
// that struct-tag omitempty would otherwise drop during ASAR repacking.
func (e asarEntry) MarshalJSON() ([]byte, error) {
	if e.Files != nil {
		if e.Unpacked {
			return json.Marshal(struct {
				Files    map[string]*asarEntry `json:"files"`
				Unpacked bool                  `json:"unpacked"`
			}{Files: e.Files, Unpacked: true})
		}
		return json.Marshal(struct {
			Files map[string]*asarEntry `json:"files"`
		}{Files: e.Files})
	}
	if e.Link != "" {
		return json.Marshal(struct {
			Link string `json:"link"`
		}{Link: e.Link})
	}
	return json.Marshal(struct {
		Size       int64          `json:"size"`
		Offset     string         `json:"offset,omitempty"`
		Unpacked   bool           `json:"unpacked,omitempty"`
		Executable bool           `json:"executable,omitempty"`
		Integrity  *asarIntegrity `json:"integrity,omitempty"`
	}{
		Size:       e.Size,
		Offset:     e.Offset,
		Unpacked:   e.Unpacked,
		Executable: e.Executable,
		Integrity:  e.Integrity,
	})
}

type asarArchive struct {
	root       *asarEntry
	dataOffset int64
	headerHash string
}

func parseASAR(path string) (*asarArchive, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open asar %q: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat asar %q: %w", path, err)
	}
	return parseASARReader(f, info.Size())
}

func parseASARReader(r io.ReadSeeker, fileSize int64) (*asarArchive, error) {
	var prefix [16]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, fmt.Errorf("read asar header prefix: %w", err)
	}
	sizePicklePayload := binary.LittleEndian.Uint32(prefix[0:4])
	headerSize := binary.LittleEndian.Uint32(prefix[4:8])
	headerStringSize := binary.LittleEndian.Uint32(prefix[8:12])
	jsonLen := binary.LittleEndian.Uint32(prefix[12:16])

	if sizePicklePayload != 4 {
		return nil, fmt.Errorf("unexpected asar pickle size %d", sizePicklePayload)
	}
	if headerSize < 8 || headerStringSize < 4 ||
		headerStringSize > maxASARHeaderLen+8 || headerSize > maxASARHeaderLen+12 ||
		headerStringSize > headerSize-4 || jsonLen > headerStringSize-4 {
		return nil, fmt.Errorf("invalid asar header dimensions: size=%d string=%d json=%d", headerSize, headerStringSize, jsonLen)
	}
	if jsonLen > maxASARHeaderLen {
		return nil, fmt.Errorf("asar header too large (%d bytes)", jsonLen)
	}
	dataOffset := int64(8) + int64(headerSize)
	if fileSize >= 0 && dataOffset > fileSize {
		return nil, fmt.Errorf("asar header exceeds file size: dataOffset=%d fileSize=%d", dataOffset, fileSize)
	}

	hdrBytes := make([]byte, jsonLen)
	if _, err := io.ReadFull(r, hdrBytes); err != nil {
		return nil, fmt.Errorf("read asar header json: %w", err)
	}
	var root asarEntry
	if err := json.Unmarshal(hdrBytes, &root); err != nil {
		return nil, fmt.Errorf("parse asar header json: %w", err)
	}
	if root.Files == nil {
		return nil, fmt.Errorf("invalid asar header: missing root files map")
	}

	sum := sha256.Sum256(hdrBytes)
	return &asarArchive{
		root:       &root,
		dataOffset: dataOffset,
		headerHash: hex.EncodeToString(sum[:]),
	}, nil
}

func splitASARPath(rel string) ([]string, error) {
	clean := strings.TrimPrefix(strings.ReplaceAll(rel, "\\", "/"), "/")
	if clean == "" {
		return nil, fmt.Errorf("empty asar path")
	}
	parts := strings.Split(clean, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("invalid asar path %q", rel)
		}
	}
	return parts, nil
}

func lookupASAREntry(root *asarEntry, rel string) (*asarEntry, error) {
	parts, err := splitASARPath(rel)
	if err != nil {
		return nil, err
	}
	cur := root
	for _, part := range parts {
		if cur.Files == nil {
			return nil, fmt.Errorf("asar path %q not found", rel)
		}
		next, ok := cur.Files[part]
		if !ok {
			return nil, fmt.Errorf("asar path %q not found", rel)
		}
		cur = next
	}
	return cur, nil
}

// ReadASARFile reads a single packed file from an Electron ASAR archive.
func ReadASARFile(asarPath, relPath string) ([]byte, error) {
	f, err := os.Open(asarPath)
	if err != nil {
		return nil, fmt.Errorf("open asar %q: %w", asarPath, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat asar %q: %w", asarPath, err)
	}
	fileSize := info.Size()
	arch, err := parseASARReader(f, fileSize)
	if err != nil {
		return nil, err
	}
	entry, err := lookupASAREntry(arch.root, relPath)
	if err != nil {
		return nil, err
	}
	if entry.Files != nil {
		return nil, fmt.Errorf("asar entry %q is a directory", relPath)
	}
	if entry.Unpacked {
		return nil, fmt.Errorf("asar entry %q is unpacked", relPath)
	}
	if entry.Link != "" {
		return nil, fmt.Errorf("asar entry %q is a symlink", relPath)
	}
	off, err := strconv.ParseInt(entry.Offset, 10, 64)
	if err != nil || off < 0 || entry.Size < 0 {
		return nil, fmt.Errorf("invalid offset/size for %q", relPath)
	}
	if entry.Size > maxASARFileBytes {
		return nil, fmt.Errorf("asar entry %q too large (%d bytes)", relPath, entry.Size)
	}
	if arch.dataOffset > math.MaxInt64-off || arch.dataOffset+off > math.MaxInt64-entry.Size {
		return nil, fmt.Errorf("asar entry %q offset/size overflow", relPath)
	}
	if arch.dataOffset+off+entry.Size > fileSize {
		return nil, fmt.Errorf("asar entry %q extends beyond archive (end=%d size=%d)", relPath, arch.dataOffset+off+entry.Size, fileSize)
	}
	if entry.Size == 0 {
		return []byte{}, nil
	}
	if _, err := f.Seek(arch.dataOffset+off, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek %q in asar: %w", relPath, err)
	}
	buf := make([]byte, entry.Size)
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, fmt.Errorf("read %q from asar: %w", relPath, err)
	}
	return buf, nil
}

func computeASARIntegrity(data []byte) *asarIntegrity {
	fullSum := sha256.Sum256(data)
	var blocks []string
	if len(data) == 0 {
		empty := sha256.Sum256(nil)
		blocks = []string{hex.EncodeToString(empty[:])}
	} else {
		for start := 0; start < len(data); start += asarIntegrityBlockSize {
			end := start + asarIntegrityBlockSize
			if end > len(data) {
				end = len(data)
			}
			bsum := sha256.Sum256(data[start:end])
			blocks = append(blocks, hex.EncodeToString(bsum[:]))
		}
	}
	return &asarIntegrity{
		Algorithm: "SHA256",
		Hash:      hex.EncodeToString(fullSum[:]),
		BlockSize: asarIntegrityBlockSize,
		Blocks:    blocks,
	}
}

type asarBlobSource struct {
	data      []byte // non-nil for updated/new entries
	origOff   int64  // offset relative to src.dataOffset when data == nil
	origSize  int64
	entryPath string
}

// PatchASARFiles atomically replaces or adds files inside asarPath and removes any
// paths listed in removePaths while preserving all unpacked, symlink, and untouched entries.
func PatchASARFiles(asarPath string, updates map[string][]byte, removePaths []string) error {
	src, err := os.Open(asarPath)
	if err != nil {
		return fmt.Errorf("open asar %q: %w", asarPath, err)
	}
	defer src.Close()

	info, err := src.Stat()
	if err != nil {
		return fmt.Errorf("stat asar %q: %w", asarPath, err)
	}
	srcSize := info.Size()
	arch, err := parseASARReader(src, srcSize)
	if err != nil {
		return err
	}

	// Clone updates with normalized slash paths.
	normUpdates := make(map[string][]byte, len(updates))
	for k, v := range updates {
		parts, err := splitASARPath(k)
		if err != nil {
			return err
		}
		normUpdates[strings.Join(parts, "/")] = v
	}

	for _, rel := range removePaths {
		parts, err := splitASARPath(rel)
		if err != nil {
			return err
		}
		deleteASAREntry(arch.root, parts)
	}

	// Apply updates to the metadata tree (creating intermediate dirs if needed).
	for rel, content := range normUpdates {
		parts, err := splitASARPath(rel)
		if err != nil {
			return err
		}
		cur := arch.root
		for _, dir := range parts[:len(parts)-1] {
			if cur.Files == nil {
				cur.Files = make(map[string]*asarEntry)
			}
			next, ok := cur.Files[dir]
			if !ok {
				next = &asarEntry{Files: make(map[string]*asarEntry)}
				cur.Files[dir] = next
			}
			if next.Files == nil {
				return fmt.Errorf("asar path conflict: %q is not a directory", dir)
			}
			cur = next
		}
		name := parts[len(parts)-1]
		existing := cur.Files[name]
		execFlag := false
		if existing != nil {
			if existing.Files != nil {
				return fmt.Errorf("asar path conflict: %q is a directory", rel)
			}
			execFlag = existing.Executable
		}
		cur.Files[name] = &asarEntry{
			Size:       int64(len(content)),
			Executable: execFlag,
			Integrity:  computeASARIntegrity(content),
		}
	}

	// Assign sequential offsets for packed files in deterministic sorted order.
	var blobs []asarBlobSource
	var nextOffset int64
	if err := walkAssignOffsets(arch.root, "", normUpdates, &blobs, &nextOffset); err != nil {
		return err
	}

	headerJSON, err := json.Marshal(arch.root)
	if err != nil {
		return fmt.Errorf("marshal asar header: %w", err)
	}
	if len(headerJSON) > maxASARHeaderLen {
		return fmt.Errorf("repacked asar header too large (%d bytes)", len(headerJSON))
	}
	headerBytes := buildASARHeaderFrame(headerJSON)

	dir := filepath.Dir(asarPath)
	tmp, err := os.CreateTemp(dir, ".agy-rtl-*.asar.tmp")
	if err != nil {
		return fmt.Errorf("create temp asar in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(headerBytes); err != nil {
		return fmt.Errorf("write temp asar header: %w", err)
	}

	buf := make([]byte, 256*1024)
	for _, b := range blobs {
		if b.data != nil {
			if _, err := tmp.Write(b.data); err != nil {
				return fmt.Errorf("write updated entry %q: %w", b.entryPath, err)
			}
			continue
		}
		if arch.dataOffset > math.MaxInt64-b.origOff || arch.dataOffset+b.origOff > math.MaxInt64-b.origSize || arch.dataOffset+b.origOff+b.origSize > srcSize {
			return fmt.Errorf("original entry %q extends beyond archive", b.entryPath)
		}
		if _, err := src.Seek(arch.dataOffset+b.origOff, io.SeekStart); err != nil {
			return fmt.Errorf("seek original entry %q: %w", b.entryPath, err)
		}
		n, err := io.CopyBuffer(tmp, io.LimitReader(src, b.origSize), buf)
		if err != nil {
			return fmt.Errorf("copy original entry %q: %w", b.entryPath, err)
		}
		if n != b.origSize {
			return fmt.Errorf("copy original entry %q: short copy (%d of %d bytes)", b.entryPath, n, b.origSize)
		}
	}

	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		return fmt.Errorf("chmod temp asar: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp asar: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp asar: %w", err)
	}

	// Quick structural and exact-size self-check before swapping into place.
	repacked, err := parseASAR(tmpPath)
	if err != nil {
		return fmt.Errorf("verify repacked asar: %w", err)
	}
	tmpInfo, err := os.Stat(tmpPath)
	if err != nil {
		return fmt.Errorf("stat repacked asar: %w", err)
	}
	if repacked.dataOffset > math.MaxInt64-nextOffset || tmpInfo.Size() != repacked.dataOffset+nextOffset {
		return fmt.Errorf("verify repacked asar size mismatch: got %d, want %d", tmpInfo.Size(), repacked.dataOffset+nextOffset)
	}
	// Close source before rename (important on Windows).
	_ = src.Close()
	if err := replaceFileAtomic(tmpPath, asarPath); err != nil {
		return fmt.Errorf("replace asar %q: %w", asarPath, err)
	}
	cleanup = false
	return nil
}

func deleteASAREntry(root *asarEntry, parts []string) {
	if len(parts) == 0 || root == nil || root.Files == nil {
		return
	}
	if len(parts) == 1 {
		delete(root.Files, parts[0])
		return
	}
	next := root.Files[parts[0]]
	if next != nil && next.Files != nil {
		deleteASAREntry(next, parts[1:])
	}
}

func walkAssignOffsets(node *asarEntry, prefix string, updates map[string][]byte, blobs *[]asarBlobSource, nextOffset *int64) error {
	keys := make([]string, 0, len(node.Files))
	for k := range node.Files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, name := range keys {
		child := node.Files[name]
		rel := name
		if prefix != "" {
			rel = prefix + "/" + name
		}
		if child.Files != nil {
			if err := walkAssignOffsets(child, rel, updates, blobs, nextOffset); err != nil {
				return err
			}
			continue
		}
		if child.Unpacked || child.Link != "" {
			continue
		}
		if updated, ok := updates[rel]; ok {
			n := int64(len(updated))
			if *nextOffset > math.MaxInt64-n {
				return fmt.Errorf("asar offset overflow at %q", rel)
			}
			child.Offset = strconv.FormatInt(*nextOffset, 10)
			child.Size = n
			*blobs = append(*blobs, asarBlobSource{
				data:      updated,
				entryPath: rel,
			})
			*nextOffset += n
			continue
		}
		origOff, err := strconv.ParseInt(child.Offset, 10, 64)
		if err != nil || origOff < 0 || child.Size < 0 {
			return fmt.Errorf("invalid offset/size for original entry %q", rel)
		}
		if *nextOffset > math.MaxInt64-child.Size {
			return fmt.Errorf("asar offset overflow at %q", rel)
		}
		child.Offset = strconv.FormatInt(*nextOffset, 10)
		*blobs = append(*blobs, asarBlobSource{
			origOff:   origOff,
			origSize:  child.Size,
			entryPath: rel,
		})
		*nextOffset += child.Size
	}
	return nil
}

// buildASARHeaderFrame wraps headerJSON in Chromium Pickle framing matching @electron/asar.
func buildASARHeaderFrame(headerJSON []byte) []byte {
	jsonLen := len(headerJSON)
	pad := (4 - (jsonLen % 4)) % 4
	headerStringSize := uint32(4 + jsonLen + pad)
	headerSize := headerStringSize + 4

	frame := make([]byte, 16+jsonLen+pad)
	binary.LittleEndian.PutUint32(frame[0:4], 4)
	binary.LittleEndian.PutUint32(frame[4:8], headerSize)
	binary.LittleEndian.PutUint32(frame[8:12], headerStringSize)
	binary.LittleEndian.PutUint32(frame[12:16], uint32(jsonLen))
	copy(frame[16:], headerJSON)
	return frame
}

func replaceFileAtomic(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// On Windows, Rename fails when dst already exists; use a unique swap path.
	swapTmp, err := os.CreateTemp(filepath.Dir(dst), ".agy-swap-*")
	if err != nil {
		return err
	}
	backup := swapTmp.Name()
	_ = swapTmp.Close()
	_ = os.Remove(backup)

	if err := os.Rename(dst, backup); err != nil {
		return err
	}
	if err := os.Rename(src, dst); err != nil {
		if rbErr := os.Rename(backup, dst); rbErr != nil {
			config.LogError("rtl", "rollback failed for %q (original preserved at %q): %v", dst, backup, rbErr)
			return fmt.Errorf("replace %q: %w (rollback failed: %v; original preserved at %q)", dst, err, rbErr, backup)
		}
		return err
	}
	_ = os.Remove(backup)
	return nil
}
