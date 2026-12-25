package capture

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/darkace1998/FlowLens/internal/model"
)

// pcapMagic is the PCAP file magic number (little-endian, microsecond resolution).
const pcapMagic = 0xa1b2c3d4

// pcapVersionMajor is the PCAP major version.
const pcapVersionMajor = 2

// pcapVersionMinor is the PCAP minor version.
const pcapVersionMinor = 4

// linkTypeEthernet is the PCAP link-layer type for Ethernet.
const linkTypeEthernet = 1

// ErrPcapWriterClosed is returned when writing to a writer that has been closed.
var ErrPcapWriterClosed = errors.New("pcap: writer closed")

// PcapWriter writes packets to a PCAP file with optional size-based rotation.
type PcapWriter struct {
	mu        sync.Mutex
	dir       string
	prefix    string
	snapLen   uint32
	maxBytes  int64 // max file size in bytes before rotation (0 = no limit)
	maxFiles  int   // max number of PCAP files to keep (0 = no limit)
	file      *os.File
	closed    bool
	written   int64
	pktCount  int64
	startTime time.Time
}

// NewPcapWriter creates a PCAP writer that stores files in dir with the given prefix.
func NewPcapWriter(dir, prefix string, snapLen uint32, maxSizeMB, maxFiles int) (*PcapWriter, error) {
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, fmt.Errorf("pcap: create dir: %w", err)
	}

	pw := &PcapWriter{
		dir:      dir,
		prefix:   prefix,
		snapLen:  snapLen,
		maxBytes: int64(maxSizeMB) * 1024 * 1024,
		maxFiles: maxFiles,
	}

	return pw, nil
}

// openNewFile creates a new PCAP file with a timestamp-based name and writes the global header.
func (pw *PcapWriter) openNewFile() error {
	if pw.closed {
		return ErrPcapWriterClosed
	}
	if pw.file != nil {
		_ = pw.file.Close() // nolint:errcheck // error ignored on rotation
		pw.file = nil       // if opening fails below, the next write retries
	}

	// Nanosecond resolution so two rotations in the same second get distinct
	// file names.
	ts := time.Now().Format("20060102-150405.000000000")
	name := fmt.Sprintf("%s_%s.pcap", pw.prefix, ts)
	path := filepath.Join(pw.dir, name)

	// Captured traffic is sensitive: keep it readable by the owner only.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("pcap: create file: %w", err)
	}

	// Write PCAP global header (24 bytes).
	if err := pw.writeGlobalHeader(f); err != nil {
		_ = f.Close()       // nolint:errcheck // error ignored in cleanup path
		_ = os.Remove(path) // nolint:errcheck // error ignored in cleanup path
		return err
	}

	pw.file = f
	pw.written = 24 // global header size
	pw.startTime = time.Now()
	return nil
}

// writeGlobalHeader writes the 24-byte PCAP global header.
func (pw *PcapWriter) writeGlobalHeader(w io.Writer) error {
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr[0:4], pcapMagic)
	binary.LittleEndian.PutUint16(hdr[4:6], pcapVersionMajor)
	binary.LittleEndian.PutUint16(hdr[6:8], pcapVersionMinor)
	// thiszone, sigfigs = 0
	binary.LittleEndian.PutUint32(hdr[16:20], pw.snapLen)
	binary.LittleEndian.PutUint32(hdr[20:24], linkTypeEthernet)
	_, err := w.Write(hdr)
	return err
}

// WritePacket writes a single packet record to the PCAP file.
// It handles file rotation when maxBytes is exceeded.
func (pw *PcapWriter) WritePacket(data []byte, ts time.Time) error {
	pw.mu.Lock()
	defer pw.mu.Unlock()

	if pw.closed {
		return ErrPcapWriterClosed
	}

	if pw.file == nil {
		if err := pw.openNewFile(); err != nil {
			return err
		}
	}

	// Rotate if the file exceeds the max size.
	recLen := 16 + len(data)
	if pw.maxBytes > 0 && pw.written+int64(recLen) > pw.maxBytes {
		if err := pw.openNewFile(); err != nil {
			return err
		}
		pw.pruneOldFiles()
	}

	// Truncate to snapLen.
	capturedLen := len(data)
	if uint32(capturedLen) > pw.snapLen {
		capturedLen = int(pw.snapLen)
	}

	// Write PCAP packet record header (16 bytes).
	hdr := make([]byte, 16)
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(ts.Unix()))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(ts.Nanosecond()/1000)) // microseconds
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(capturedLen))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(data)))

	if _, err := pw.file.Write(hdr); err != nil {
		return fmt.Errorf("pcap: write pkt header: %w", err)
	}
	if _, err := pw.file.Write(data[:capturedLen]); err != nil {
		return fmt.Errorf("pcap: write pkt data: %w", err)
	}

	pw.written += int64(16 + capturedLen)
	pw.pktCount++
	return nil
}

// Close closes the current PCAP file.
func (pw *PcapWriter) Close() error {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	pw.closed = true
	if pw.file != nil {
		err := pw.file.Close()
		pw.file = nil
		return err
	}
	return nil
}

// Stats returns the number of packets written and the current file size.
func (pw *PcapWriter) Stats() (packets int64, bytes int64) {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	return pw.pktCount, pw.written
}

// pruneOldFiles removes old PCAP files if maxFiles is exceeded.
func (pw *PcapWriter) pruneOldFiles() {
	if pw.maxFiles <= 0 {
		return
	}

	files, err := filepath.Glob(filepath.Join(pw.dir, pw.prefix+"_*.pcap"))
	if err != nil {
		return
	}

	if len(files) <= pw.maxFiles {
		return
	}

	// Sort by name (timestamp-based) ascending — oldest first.
	sort.Strings(files)

	// Remove excess files (oldest).
	toRemove := len(files) - pw.maxFiles
	for i := 0; i < toRemove; i++ {
		_ = os.Remove(files[i]) // nolint:errcheck // error ignored, best effort cleanup
	}
}

// ListPcapFiles returns a list of PCAP files in the capture directory.
func ListPcapFiles(dir string) ([]PcapFileInfo, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	files := make([]PcapFileInfo, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pcap") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		files = append(files, PcapFileInfo{
			Name:    e.Name(),
			Size:    info.Size(),
			ModTime: info.ModTime(),
		})
	}

	// Sort by modification time descending — newest first.
	sort.Slice(files, func(i, j int) bool {
		return files[i].ModTime.After(files[j].ModTime)
	})

	return files, nil
}

// PcapFileInfo describes a PCAP file on disk.
type PcapFileInfo struct {
	Name    string
	Size    int64
	ModTime time.Time
}

// pcapMagicNano is the PCAP file magic number for nanosecond resolution.
const pcapMagicNano = 0xa1b23c4d

// pcapMagicBE is the big-endian PCAP magic (microsecond resolution).
const pcapMagicBE = 0xd4c3b2a1

// pcapMagicNanoBE is the big-endian PCAP magic (nanosecond resolution).
const pcapMagicNanoBE = 0x4d3cb2a1

// pcapngMagic is the pcapng Section Header Block type.
const pcapngMagic = 0x0a0d0d0a

// maxPcapFlows caps how many packets are imported from one file. Every packet
// becomes a flow record in memory, many times its size on disk.
const maxPcapFlows = 500_000

// ErrPcapTruncated is returned together with the flows read so far when a file
// holds more packets than can be imported.
var ErrPcapTruncated = fmt.Errorf("pcap: file has more than %d packets, the rest was not imported", maxPcapFlows)

// ReadPcapFlows reads a PCAP file and decodes each Ethernet frame into a
// model.Flow using the same decoder as live packet capture. It returns the
// decoded flows and any error encountered during reading.
func ReadPcapFlows(r io.Reader) ([]model.Flow, error) {
	// Wrap with a buffered reader for efficient small reads (16-24 byte
	// headers) especially when reading directly from a streaming source
	// such as a multipart upload.
	br := bufio.NewReaderSize(r, 64*1024)

	// Read global header (24 bytes).
	var ghdr [24]byte
	if _, err := io.ReadFull(br, ghdr[:]); err != nil {
		return nil, fmt.Errorf("pcap: read global header: %w", err)
	}

	magic := binary.LittleEndian.Uint32(ghdr[0:4])
	var nanoRes bool
	var byteOrder binary.ByteOrder = binary.LittleEndian
	switch magic {
	case pcapMagic:
		// little-endian, microsecond resolution
	case pcapMagicNano:
		nanoRes = true
	case pcapMagicBE:
		byteOrder = binary.BigEndian
	case pcapMagicNanoBE:
		byteOrder = binary.BigEndian
		nanoRes = true
	case pcapngMagic:
		return nil, fmt.Errorf("pcap: file is in pcapng format which is not supported - please re-export as classic pcap (e.g. in Wireshark: File -> Save As -> select \"Wireshark/... - pcap\")")
	default:
		return nil, fmt.Errorf("pcap: bad magic 0x%08x (expected pcap format)", magic)
	}

	// snapLen from global header (bytes 16..20) — informational.
	_ = byteOrder.Uint32(ghdr[16:20])
	linkType := byteOrder.Uint32(ghdr[20:24])
	if linkType != linkTypeEthernet {
		return nil, fmt.Errorf("pcap: unsupported link type %d (only Ethernet supported)", linkType)
	}

	var flows []model.Flow

	// pcapMaxCapturedLen is a sane upper bound on captured packet length to
	// prevent a crafted PCAP from triggering a huge allocation (OOM/DoS).
	const pcapMaxCapturedLen = 65535

	var phdr [16]byte
	buf := make([]byte, pcapMaxCapturedLen) // reused; the decoder copies what it keeps
	for {
		// Read packet record header (16 bytes).
		if _, err := io.ReadFull(br, phdr[:]); err != nil {
			if err == io.EOF {
				break
			}
			return flows, fmt.Errorf("pcap: read packet header: %w", err)
		}

		tsSec := byteOrder.Uint32(phdr[0:4])
		tsFrac := byteOrder.Uint32(phdr[4:8])
		capturedLen := byteOrder.Uint32(phdr[8:12])
		// origLen at phdr[12:16] — not needed.

		if capturedLen > pcapMaxCapturedLen {
			return flows, fmt.Errorf("pcap: captured length %d exceeds maximum %d", capturedLen, pcapMaxCapturedLen)
		}

		var ts time.Time
		if nanoRes {
			ts = time.Unix(int64(tsSec), int64(tsFrac))
		} else {
			ts = time.Unix(int64(tsSec), int64(tsFrac)*1000) // µs → ns
		}

		// Read packet data.
		pktData := buf[:capturedLen]
		if _, err := io.ReadFull(br, pktData); err != nil {
			return flows, fmt.Errorf("pcap: read packet data: %w", err)
		}

		if f, ok := decodeEthernet(pktData, ts); ok {
			if len(flows) >= maxPcapFlows {
				return flows, ErrPcapTruncated
			}
			flows = append(flows, f)
		}
	}

	return flows, nil
}
