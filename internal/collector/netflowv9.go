package collector

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/darkace1998/FlowLens/internal/model"
)

// nfv9HeaderSize is the size of the NetFlow v9 packet header in bytes.
const nfv9HeaderSize = 20

// minDataSetID is the first set/template ID available for data records; lower
// values are reserved in both NetFlow v9 and IPFIX.
const minDataSetID = 256

// DecodeNetFlowV9 decodes a raw NetFlow v9 UDP payload into a slice of Flow records.
// The template cache is used to store and look up templates. exporterIP is the
// source address of the UDP packet.
func DecodeNetFlowV9(data []byte, exporterIP net.IP, cache *TemplateCache) ([]model.Flow, error) {
	if len(data) < nfv9HeaderSize {
		return nil, fmt.Errorf("packet too short for NetFlow v9 header: %d bytes", len(data))
	}

	version := binary.BigEndian.Uint16(data[0:2])
	if version != 9 {
		return nil, fmt.Errorf("expected NetFlow version 9, got %d", version)
	}

	// data[2:4] is the record count and data[12:16] the sequence number;
	// neither is needed to walk the packet.
	hdr := exportHeader{
		exporterIP: exporterIP,
		sysUptime:  binary.BigEndian.Uint32(data[4:8]),
		hasUptime:  true,
		exportTime: time.Unix(int64(binary.BigEndian.Uint32(data[8:12])), 0),
	}
	sourceID := binary.BigEndian.Uint32(data[16:20])

	var flows []model.Flow
	offset := nfv9HeaderSize

	for offset+4 <= len(data) {
		flowSetID := binary.BigEndian.Uint16(data[offset : offset+2])
		flowSetLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))

		if flowSetLen < 4 || offset+flowSetLen > len(data) {
			break // malformed or truncated
		}
		setData := data[offset+4 : offset+flowSetLen]

		// FlowSet 0 holds templates and 1 options templates (not used).
		if flowSetID == 0 {
			parseNFV9Templates(setData, exporterIP, sourceID, cache)
		} else if flowSetID >= minDataSetID {
			tmpl := cache.get(newTemplateKey(exporterIP, sourceID, flowSetID))
			flows = append(flows, decodeDataRecords(setData, tmpl, hdr)...)
		}

		// RFC 3954: flowSetLen already includes any padding bytes for
		// 4-byte alignment, so no additional padding adjustment is needed.
		offset += flowSetLen
	}

	return flows, nil
}

// parseNFV9Templates parses a Template FlowSet and stores templates in the cache.
func parseNFV9Templates(data []byte, exporterIP net.IP, sourceID uint32, cache *TemplateCache) {
	offset := 0
	for offset+4 <= len(data) {
		templateID := binary.BigEndian.Uint16(data[offset : offset+2])
		fieldCount := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4

		if offset+fieldCount*4 > len(data) {
			break
		}

		fields := make([]templateField, fieldCount)
		for i := range fields {
			fields[i] = templateField{
				ID:     binary.BigEndian.Uint16(data[offset : offset+2]),
				Length: binary.BigEndian.Uint16(data[offset+2 : offset+4]),
			}
			offset += 4
		}

		if templateID >= minDataSetID {
			cache.store(newTemplateKey(exporterIP, sourceID, templateID), fields)
		}
	}
}
