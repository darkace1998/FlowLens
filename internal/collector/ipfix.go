package collector

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/darkace1998/FlowLens/internal/model"
)

const (
	// ipfixHeaderSize is the size of the IPFIX message header in bytes (RFC 7011 §3.1).
	ipfixHeaderSize = 16
	// ipfixTemplateSetID identifies a Template Set. Set 3 holds options
	// templates, which are not used.
	ipfixTemplateSetID = 2
	// ipfixEnterpriseBit marks an enterprise-specific element in a template.
	ipfixEnterpriseBit = 0x8000
)

// DecodeIPFIX decodes a raw IPFIX UDP payload into a slice of Flow records.
// The template cache is used to store and look up templates. exporterIP is the
// source address of the UDP packet.
func DecodeIPFIX(data []byte, exporterIP net.IP, cache *TemplateCache) ([]model.Flow, error) {
	if len(data) < ipfixHeaderSize {
		return nil, fmt.Errorf("packet too short for IPFIX header: %d bytes", len(data))
	}

	version := binary.BigEndian.Uint16(data[0:2])
	if version != 10 {
		return nil, fmt.Errorf("expected IPFIX version 10, got %d", version)
	}

	msgLen := int(binary.BigEndian.Uint16(data[2:4]))
	hdr := exportHeader{
		exporterIP: exporterIP,
		exportTime: time.Unix(int64(binary.BigEndian.Uint32(data[4:8])), 0),
	}
	obsDomainID := binary.BigEndian.Uint32(data[12:16])

	if msgLen < ipfixHeaderSize || msgLen > len(data) {
		msgLen = len(data)
	}

	var flows []model.Flow
	offset := ipfixHeaderSize

	for offset+4 <= msgLen {
		setID := binary.BigEndian.Uint16(data[offset : offset+2])
		setLen := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))

		if setLen < 4 || offset+setLen > msgLen {
			break
		}
		setData := data[offset+4 : offset+setLen]

		if setID == ipfixTemplateSetID {
			parseIPFIXTemplates(setData, exporterIP, obsDomainID, cache)
		} else if setID >= minDataSetID {
			tmpl := cache.get(newTemplateKey(exporterIP, obsDomainID, setID))
			flows = append(flows, decodeDataRecords(setData, tmpl, hdr)...)
		}

		offset += setLen
	}

	return flows, nil
}

// parseIPFIXTemplates parses an IPFIX Template Set and stores templates in the
// cache. A template with no fields withdraws the earlier definition.
func parseIPFIXTemplates(data []byte, exporterIP net.IP, obsDomainID uint32, cache *TemplateCache) {
	offset := 0
	for offset+4 <= len(data) {
		templateID := binary.BigEndian.Uint16(data[offset : offset+2])
		fieldCount := int(binary.BigEndian.Uint16(data[offset+2 : offset+4]))
		offset += 4

		if fieldCount > (len(data)-offset)/4 {
			return // truncated
		}

		fields := make([]templateField, fieldCount)
		for i := range fields {
			if offset+4 > len(data) {
				return
			}
			rawID := binary.BigEndian.Uint16(data[offset : offset+2])
			fields[i] = templateField{
				ID:     rawID &^ ipfixEnterpriseBit,
				Length: binary.BigEndian.Uint16(data[offset+2 : offset+4]),
			}
			offset += 4

			if rawID&ipfixEnterpriseBit != 0 {
				if offset+4 > len(data) {
					return
				}
				fields[i].IsEnterprise = true
				fields[i].EnterpriseNum = binary.BigEndian.Uint32(data[offset : offset+4])
				offset += 4
			}
		}

		if templateID >= minDataSetID {
			cache.store(newTemplateKey(exporterIP, obsDomainID, templateID), fields)
		}
	}
}
