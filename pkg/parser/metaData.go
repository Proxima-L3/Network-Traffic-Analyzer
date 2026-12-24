package parser

import (
	"strconv"

	"github.com/gopacket/gopacket"
)

func ExtractPacketMetaData(ci gopacket.CaptureInfo) (string, string) {
	// Extract packet size and timestamp from packet meta data
	pktSize := strconv.Itoa(ci.CaptureLength)
	timeStamp := ci.Timestamp.String()

	return pktSize, timeStamp
}