package parser

import (
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func ExtractEthernetData(packet gopacket.Packet) (string, string) {
	// Extract mac address info from ethernet link layer
	var srcMac, dstMac string
	switch link:= packet.LinkLayer().(type) {
	case *layers.Ethernet:
		srcMac, dstMac = link.SrcMAC.String(), link.DstMAC.String()
	default:
		srcMac, dstMac = "unknown", "unknown"
	}
	return srcMac, dstMac
}