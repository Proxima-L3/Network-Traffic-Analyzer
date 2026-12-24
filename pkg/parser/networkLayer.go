package parser

import (
	"strconv"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type NetworkData struct {
	SrcIP string
	DstIP string
	TTL string
	Protocol string
}

func ExtractNetworkData(packet gopacket.Packet) NetworkData {
	// Extract source and destination IPs and IP version, TTL, and protocol from network data layer
	var nD NetworkData
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		nD.SrcIP, nD.DstIP, nD.TTL = ip.SrcIP.String(), ip.DstIP.String(), strconv.Itoa(int(ip.TTL))
	case *layers.IPv6:
		nD.SrcIP, nD.DstIP, nD.TTL = ip.SrcIP.String(), ip.DstIP.String(), strconv.Itoa(int(ip.HopLimit))
	default:
		nD.TTL = "unknown"
	}

	// Extract protocol used
	nD.Protocol = "unknown"
	if transport := packet.TransportLayer(); transport != nil {
		nD.Protocol = transport.LayerType().String()
	}

	return nD
}