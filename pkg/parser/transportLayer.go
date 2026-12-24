package parser

import (
	"fmt"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

type TransportData struct {
	SrcPort string
	DstPort string
	TCPFlags string
}

func ExtractTransportData(packet gopacket.Packet) TransportData {
	// Extract source and destination ports and TCP flags if they exist from transport data layer
	var tD TransportData
	switch transport := packet.TransportLayer().(type) {
	case *layers.TCP:
		tD.SrcPort, tD.DstPort = transport.SrcPort.String(), transport.DstPort.String()
		flagsList := []string{}
		flagBools := []bool{transport.NS, transport.CWR, transport.ECE, transport.URG, transport.ACK, transport.PSH, transport.RST, transport.SYN, transport.FIN}
		flagNames := []string{"NS", "CWR", "ECE", "URG", "ACK", "PSH", "RST", "SYN", "FIN"}
		i := 0
		for i < len(flagNames) {
			if flagBools[i] {
				flagsList = append(flagsList, fmt.Sprintf("%s", flagNames[i]))
			}
			i++
		}
		tD.TCPFlags = "[" + strings.Join(flagsList, " ") + "]"
	case *layers.UDP:
		tD.SrcPort, tD.DstPort = transport.SrcPort.String(), transport.DstPort.String()
	default:
		tD.SrcPort, tD.DstPort = "unknown", "unknown"
		tD.TCPFlags = "no TCP packets"
	}

	return tD
}