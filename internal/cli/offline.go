package cli

import (
	"fmt"
	"io"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/spf13/cobra"
)

var maxLines int

func init() {
  rootCmd.AddCommand(offlineAnalyzerCmd)
  offlineAnalyzerCmd.Flags().IntVarP(&maxLines, "max-lines", "x", 0, "maximum number of output lines")
}

var offlineAnalyzerCmd = &cobra.Command{
  Use:   "local-file",
  Short: "Print file's packet IPs & protocols",
  Long:  `Command outputs the source and destination IPs & protocols for each packet in chosen .pcapng file`,
  Args: cobra.ExactArgs(1),
  RunE: func(cmd *cobra.Command, args []string) error {
	
	counter := 0
	
	// Save pcapng file data
	dir := args[0]
	file, err := os.Open(dir)
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()

	read, err := pcapgo.NewNgReader(file, pcapgo.DefaultNgReaderOptions)
	if err != nil {
		log.Fatal(err)
	}

	// Iterate through saved file data one packet at a time
	fmt.Println("Source Mac,		Destination MAC,		Source IP,		Destination IP,		TTL,	Protocol,	Source Port,	Destination Port,	TCP Flags,		Packet Size,	& Timestamp    for each packet:\n")
	for maxLines > counter || maxLines == 0 {
		data, ci, err := read.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Fatal(err)
		}

		
		packet := gopacket.NewPacket(data, read.LinkType(), gopacket.Default)
		
		// Extract mac address info from ethernet link layer
		var srcMac, dstMac string
		switch layer:= packet.LinkLayer().(type) {
		case *layers.Ethernet:
			srcMac, dstMac = layer.SrcMAC.String(), layer.DstMAC.String()
		default:
			srcMac, dstMac = "unknown", "unknown"
		}

		// Extract source and destination IPs and IP version
		var srcIP, dstIP, TTL string
		switch ip := packet.NetworkLayer().(type) {
		case *layers.IPv4:
			srcIP, dstIP, TTL = ip.SrcIP.String(), ip.DstIP.String(), strconv.Itoa(int(ip.TTL))
		case *layers.IPv6:
			srcIP, dstIP, TTL = ip.SrcIP.String(), ip.DstIP.String(), strconv.Itoa(int(ip.HopLimit))
		default:
			TTL = "unknown"
			continue
		}
		
		// Extract protocol used
		protocol := "unknown"
		if transport := packet.TransportLayer(); transport != nil {
			protocol = transport.LayerType().String()
		}

		// Extract source and destination ports
		srcPort, dstPort := "unknown", "unknown"
		tcpFlags := "no TCP packets"
		switch transport := packet.TransportLayer().(type) {
		case *layers.TCP:
			srcPort, dstPort = transport.SrcPort.String(), transport.DstPort.String()
			flagsList := []string{}
			flagBools := []bool{transport.NS, transport.CWR, transport.ECE, transport.URG, transport.ACK, transport.PSH, transport.RST, transport.SYN, transport.FIN}
			flagNames := []string{"NS", "CWR", "ECE", "URG", "ACK", "PSH", "RST", "SYN", "FIN"}
			i := 0
			for i < len(flagNames) {
				if flagBools[i] {
					flagsList = append(flagsList, fmt.Sprintf("%s,", flagNames[i]))
				}
				i++
			}
			tcpFlags = strings.Join(flagsList, ", ")
			// if len(tcpFlags) == 0 {
			// 	tcpFlags := "no TCP packets"
			// }
		case *layers.UDP:
			srcPort, dstPort = transport.SrcPort.String(), transport.DstPort.String()
		default:
			break
		}

		

		// Extract packet size and timestamp
		pktSize := strconv.Itoa(ci.CaptureLength)
		timeStamp := ci.Timestamp.String()

		
		fmt.Printf("%s	->	%s		%s	->	%s		%s	%s	%s	->	%s	%s		%s	%s\n", srcMac, dstMac, srcIP, dstIP, TTL, protocol, srcPort, dstPort, tcpFlags, pktSize, timeStamp)
		
		if maxLines > 0 {
			counter++
		}
	}

	return nil
  },
}