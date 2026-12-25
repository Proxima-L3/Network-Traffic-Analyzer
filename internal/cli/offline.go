package cli

import (
	"fmt"
	"io"
	"log"
	"os"
	"slices"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/spf13/cobra"

	"github.com/Proxima-L3/Network-Traffic-Analyzer/internal/render"
	"github.com/Proxima-L3/Network-Traffic-Analyzer/pkg/parser"
)

var (
	maxLines int
	displayLayers []string
)

func init() {
	rootCmd.AddCommand(offlineAnalyzerCmd)
	offlineAnalyzerCmd.Flags().IntVarP(&maxLines, "max-lines", "x", 0, "maximum number of output lines")
	offlineAnalyzerCmd.Flags().StringSliceVarP(&displayLayers, "display-layers", "l", nil, "optionally display select layer tables (comma-separated): link,network,transport,application,metadata")
}

var offlineAnalyzerCmd = &cobra.Command{
  Use:   "local-file",
  Short: "Print file's packet IPs & protocols",
  Long:  `Command outputs the source and destination IPs & protocols for each packet in chosen .pcapng file`,
  Args: cobra.ExactArgs(1),
  PreRunE: func(cmd *cobra.Command, args []string) error {
	layersSlice := []string{"link", "network", "transport", "application", "metadata"}
	for _, value := range displayLayers {
		if !slices.Contains(layersSlice, value) {
			return fmt.Errorf("Display layer \"%s\" is not a valid input", value)
		}
	}
	return nil
  },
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

	// Initialize cli ui tables by tcp/ip layer and define table captions and headers
	tables := render.InitCLILayerTables(os.Stdout)
	

	// Iterate through saved file data one packet at a time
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
		srcMac, dstMac := parser.ExtractEthernetData(packet)

		// Extract source and destination IPs and IP version, TTL, and protocol from network data layer
		networkData := parser.ExtractNetworkData(packet)
		srcIP := networkData.SrcIP
		dstIP := networkData.DstIP
		TTL := networkData.TTL
		protocol := networkData.Protocol

		// Extract source and destination ports and TCP flags if they exist from transport data layer
		transportData := parser.ExtractTransportData(packet)
		srcPort := transportData.SrcPort
		dstPort := transportData.DstPort
		tcpFlags := transportData.TCPFlags

		// Extract DNS query & answer domain names & IPs from application data layer
		DNSQNames, DNSAnswerData := parser.ExtractDNSData(packet)

		// Extract HTTP method/URL/host/agent/statusCode/contentType from application data layer
		httpData := parser.ExtractHTTPData(packet)
		method := httpData.Method
		pathResource := httpData.Path
		requestHost := httpData.Host
		userAgent := httpData.Agent
		statusCode := httpData.StatusCode
		contentType := httpData.ContentType

		// Extract TLS/SSL handshake info (SNI) (for now just server name) from application data layer
		tlsServerName := parser.ExtractHTTPSData(packet)

		// Extract packet size and timestamp from packet meta data
		pktSize, timeStamp := parser.ExtractPacketMetaData(ci)

		// Append all data for row into their own column cells
		tables.LinkLayerTable.Append([]string{srcMac, dstMac})
		tables.NetworkLayerTable.Append([]string{srcIP, dstIP, TTL, protocol})
		tables.TransportLayerTable.Append([]string{srcPort, dstPort, tcpFlags})
		tables.ApplicationLayerTable.Append([]string{DNSQNames, DNSAnswerData, method, pathResource, requestHost, userAgent, statusCode, contentType, tlsServerName})
		tables.MetaDataLayerTable.Append([]string{pktSize, timeStamp})
		
		if maxLines > 0 {
			counter++
		}
	}

	// Render requested CLI Layers in separate tables
	render.RenderCLILayerTables(tables, displayLayers)

	return nil
	},
}