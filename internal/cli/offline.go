package cli

import (
	"fmt"
	"io"
	"log"
	"os"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/tw"
	"github.com/spf13/cobra"

	"github.com/Proxima-L3/Network-Traffic-Analyzer/pkg/parser"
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

	// Initialize cli ui tables by tcp/ip layer and define table captions and headers
	linkLayerTable := tablewriter.NewWriter(os.Stdout)
	networkLayerTable := tablewriter.NewWriter(os.Stdout)
	transportLayerTable := tablewriter.NewWriter(os.Stdout)
	applicationLayerTable := tablewriter.NewWriter(os.Stdout)
	metaDataLayerTable := tablewriter.NewWriter(os.Stdout)

	linkLayerTable.Caption(tw.Caption{Text: "Link Layer", Spot: tw.SpotTopCenter})
	linkLayerTable.Header([]string{"Source Mac", "Destination MAC"})

	networkLayerTable.Caption(tw.Caption{Text: "Network Layer", Spot: tw.SpotTopCenter})
	networkLayerTable.Header([]string{"Source IP", "Destination IP", "TTL", "Protocol"})
	
	transportLayerTable.Caption(tw.Caption{Text: "Transport Layer", Spot: tw.SpotTopCenter})
	transportLayerTable.Header([]string{"Source Port", "Destination Port", "TCP Flags"})
	
	applicationLayerTable.Caption(tw.Caption{Text: "Application Layer", Spot: tw.SpotTopCenter})
	applicationLayerTable.Header([]string{"DNS Domain Name", "DNS Response Data", "HTTP Action", "Requested Resource", "Request Destination", "Requesting Agent", "Status Code", "Content Type", "TLS Server Name"})

	metaDataLayerTable.Caption(tw.Caption{Text: "Meta Data", Spot: tw.SpotTopCenter})
	metaDataLayerTable.Header([]string{"Packet Size", "Timestamp"})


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
		linkLayerTable.Append([]string{srcMac, dstMac})
		networkLayerTable.Append([]string{srcIP, dstIP, TTL, protocol})
		transportLayerTable.Append([]string{srcPort, dstPort, tcpFlags})
		applicationLayerTable.Append([]string{DNSQNames, DNSAnswerData, method, pathResource, requestHost, userAgent, statusCode, contentType, tlsServerName})
		metaDataLayerTable.Append([]string{pktSize, timeStamp})
		
		if maxLines > 0 {
			counter++
		}
	}
	fmt.Println("\n\n")
	linkLayerTable.Render()
	fmt.Println("\n")
	networkLayerTable.Render()
	fmt.Println("\n")
	transportLayerTable.Render()
	fmt.Println("\n")
	applicationLayerTable.Render()
	fmt.Println("\n")
	metaDataLayerTable.Render()
	fmt.Println("\n")

	return nil
	},
}