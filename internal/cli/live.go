package cli

import (
	"fmt"
	"os"
	"slices"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcap"
	"github.com/spf13/cobra"

	"github.com/Proxima-L3/Network-Traffic-Analyzer/internal/render"
	"github.com/Proxima-L3/Network-Traffic-Analyzer/pkg/netutil"
	"github.com/Proxima-L3/Network-Traffic-Analyzer/pkg/parser"
)

var (
	captureDuration time.Duration
	networkInterface string
	promiscuousMode bool
)

func init() {
	rootCmd.AddCommand(liveCaptureCmd)
	liveCaptureCmd.Flags().StringVarP(&networkInterface, "interface", "i", "null", "network interface from which to pull live captured packet data (required!)")
	liveCaptureCmd.Flags().DurationVarP(&captureDuration, "duration", "t", 0, "duration of live capture (duration or max-lines var is required). E.G. --duration 30s or 5m or 1h etc")
	liveCaptureCmd.Flags().IntVarP(&maxLines, "max-lines", "x", 0, "maximum number of output lines (duration or max-lines var is required)")
	liveCaptureCmd.Flags().StringSliceVarP(&displayLayers, "display-layers", "l", nil, "optionally display select layer tables (comma-separated): link,network,transport,application,metadata")
	liveCaptureCmd.Flags().BoolVarP(&promiscuousMode, "promiscuous-mode", "p", false, "optionally turn on promiscuous mode to catch all packets sent over the network instead of just those addressed to your machine: true or false")

	if err := liveCaptureCmd.MarkFlagRequired("interface"); err != nil {
		panic(err)
	}
	liveCaptureCmd.MarkFlagsOneRequired("duration", "max-lines")
}

var liveCaptureCmd = &cobra.Command{
	Use: "live-capture",
	Short: "Print live data over a specified period of time or packet lines",
	Long: `Command outputs tables organized by network layer of live packet data captured within a specified period of time or number of packet lines`,
	Args: cobra.ExactArgs(0),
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

		interfaceName, err := netutil.InterfaceNameFinder(networkInterface)
		if err != nil {
			return fmt.Errorf("%s : Issue with network interface input", err)
		}

		handle, err := pcap.OpenLive(interfaceName, 262144, promiscuousMode, pcap.BlockForever)
		if err != nil {
			return fmt.Errorf("%s : Issue retrieving packets", err)
		}
		defer handle.Close()

		packetSrc := gopacket.NewPacketSource(handle, handle.LinkType())

		// Initialize cli ui tables by tcp/ip layer and define table captions and headers
		tables := render.InitCLILayerTables(os.Stdout)

		counter := 0
		startTime := time.Now()
		for packet := range packetSrc.Packets() {
			// Check if user set maxlines of packets or duration of live capture has been reached and if so break from loop
			if maxLines > 0 && counter >= maxLines {
				break
			}
			if captureDuration > 0 && time.Since(startTime) >= captureDuration {
				break
			}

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
			ci := packet.Metadata().CaptureInfo
			pktSize, timeStamp := parser.ExtractPacketMetaData(ci)

			// Append all data for row into their own column cells
			tables.LinkLayerTable.Append([]string{srcMac, dstMac})
			tables.NetworkLayerTable.Append([]string{srcIP, dstIP, TTL, protocol})
			tables.TransportLayerTable.Append([]string{srcPort, dstPort, tcpFlags})
			tables.ApplicationLayerTable.Append([]string{DNSQNames, DNSAnswerData, method, pathResource, requestHost, userAgent, statusCode, contentType, tlsServerName})
			tables.MetaDataLayerTable.Append([]string{pktSize, timeStamp})


			counter++
		}

		// Render requested CLI Layers in separate tables
		render.RenderCLILayerTables(tables, displayLayers)

		return nil
	},
}