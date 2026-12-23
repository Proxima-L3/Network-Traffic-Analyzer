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
	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/tw"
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
		var srcMac, dstMac string
		switch link:= packet.LinkLayer().(type) {
		case *layers.Ethernet:
			srcMac, dstMac = link.SrcMAC.String(), link.DstMAC.String()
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
					flagsList = append(flagsList, fmt.Sprintf("%s", flagNames[i]))
				}
				i++
			}
			tcpFlags = "[" + strings.Join(flagsList, " ") + "]"
		case *layers.UDP:
			srcPort, dstPort = transport.SrcPort.String(), transport.DstPort.String()
		default:
			break
		}

		// Extract DNS query & answer domain names & IPs
		DNSQNames := "null"
		DNSAnswerData := "null	null	null"
		if application := packet.Layer(layers.LayerTypeDNS); application != nil {
			dns := application.(*layers.DNS)
			qNames := []string{}
			aNames := []string{}
			aTypes := []string{}
			aTypeValues := []string{}
			for _, q := range dns.Questions {
				qNames = append(qNames, fmt.Sprintf("%s", string(q.Name)))
			}
			DNSQNames = strings.Join(qNames, " ")
			if dns.QR {
				for _, a := range dns.Answers {
					aNames = append(aNames, fmt.Sprintf("%s", string(a.Name)))
					switch a.Type {
					case layers.DNSTypeA:
						aTypes = append(aTypes, fmt.Sprintf("%s", a.Type.String()))
						aTypeValues = append(aTypeValues, fmt.Sprintf("%s", a.IP.String()))
					case layers.DNSTypeAAAA:
						aTypes = append(aTypes, fmt.Sprintf("%s", a.Type.String()))
						aTypeValues = append(aTypeValues, fmt.Sprintf("%s", a.IP.String()))
					case layers.DNSTypeCNAME:
						aTypes = append(aTypes, fmt.Sprintf("%s", a.Type.String()))
						aTypeValues = append(aTypeValues, fmt.Sprintf("%s", string(a.CNAME)))
					default:
						aTypes = append(aTypes, fmt.Sprintf("%s", a.Type.String()))
						aTypeValues = append(aTypeValues, fmt.Sprintf("%s", string(a.Data)))
					}
				}
				DNSAnswerData = ""
				for i := 0; i < len(aNames); i++ {
					DNSAnswerData += fmt.Sprintf("%s\n %s\n %s\n, ", aNames[i], aTypes[i], aTypeValues[i])
				}
			}
		}
		
		// Extract HTTP method/URL/host/agent/statusCode/contentType
		method := "unknown"
		pathResource := "unknown"
		requestHost := "unknown"
		userAgent := "unknown"
		statusCode := "unknown"
		contentType := "unknown"
		if application := packet.ApplicationLayer(); application != nil {
			payload := string(application.Payload())

			possibleMethods := []string{"GET", "POST", "PUT", "DELETE", "HEAD", "PATCH"}
			for _, prefix := range possibleMethods {
				if strings.HasPrefix(payload, prefix) {
					lines := strings.Split(payload, "\r\n")

					firstLine := strings.Split(lines[0], " ")
					method = firstLine[0]
					pathResource = firstLine[1]

					for _, line := range lines {
						if host, found := strings.CutPrefix(line, "Host: "); found {
							requestHost = host
						} else if agent, found := strings.CutPrefix(line, "User-Agent: "); found {
							userAgent = agent
						}
					}
				}
			}
			
			if strings.HasPrefix(payload, "HTTP/") {
				lines := strings.Split(payload, "\r\n")

				firstLine := strings.Split(lines[0], " ")
				statusCode = firstLine[1]

				for _, line := range lines {
					if content, found := strings.CutPrefix(line, "Content-Type: "); found {
						contentType = content
					}
				}
			}
		}
		
		// Extract TLS/SSL handshake info (SNI) (for now just server name)
		tlsServerName := "not found"
		if application := packet.ApplicationLayer(); application != nil {
			payload := application.Payload()

			if len(payload) >= 6 && payload[0] == 0x16 && payload[5] == 0x01 {
				pos := 43
				sessionIDLen := int(payload[pos])
				pos += sessionIDLen + 1
				cipherSuitesListLen := int(payload[pos])<<8 | int(payload[pos+1])
				pos += cipherSuitesListLen + 2
				compMethodsLen := int(payload[pos])
				pos += compMethodsLen + 1
				extensionsLen := int(payload[pos])<<8 | int(payload[pos+1])
				pos += 2
				
				extensionEnd := pos + extensionsLen
				for pos < extensionEnd {
					extensionType := int(payload[pos])<<8 | int(payload[pos+1])
					pos += 2
					extensionLen := int(payload[pos])<<8 | int(payload[pos+1])
					pos += 2
					extensionData := payload[pos:pos+extensionLen]

					// Checks if extension is the SNI
					if extensionType == 0x0000 {
						// Checks if name type is hostname
						if int(extensionData[2]) == 0x00 {
							nameLen := int(extensionData[3])<<8 | int(extensionData[4])
							tlsServerName = string(extensionData[5:5+nameLen])
							break
						}
					} else {
						pos += extensionLen
					}
				}
			}
		}
		
		
		// Extract packet size and timestamp
		pktSize := strconv.Itoa(ci.CaptureLength)
		timeStamp := ci.Timestamp.String()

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