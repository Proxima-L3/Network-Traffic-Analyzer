package cli

import (
	"fmt"
	"io"
	"log"
	"os"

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

	fmt.Println("Source IP,		Destination IP,		& Protocol    for each packet:\n")
	for maxLines > counter || maxLines == 0 {
		data, _, err := read.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Fatal(err)
		}

		packet := gopacket.NewPacket(data, read.LinkType(), gopacket.Default)
		var src, dst string
		
		switch ip := packet.NetworkLayer().(type) {
		case *layers.IPv4:
			src, dst = ip.SrcIP.String(), ip.DstIP.String()
		case *layers.IPv6:
			src, dst = ip.SrcIP.String(), ip.DstIP.String()
		default:
			continue
		}
		
		protocol := "unknown"
		if transport := packet.TransportLayer(); transport != nil {
			protocol = transport.LayerType().String()
		}
		
		fmt.Printf("%s	->	%s		%s\n", src, dst, protocol)
		
		if maxLines > 0 {
			counter++
		}
	}

	return nil
  },
}