package render

import (
	"fmt"
	"io"

	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/tw"
)

type CLILayerTables struct {
	LinkLayerTable *tablewriter.Table
	NetworkLayerTable *tablewriter.Table
	TransportLayerTable *tablewriter.Table
	ApplicationLayerTable *tablewriter.Table
	MetaDataLayerTable *tablewriter.Table
}

func InitCLILayerTables(writer io.Writer) CLILayerTables {
	// Initialize cli ui tables by tcp/ip layer and define table captions and headers
	var tb CLILayerTables
	tb.LinkLayerTable = tablewriter.NewWriter(writer)
	tb.NetworkLayerTable = tablewriter.NewWriter(writer)
	tb.TransportLayerTable = tablewriter.NewWriter(writer)
	tb.ApplicationLayerTable = tablewriter.NewWriter(writer)
	tb.MetaDataLayerTable = tablewriter.NewWriter(writer)

	tb.LinkLayerTable.Caption(tw.Caption{Text: "Link Layer", Spot: tw.SpotTopCenter})
	tb.LinkLayerTable.Header([]string{"Source Mac", "Destination MAC"})

	tb.NetworkLayerTable.Caption(tw.Caption{Text: "Network Layer", Spot: tw.SpotTopCenter})
	tb.NetworkLayerTable.Header([]string{"Source IP", "Destination IP", "TTL", "Protocol"})
	
	tb.TransportLayerTable.Caption(tw.Caption{Text: "Transport Layer", Spot: tw.SpotTopCenter})
	tb.TransportLayerTable.Header([]string{"Source Port", "Destination Port", "TCP Flags"})
	
	tb.ApplicationLayerTable.Caption(tw.Caption{Text: "Application Layer", Spot: tw.SpotTopCenter})
	tb.ApplicationLayerTable.Header([]string{"DNS Domain Name", "DNS Response Data", "HTTP Action", "Requested Resource", "Request Destination", "Requesting Agent", "Status Code", "Content Type", "TLS Server Name"})

	tb.MetaDataLayerTable.Caption(tw.Caption{Text: "Meta Data", Spot: tw.SpotTopCenter})
	tb.MetaDataLayerTable.Header([]string{"Packet Size", "Timestamp"})

	return tb
}

func RenderCLILayerTables(table CLILayerTables, displayLayers []string) {
	// Render all CLI Layers in separate tables
	layersSlice := []string{"link", "network", "transport", "application", "metadata"}
	layersMap := map[string]*tablewriter.Table{
		"link": table.LinkLayerTable,
		"network": table.NetworkLayerTable,
		"transport": table.TransportLayerTable,
		"application": table.ApplicationLayerTable,
		"metadata": table.MetaDataLayerTable,
	}
	fmt.Println("\n\n")
	if displayLayers != nil {
		for _, key := range displayLayers {
			if table, in := layersMap[key]; in {
				table.Render()
				fmt.Println("\n")
			} 
		}
	} else {
		for _, key := range layersSlice {
			layersMap[key].Render()
			fmt.Println("\n")
		}
	}
}