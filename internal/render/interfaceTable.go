package render

import (
	"fmt"
	"io"

	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/tw"
)

func InitCLIInterfaceTable(writer io.Writer) *tablewriter.Table {

	interfaceTable := tablewriter.NewWriter(writer)

	interfaceTable.Caption(tw.Caption{Text: "Network Interfaces", Spot: tw.SpotTopCenter})
	interfaceTable.Header([]string{"Friendly Name", "Device IP", "Device GUID"})

	return interfaceTable
}

func RenderCLIInterfaceTable(table *tablewriter.Table) {
	fmt.Println("\n\n")
	table.Render()
}