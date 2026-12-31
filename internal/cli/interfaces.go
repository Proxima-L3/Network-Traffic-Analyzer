package cli

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/Proxima-L3/Network-Traffic-Analyzer/internal/render"
	"github.com/Proxima-L3/Network-Traffic-Analyzer/pkg/netutil"
)

func init() {
	rootCmd.AddCommand(listInterfacesCmd)
}

var listInterfacesCmd = &cobra.Command {
	Use: "list-interfaces",
	Short: "Prints all available network interface names on device",
	Long: "Uses a network interface mapper to match the device's network interfaces' names and GUIDs to find the friendly names of each interface (You use the friendly names whenever you specify an interface to use in netsift subcommands)",
	Args: cobra.ExactArgs(0),
	RunE: func(cmd *cobra.Command, args []string) error {

		// Initialize cli ui table caption and headers for the network interfaces table
		table := render.InitCLIInterfaceTable(os.Stdout)

		// Retrieve list of network interfaces
		deviceInterfaces, err := netutil.InterfaceMapper()
		if err != nil {
			return err
		}

		// Map each network interface device attributes to a row per loop
		for _, dev := range deviceInterfaces {
			table.Append([]string{dev.FriendlyName, dev.DeviceIP, dev.DeviceName})
		}

		// Render requested network interface data into a table
		render.RenderCLIInterfaceTable(table)

		return nil

	},
}