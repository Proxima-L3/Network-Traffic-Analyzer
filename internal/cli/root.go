package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
  Use:   "netsift",
  Short: "netsift is a network traffic analyzer tool",
  Long: `A network traffic analysis tool built using spf13 cobra and Go. 
Complete documentation is available at https://github.com/Proxima-L3/Network-Traffic-Analyzer`,
  Run: func(cmd *cobra.Command, args []string) {
    // Do Stuff Here
  },
}

func Execute() {
  if err := rootCmd.Execute(); err != nil {
    fmt.Fprintln(os.Stderr, err)
    os.Exit(1)
  }
}