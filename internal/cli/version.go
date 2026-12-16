package cli

import (
  "fmt"

  "github.com/spf13/cobra"
)

func init() {
  rootCmd.AddCommand(versionCmd)
}

var versionCmd = &cobra.Command{
  Use:   "version",
  Short: "Print the version number of netsift",
  Long:  `All software has versions. This is netsift's`,
  Run: func(cmd *cobra.Command, args []string) {
    fmt.Println("netsift network traffic analyzer v0.1 -- HEAD")
  },
}