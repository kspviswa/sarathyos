// Command scctl manages the local Sarathy Client daemon. It is the same set of
// commands as `sc`, without the daemon.
package main

import (
	"fmt"
	"os"

	"sarathyos/sc/internal/ctl"
)

func main() {
	if err := ctl.Run("scctl", os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "scctl: %v\n", err)
		os.Exit(1)
	}
}
