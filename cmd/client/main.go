// Package main is the entry point for the GophKeeper CLI client binary.
package main

import "fmt"

var Version = "dev"

var BuildDate = "unknown"

func main() {
	fmt.Printf("gophkeeper %s (built %s)\n", Version, BuildDate)
}
