// The two steps of Grype's VEX processor that read a `vex-documents` list
// (grype/vex/processor.go `getVexImplementation`, grype/vex/csaf
// `ReadVexDocuments`), for a list whose first document is CSAF: the first
// document picks the reader, and that reader loads every listed document.
package main

import (
	"fmt"
	"os"

	"github.com/gocsaf/csaf/v3/csaf"
)

func main() {
	docs := os.Args[1:]
	first := docs[0]
	if _, err := os.Stat(first); err != nil {
		fmt.Printf("VEX document %q not found\n", first)
		os.Exit(1)
	}
	if _, err := csaf.LoadAdvisory(first); err != nil {
		fmt.Printf("first document %s is not CSAF (%v): Grype tries its OpenVEX reader\n", first, err)
		return
	}
	fmt.Printf("first document %s is CSAF: Grype reads the whole list with its CSAF reader\n", first)
	for _, doc := range docs {
		if _, err := csaf.LoadAdvisory(doc); err != nil {
			fmt.Printf("error loading VEX CSAF document: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("  loaded", doc)
	}
}
