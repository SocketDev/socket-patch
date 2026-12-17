// What Grype's config loader (github.com/anchore/fangs, as `grype` sets it
// up: app name "grype", the default finders) finds from the current
// directory, and whether each listed VEX document opens from here.
package main

import (
	"fmt"
	"os"

	"github.com/anchore/fangs"
	"github.com/spf13/cobra"
)

type options struct {
	VexDocuments   []string `yaml:"vex-documents" json:"vex-documents" mapstructure:"vex-documents"`
	FailOnSeverity string   `yaml:"fail-on-severity" json:"fail-on-severity" mapstructure:"fail-on-severity"`
}

func main() {
	cfg := fangs.NewConfig("grype")
	opts := &options{}
	cmd := &cobra.Command{Use: "grype"}
	if err := fangs.Load(cfg, cmd, opts); err != nil {
		fmt.Println("load error:", err)
		os.Exit(1)
	}
	cwd, _ := os.Getwd()
	fmt.Println("cwd:", cwd)
	for _, finder := range cfg.Finders {
		for _, f := range finder(cfg) {
			if _, err := os.Stat(f); err == nil {
				fmt.Println("config found:", f)
			}
		}
	}
	fmt.Printf("fail-on-severity: %q\n", opts.FailOnSeverity)
	fmt.Printf("vex-documents: %q\n", opts.VexDocuments)
	for _, d := range opts.VexDocuments {
		if _, err := os.ReadFile(d); err != nil {
			fmt.Println("  open:", err)
		} else {
			fmt.Println("  open:", d, "ok")
		}
	}
}
