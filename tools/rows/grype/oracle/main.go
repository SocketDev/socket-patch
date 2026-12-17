// Reads cases (JSON array of {id, text}) from argv[1]; for each, loads the
// text as a Grype config the way fangs does (one viper per file, the file's
// type from its extension) and prints what `vex-documents` decodes to.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/viper"
)

type Case struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

type Out struct {
	ID   string         `json:"id"`
	Err  string         `json:"err,omitempty"`
	Docs []string       `json:"docs"`
	Rest map[string]any `json:"rest"`
}

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var cases []Case
	if err := json.Unmarshal(raw, &cases); err != nil {
		panic(err)
	}
	dir, _ := os.MkdirTemp("", "oracle")
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, ".grype.yaml")
	var outs []Out
	for _, c := range cases {
		o := Out{ID: c.ID, Docs: []string{}}
		if err := os.WriteFile(path, []byte(c.Text), 0o644); err != nil {
			panic(err)
		}
		v := viper.New()
		v.SetConfigFile(path)
		if err := v.ReadInConfig(); err != nil {
			o.Err = err.Error()
			outs = append(outs, o)
			continue
		}
		var cfg struct {
			VexDocuments []string `mapstructure:"vex-documents"`
		}
		if err := v.Unmarshal(&cfg); err != nil {
			o.Err = "unmarshal: " + err.Error()
			outs = append(outs, o)
			continue
		}
		if cfg.VexDocuments != nil {
			o.Docs = cfg.VexDocuments
		}
		rest := v.AllSettings()
		delete(rest, "vex-documents")
		o.Rest = rest
		outs = append(outs, o)
	}
	enc, err := json.Marshal(outs)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Stdout.Write(enc)
}
