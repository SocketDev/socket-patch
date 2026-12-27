package main

import (
	"bufio"
	"fmt"
	"os"
	"scratch/semver"
)

func main() {
	var vs []string
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		vs = append(vs, sc.Text())
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for _, a := range vs {
		for _, b := range vs {
			fmt.Fprintf(w, "%s\t%s\t%d\n", a, b, semver.Compare(a, b))
		}
	}
}
