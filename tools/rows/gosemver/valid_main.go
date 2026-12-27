package main

import (
	"bufio"
	"fmt"
	"os"
	"scratch/semver"
)

func main() {
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		v := sc.Text()
		// canonical as a module version: valid, and Canonical(v) + build is v
		canon := semver.IsValid(v) && semver.Canonical(v)+semver.Build(v) == v
		fmt.Printf("%s\t%v\t%v\n", v, semver.IsValid(v), canon)
	}
}
