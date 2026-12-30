# scalaclisnippet: the scala-cli snippet of hosted mode, and the single-file command

```
python3 ../millsnippet/serve.py 8791 <repo dir> <request log> &
./rows.sh <scala-cli.jar> <work dir> 8791 base-t noexcl-t snip-t base-d snip-d edit-d
./single.sh <scala-cli.jar> <work dir> <patched commons-lang3 jar> d t
```

`scala-cli.jar` is the launcher jar of a scala-cli release (1.17.1 here), run
with the installed Java (`--jvm system`) and no Bloop (`--server=false`);
`compile -p` prints the class path. `rows.sh` pastes
`redirect_scala_cli_manual_snippet` into `project.scala`; `single.sh` runs the
docs' single-file command (`-r file://<tree>`) over a hand-made same-version
tree in the layout the vendored suite asserts. The repository is the one
`../millsnippet/README.md` describes.
