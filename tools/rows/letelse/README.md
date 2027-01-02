# `let Ok(..) = .. else { return <empty> }` in production code

`python3 letelse.py <repository>`: every such statement under
`crates/socket-patch-{core,cli}/src` outside test files and `#[cfg(test)]`
tails, as `file:line`, the enclosing function and the statement. The grep
REFACTOR.md names (`.ok()`, `unwrap_or_default`, `Err(_) =>`) does not
match this form (the 01-02 05Z entry's lesson).

01-02 07Z on 585a105: 126 sites. A site is a place to look, not a
finding: most read a file that may be absent. Ask what the caller says
when the answer is empty, and what fails the read besides absence (a cap,
a parser stricter than the tool's). Two of the 126 were defects:
`formats/yarn/berry_rc_deps.rs` (#3096, filed 12-25) and
`vex/discover/sbt.rs` (#3169).

Also from that entry, for an API failure read as nothing:

```
rg -n -U '(api_client|client|api)\s*\.\s*(fetch|search|get|download)\w*\([^;]{0,300}?\)\s*\.await\s*(\.ok\(\)|\.unwrap_or_default\(\))' crates/*/src
```

and for a closure whose failed join becomes a default (15 on 585a105;
`utils::fs::run_blocking` raises the panic instead):

```
rg -n -U '\}\)\s*\.await\s*\.(unwrap_or_default\(\)|ok\(\)|unwrap_or\()' crates/*/src
```
