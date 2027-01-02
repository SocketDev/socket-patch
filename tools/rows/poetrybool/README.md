# poetrybool: a boolean `POETRY_VIRTUALENVS_*` value as Poetry reads it

Ask the tool, with no project:

```
for v in true True TRUE 1 yes Yes on ON ' true' 'true ' false False 0 no off '' 2 t y; do
  POETRY_VIRTUALENVS_IN_PROJECT="$v" POETRY_CONFIG_DIR=<empty dir> POETRY_CACHE_DIR=<dir> poetry config virtualenvs.in-project
  POETRY_VIRTUALENVS_CREATE="$v"     POETRY_CONFIG_DIR=<empty dir> POETRY_CACHE_DIR=<dir> poetry config virtualenvs.create
done
```

01-02 09Z, Poetry 2.4.3 (entry 01-02 09Z, L1775): `true` in any case and
`1` are true. Everything else is false: `yes`, `on`, a padded ` true`,
the empty string, `2`, `t`, `y`.

`PoetryVirtualenvConfig::from_env` (core `crawlers/python_crawler.rs`)
trims, lowercases and takes `1`, `true`, `yes`, `on` for true. So the two
differ on `yes`, `on` and a padded value: Poetry reads false, the crawl
reads true.

What that would change, by reading (not run):
- `POETRY_VIRTUALENVS_CREATE=yes`: Poetry makes no virtualenv and
  installs into the Python it finds; the crawl takes Poetry to own the
  project's environment and does not look there.
- `POETRY_VIRTUALENVS_IN_PROJECT=yes`: Poetry ignores `./.venv`; the
  crawl reads a `./.venv` that exists. With none it finds Poetry's own.

Both need a value Poetry itself reads as the opposite of what it says.
Not filed. Not run: `poetry.toml` with a quoted `"true"`, Poetry 1.x, the
end-to-end rows (a `create = false` install writes the Python on `PATH`).
