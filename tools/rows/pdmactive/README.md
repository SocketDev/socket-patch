# A PDM project run inside another activated venv

`rows.sh <cli> <work-dir> [row ...]`: a PDM project (2.29.7 through `uvx`)
with its own in-project `.venv`, run with `VIRTUAL_ENV` naming another venv
that holds the release too. A row is `saved` or `nosaved` (`.pdm-python`
kept or removed), with `+ignore` (`PDM_IGNORE_ACTIVE_VENV=1`) or `+empty`
(the variable set and empty) for both tools. Per row: `apply --offline`,
which copy changed, `apply --check`, `vex`, then what `pdm run` loads.

12-22 11Z, on 585a105: clean in five rows. With a saved interpreter both
take the project's `.venv`; without one both take the activated venv,
unless the variable is set to a true value, and an empty value is false
for both.
