# Vendored schemas

Copies of `schemas/raci-event-1.schema.json` and `schemas/raci-1.schema.json`
from [raci-sh/raci-spec](https://github.com/raci-sh/raci-spec) at commit
`8333ab8` (release v1.0.5). Tests validate every event the package writes
against them, and check that `Parse` rejects what the schema rejects.

Refresh them by copying the files again from a raci-spec checkout and updating
the commit above. Never edit them here.
