# Vendored schemas

Copies of `schemas/*.schema.json` from
[raci-sh/raci-spec](https://github.com/raci-sh/raci-spec) at commit `def4fe8`
(main after PR #25). Tests validate every event, view and report the manager
writes against them, and check that `event.Parse` rejects what the schema
rejects.

Refresh them by copying the files again from a raci-spec checkout and updating
the commit above. Never edit them here.
