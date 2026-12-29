# Workspace Model

The public `VulnArc/` repository contains methodology, tools, templates, sanitized experiments, disclosed cases, and public patterns. A separate external `VulnArc-Research/` path contains undisclosed hypotheses, candidates, reproduction evidence, embargoed records, and private disclosure material. Do not create `private/` or `embargoed/` under the public repository; `.gitignore` excludes `cases/private/` and `.vulnarc/` as a safety net. Pass the external path with `--workspace`; no command uploads or pushes.

See the [maintenance contract](maintenance.md) for VA/RPT/document ownership and
[installation](installation.md) for explicit workspace and compatibility environment precedence.
