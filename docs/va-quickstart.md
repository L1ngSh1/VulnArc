# Archive an existing report as a VA case

Use the [release installation](installation.md). `vulnarc va` is the formal command group;
`va` is its compatibility shortcut. A VA identifier is internal, not a CVE or vendor acceptance.

```bash
vulnarc va init /absolute/path/to/report.md --output /absolute/path/to/reviewed-intake.json
vulnarc va register /absolute/path/to/reviewed-intake.json --workspace /absolute/path/to/private-workspace
vulnarc va register /absolute/path/to/reviewed-intake.json --workspace /absolute/path/to/private-workspace --apply
vulnarc va list --workspace /absolute/path/to/private-workspace
vulnarc va show VA-2026-0001 --workspace /absolute/path/to/private-workspace
vulnarc va check --workspace /absolute/path/to/private-workspace
```

Draft the intake JSON with `va init`, review it, preview, then apply. IDs are announced only after the
record is persisted, reopened and source hashes are checked. An identical repeat reuses
the ID without replacing handwritten notes or later updates. Changed intake is not an
overwrite; use `va update`. The preview runs the same checks as `--apply`. Problems in other
cases are warnings on stderr; an unreadable record in `cases/private` still blocks. Failed
or deleted IDs are not reused; gaps are allowed. The allocation year uses Asia/Shanghai.

`metadata.yaml` stores structured fields and history. `case.md`, `materials.md` and
`timeline.md` are registration snapshots; they are not live YAML/history views.
`learning.md` is for handwritten follow-up notes; `learning_notes` remains initial-import
content. The original report supplies the body, and reviewed JSON supplies import input.
Read the [maintenance contract](maintenance.md) for VA/RPT rules and distinct counts.

## Draft the manifest from a report: va init

Paths and hashes are never typed by hand. The draft is created in the current directory:

```bash
WS="/absolute/path/to/private workspace"
vulnarc va init /absolute/path/to/report.md --translation /absolute/path/to/report.zh.md --add poc=/absolute/path/to/poc.py
# Open report.intake.json, review and complete it, then preview and register:
vulnarc va register report.intake.json --workspace "$WS"
vulnarc va register report.intake.json --workspace "$WS" --apply
```

- Filled in: absolute path and SHA-256 of every material. The title is the first level-one heading
  of the primary report, or the file name (with a warning) if there is none.
- Suggestions to review: `project` is the report's folder name (`--project` sets it), `source_key`
  combines project and file name, `purpose` is `own_research` (`--purpose study` for case studies).
- Never guessed: ratings, CWE, CVE/GHSA, category, summary and versions stay empty. `init` and the
  registration preview list what is still missing.
- `--translation` and `--add ROLE=PATH` can be repeated. `--output` sets the location; an existing
  file is never overwritten.
- `init` creates only this file. It needs no workspace, registers nothing and leaves the report alone.

What to write in the manifest:

| Field | Value |
| --- | --- |
| `project`, `title` | Text, not empty |
| `purpose` | `own_research` or `study` |
| `source_key` | Starts with `VA:`, unique per report, fixed after registration |
| `category`, `summary` | Text |
| `cwe` | For example `["CWE-79"]` |
| `ratings` | See below; `version` is `2.0`, `3.0`, `3.1` or `4.0`; `attribution` is `reporter`, `reporter_alternative`, `vendor`, `nvd` or `cna` |
| `assigned_identifiers` | Only CVE/GHSA identifiers assigned to this case |
| `reference_cases` | Cited past cases, for example `[{"identifier": "CVE-2020-0001", "source": {"line": 30}}]` |
| `reported_versions`, `learning_notes`, `missing_information`, `legacy_ids` | Lists of text, may stay empty |
| `submission_status` and other status fields | Keep the defaults; use `va update` after registration |

```json
"ratings": [
  {
    "version": "3.1",
    "score": 5.4,
    "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    "attribution": "reporter",
    "source": {"line": 12}
  }
]
```

A `vector` starts with `CVSS:` and its version, except CVSS 2.0, which has no prefix: write
`AV:N/AC:L/Au:N/C:P/I:P/A:P`, without the parentheses some databases add.

A `source` with only `line` means that line of the primary report; registration adds the path and
hash. A source in another file needs `type`, `path` and `sha256`. Project, title, category, summary,
CWE and ratings cannot be changed with `va update` later, so complete them before registering.

Errors name each field, what is wrong and the allowed values (in Chinese). If the report was edited
after `init`, registration refuses and prints the old and new hash: review the edit, then replace the
old value everywhere in the manifest. Uppercase hashes and JSON with a BOM are accepted.

## Update a registered case

Both commands only preview; add `--apply` to write. After writing they print a backup ID and the
`vulnarc restore` command that undoes it byte for byte.

```bash
WS="/absolute/path/to/private workspace"
# The report was edited: recalculate its hash everywhere it is cited
vulnarc va update VA-2026-0001 --workspace "$WS"
vulnarc va update VA-2026-0001 --workspace "$WS" --apply
# Status, external report number and an assigned identifier
vulnarc va update VA-2026-0001 --submission submitted --external-id 123456 --note "Sent via the platform form" --date 2026-12-20 --workspace "$WS"
vulnarc va update VA-2026-0001 --status triaged --assign CVE-2026-12345 --workspace "$WS"
# Add a translation or a receipt; the path and hash are filled in
vulnarc va update VA-2026-0001 --add translation=report.zh.md --workspace "$WS"
# A folder was moved: fix the paths of every case at once
vulnarc va relink /old/reports /new/reports --workspace "$WS"
```

- When an original changed, `update` refreshes all references to that file together. The preview
  lists each cited line with its **current** content, because lines may have shifted. Correct one
  with `--line NUMBER=NEW_LINE`, using the number in brackets. A citation past the end of the file
  must be corrected before anything is written.
- Any `update` of the case includes its changed originals, so a status change also accepts an
  edited report. The output says so; read the preview first. A missing original is a warning and
  keeps its old reference.
- `--submission submitted` needs `--note`. The basis defaults to your own statement
  (`user_instruction`), citing the primary report; `--basis platform_receipt` needs
  `--evidence FILE`. `--basis` with `--evidence` also documents a `--status` change.
- `--assign`/`--unassign` accept CVE and GHSA identifiers of this case. A registered reference
  case cannot become an assigned identifier.
- `--note` alone records an event. A bare `--date` is stored as given, without a time of day.
- `relink` moves only files whose bytes equal the registered hash and lists the others on stderr
  unchanged. Exit status is 1 if nothing could be relinked. RPT reports are not affected.
- `case.md`, `materials.md` and `timeline.md` stay as registered; `va show` has the current state.

## Find a case: va list

```bash
WS="/absolute/path/to/private workspace"
vulnarc va list --workspace "$WS"
vulnarc va list --project example --submission submitted --status triaged --workspace "$WS"
vulnarc va list --keyword xss --keyword CWE-79 --workspace "$WS"
```

- Each row has the ID, submission status, processing status, rating, project and title. The rating
  is the report's own, or the first registered one, with its version and attribution; `+1` means one
  more is registered.
- `--project` matches part of the name. `--keyword` (`-k`) looks in ID, project, title, category,
  summary, CWE, assigned identifiers, external report number and legacy IDs; repeated keywords must
  all match. Case is ignored. Report bodies and cited reference cases are not searched.
- `--submission` is `unknown`, `not_submitted`, `submitted` or `withdrawn`. `--status` is `unknown`,
  `pending_review`, `triaged`, `accepted`, `duplicate`, `informative`, `rejected` or `resolved`.
- A damaged `metadata.yaml` does not hide the other cases: its path goes to stderr and the exit
  status is 1. A workspace that does not exist is an error, not an empty list.

## Read a registered report and find its materials

```bash
WS="/absolute/path/to/private workspace"
vulnarc va show VA-2026-0001 --workspace "$WS"
vulnarc va read VA-2026-0001 --workspace "$WS"
vulnarc va read VA-2026-0001 --report translation --workspace "$WS"
vulnarc va materials VA-2026-0001 --workspace "$WS"
# If several translations are registered, use the number shown by materials:
vulnarc va read VA-2026-0001 --report translation --material 2 --workspace "$WS"
# Other text materials, such as a PoC or receipt, open by number alone:
vulnarc va read VA-2026-0001 --material 3 --workspace "$WS"
```

- `show` loads metadata only: title, source, category, CWE, this case's CVE/GHSA, external report
  number, summary, missing information, rating attribution, submission/processing status, material
  count, the `learning.md` path and commands quoting the actual workspace. Its materials are **unverified**;
  a missing attachment does not hide the overview. Registration receipts still mean all
  required sources have been checked.
- `read` selects the registered `primary_report` by default, or `translation` explicitly;
  it never guesses by filename or translates content. Multiple matching reports require
  `--material N`; N is the current 1-based position in `materials`, not a durable ID.
  `--material N` without `--report` opens the primary report or a material of any other role; a
  translation still needs `--report translation`. A number outside the list, or one whose role
  differs from an explicit `--report`, is a parameter error.
- In a pipe or with `--raw`, complete UTF-8 text goes to stdout, with no truncation or added final newline. Identifier,
  role, source path and SHA-256 confirmation go to stderr. BOM is an encoding marker;
  terminal/bidirectional controls become visible escapes, while normal Markdown whitespace
  remains. Hashing uses original bytes, and output uses those same checked bytes.
- Missing/relative paths, missing hashes, changed hashes and read errors prevent body output;
  unrelated broken attachments do not block a valid report. Non-text formats, NUL-containing
  binary data and invalid UTF-8 show the original path, not a parser or partial body.
- `materials` checks every item independently and lists its number, role, label, original path
  and real integrity status, including remaining items after an error. Hash confirmation is
  not a claim that the material is a text report or that its vulnerability is valid.
- `show`, `read` and `materials` do not write records, snapshots, notes, locks or caches. They
  neither execute code/HTML/links nor open a browser, unpack archives, invoke a pager or use
  the network. PDFs, Word documents and images are not parsed; find originals in the list.

### Terminal reading layout

In a terminal, `read` automatically renders Markdown inside a bounded-width body panel,
with a separate source/verification panel on stderr. Headings, emphasis, lists, quotes,
tables and highlighted fenced code are formatted; long table cells and code lines wrap
instead of being replaced by ellipses. The page follows the current terminal width, keeping two columns of side margin rather
than a fixed 100-column cap. An explicit `--width 90` sets a narrower reading width
(40–200) and centers the page; either mode stays inside the available terminal width.
Paragraphs have an extra blank row, sections have breathing room, and the source/body
panels are separated. Code, table rows and tight list items do not get internal blank rows.

The layout does not drop content. Whatever Markdown would hide, or the page cannot fit,
is shown as source text:

- HTML tags, comments, `<!DOCTYPE …>` and placeholders such as `<token>` appear as written;
  they are never interpreted or executed. A `.html`/`.htm` report is shown entirely as source.
- PoCs, receipts and other roles are shown as source, unless the file is `.md`/`.markdown`.
- Link definitions such as `[1]: https://…` are kept. Images appear as "alt text (path)",
  and link/image titles are included.
- A table with a row that has more cells than its header, or with too many columns for the
  current width, is shown whole as a source code block.
- When the first line of a fenced block is not a language name (for example a request line
  written right after ```` ``` ````), it is shown above the block.
- If lists or quotes are nested too deeply, the whole report is shown as source and the
  body title says so.
- Embedded base64 images are replaced by their type and length, with a pointer to `--raw`.

The header states that this is a layout view and that `--raw` gives the complete original.

```bash
vulnarc va read VA-2026-0001 --pretty --workspace "$WS"
vulnarc va read VA-2026-0001 --pretty --width 90 --workspace "$WS"
vulnarc va read VA-2026-0001 --report translation --workspace "$WS"
vulnarc va read VA-2026-0001 --raw --workspace "$WS"
```

The header shows the current report and the option for switching to a registered translation
(or back to the primary). If your Chinese report is registered as `translation`, select it
with `--report translation`; this does not infer a language or create a translation.
`--pretty` forces the layout; `--raw` forces original text even in a terminal. They are
mutually exclusive. Pipes retain raw output by default; source details remain on stderr.
Links are displayed as text, with terminal hyperlinks disabled. No pager or browser is started.
A new invocation measures the current terminal dimensions; existing scrollback is not a live TUI.
This view depends directly on Rich and on its parser, markdown-it-py. Rich must be 14.1 or
newer; earlier versions crop the end of long code lines.

Exit status: success 0; missing case, invalid metadata or material/text failure 1;
invalid options, conflicting/out-of-range numbers or ambiguous selection 2. `materials`
returns 1 if any item fails while still showing the entire list. `show` success is not a
workspace integrity verdict. `check` retains strict full-workspace checks of source hashes,
evidence lines and snapshot existence, not Markdown/YAML synchronization.

Note editing commands, a live timeline, interactive intake, full-text search and a web UI remain future work.

Submission and processing states are separate; explicit provenance distinguishes user
instructions from platform receipts. Reference identifiers are not this case's assigned
identifiers. The CLI does not upload, submit or execute report commands. Code rollback
is separate from data recovery; keep the original VA-capable runtime until verification.
