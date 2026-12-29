"""Bounded-width terminal Markdown views; no paging, network or persisted report copies."""

import re
import sys
from pathlib import Path

from markdown_it import MarkdownIt
from rich.align import Align
from rich.console import Console, Group
from rich.markdown import (
    CodeBlock,
    Heading,
    Markdown,
    MarkdownElement,
    Paragraph,
    TableElement,
)
from rich.padding import Padding
from rich.panel import Panel
from rich.syntax import Syntax
from rich.text import Text

from .models import CaseMaterial, VACase
from .reading import ReportKind, report_kind, visible_text

HTML_SUFFIXES = frozenset({".html", ".htm"})
MARKDOWN_SUFFIXES = frozenset({".md", ".markdown"})
# markdown-it drops everything nested deeper than this without reporting it.
MAX_NESTING = 20
CELL_SEPARATOR = re.compile(r"(?<!\\)\|")
EMBEDDED_IMAGE = re.compile(
    r"(data:image/(?:png|jpe?g|gif|webp|bmp);base64,)([A-Za-z0-9+/=%]{256,})", re.IGNORECASE
)


def announce_embedded_images(text: str) -> str:
    """Name an inline screenshot and its size instead of printing pages of base64."""
    return EMBEDDED_IMAGE.sub(
        lambda found: f"{found[1]}…（内嵌图片，共 {len(found[2])} 字符，完整内容用 --raw）", text
    )


def source_block(text: str, lexer: str) -> Syntax:
    text = announce_embedded_images(text.rstrip())
    return Syntax(text, lexer, theme="monokai", word_wrap=True, padding=1)


class WrappingTable(TableElement):
    """Fold table cells; show the source when a grid would drop some of them."""

    @classmethod
    def create(cls, markdown, token):
        table = super().create(markdown, token)
        table.source = markdown.source_lines(token)
        return table

    def loses_cells(self, width: int) -> bool:
        columns = len(self.header.row.cells)
        # Every column needs a double-width character, padding and a separator.
        if columns * 5 > width:
            return True
        for line in self.source[2:]:
            # Same splitting as markdown-it, after any block quote markers.
            cells = CELL_SEPARATOR.split(re.sub(r"^[\s>]*", "", line).rstrip())
            if any(cell.strip() for cell in cells[cells[0] == "" :][columns:]):
                return True
        return False

    def __rich_console__(self, console, options):
        if self.loses_cells(options.max_width):
            yield source_block("\n".join(self.source), "markdown")
            return
        for table in super().__rich_console__(console, options):
            for column in table.columns:
                column.overflow = "fold"
                column.no_wrap = False
            yield table


class SpacedParagraph(Paragraph):
    @classmethod
    def create(cls, markdown, token):
        paragraph = super().create(markdown, token)
        # Tight list items stay tight; paragraphs get one extra blank row.
        paragraph.space_after = 0 if token.hidden else 1
        return paragraph

    def __rich_console__(self, console, options):
        yield Padding(
            Group(*super().__rich_console__(console, options)), (0, 0, self.space_after, 0)
        )


class SpacedHeading(Heading):
    def __rich_console__(self, console, options):
        yield Padding(
            Group(*super().__rich_console__(console, options)),
            (0 if self.tag == "h1" else 1, 0, 0, 0),
        )


class LabelledCodeBlock(CodeBlock):
    """Show an info string unless it is just a language, e.g. ```GET /path HTTP/1.1."""

    @classmethod
    def create(cls, markdown, token):
        block = super().create(markdown, token)
        info = token.info.strip()
        block.label = info if info and Syntax("", info).lexer is None else ""
        return block

    def __rich_console__(self, console, options):
        if self.label:
            yield Text(self.label, style="dim")
        yield from super().__rich_console__(console, options)


class LinkDefinitions(MarkdownElement):
    """Reference definitions, which Markdown itself never displays."""

    def on_text(self, context, text):
        self.text = Text(text)

    def __rich_console__(self, console, options):
        yield Padding(self.text, (0, 0, 1, 0))


class ReportMarkdown(Markdown):
    """Markdown that shows, as inert source text, whatever Rich would silently drop."""

    elements = {
        **Markdown.elements,
        "table_open": WrappingTable,
        "paragraph_open": SpacedParagraph,
        "heading_open": SpacedHeading,
        "fence": LabelledCodeBlock,
        "definition": LinkDefinitions,
    }

    def __init__(self, markup, **kwargs):
        super().__init__("", hyperlinks=False, **kwargs)  # Rich's own parse is lossy.
        self.markup = markup
        # HTML and definitions are parsed, not disabled: otherwise their contents become
        # Markdown and payloads change (__proto__ loses underscores, &#115; is decoded).
        parser = MarkdownIt(
            "commonmark", {"inline_definitions": True, "maxNesting": MAX_NESTING}
        ).enable(["strikethrough", "table"])
        # URLs are only displayed, so keep them as written instead of percent-encoded.
        parser.normalizeLink = lambda url: url
        self.lines = re.split(r"\r\n?|\n", markup)
        self.parsed = self._keep_content(parser.parse(markup))

    def source_lines(self, token) -> list[str]:
        return self.lines[slice(*token.map)]

    @property
    def nesting(self) -> int:
        """Level of the most deeply nested content; it is missing from MAX_NESTING on."""
        containers = {"blockquote_open", "list_item_open"}
        return max((t.level + 1 for t in self.parsed if t.type in containers), default=0)

    def _keep_content(self, tokens):
        kept = []
        for token in tokens:
            if token.type == "definition":
                source = "\n".join(self.source_lines(token))
                # The enclosing list or quote already draws its own marker.
                token.content = announce_embedded_images(source[source.index("[") :])
                if kept and kept[-1].type == "definition":
                    kept[-1].content += "\n" + visible_text(token.content, multiline=True)
                    continue
            elif token.type == "html_block":
                token.type, token.tag, token.info = "fence", "code", "html"
                token.content = announce_embedded_images(token.content)
            elif token.type == "html_inline":
                token.type, token.content = "text", announce_embedded_images(token.content)
            elif token.type == "image":
                # Plain text stays where it was written; Rich hoists image elements
                # above the paragraph or table that contains them.
                token.type, token.tag = "text", ""
                token.content = f"🌆 {token.content} ({self._target(token, 'src')})"
                token.children = None
            elif token.type == "link_open":
                token.attrs["href"] = self._target(token, "href")
            # Markdown entity decoding may introduce bidi controls that were not
            # literal code points in the original report. Keep them visible too.
            token.content = visible_text(token.content, multiline=True)
            token.info = visible_text(token.info)
            if token.children:
                token.children = self._keep_content(token.children)
            kept.append(token)
        return kept

    @staticmethod
    def _target(token, name) -> str:
        target = announce_embedded_images(str(token.attrs.get(name, "")))
        title = token.attrs.get("title")
        return visible_text(f'{target} "{title}"' if title else target, multiline=True)


def pretty_enabled(*, pretty: bool, raw: bool) -> bool:
    """A pipe/export keeps the original text contract unless pretty is explicit."""
    return not raw and (pretty or sys.stdout.isatty())


def reading_header(
    record: VACase,
    ref: CaseMaterial,
    report: ReportKind | None,
) -> Group:
    """All metadata is literal Text, never Rich markup or a terminal hyperlink."""
    names = {ReportKind.PRIMARY: "主报告", ReportKind.TRANSLATION: "已登记翻译"}
    selected = names.get(report, f"其他材料（{visible_text(ref.role)}）")
    lines = [
        Text(f"{record.id}  ·  {selected}  ·  SHA-256 已核对", style="bold green"),
        Text(visible_text(record.title), style="bold"),
        Text(""),
        Text(f"材料：{visible_text(ref.label)}", style="dim"),
        Text(f"原件：{visible_text(ref.path)}", style="dim"),
        Text(""),
    ]
    has_translation = any(item.role == "translation" for item in record.materials)
    tabs = "● 主报告" if report == ReportKind.PRIMARY else "○ 主报告"
    if has_translation:
        tabs += "     " + ("● 已登记翻译" if report == ReportKind.TRANSLATION else "○ 已登记翻译")
    if report is None:
        tabs += f"     ● {selected}"
    lines.append(Text(tabs, style="bold cyan"))
    if report is None:
        lines.append(Text("返回主报告：去掉 --material", style="cyan"))
    elif has_translation:
        other = "translation" if report == ReportKind.PRIMARY else "primary"
        label = "已登记翻译（中文报告若已登记）" if other == "translation" else "主报告"
        lines.append(Text(f"切换到{label}：追加 --report {other}", style="cyan"))
    else:
        lines.append(Text("尚未登记翻译；只显示已有报告，不自动翻译。", style="dim"))
    lines.append(Text("这是排版视图；完整原文用 --raw。", style="dim"))
    return Group(*lines)


def report_body(text: str, ref: CaseMaterial, width: int):
    """Lay out Markdown; show source when it is not Markdown or would lose content."""
    suffix = Path(ref.path).suffix.lower()
    if suffix in HTML_SUFFIXES:
        return "正文 · HTML 源码", source_block(text, "html")
    # Reports are Markdown whatever their file name; a PoC or receipt only if it says so.
    if report_kind(ref) is None and suffix not in MARKDOWN_SUFFIXES:
        return "正文 · 原文", source_block(text, Syntax.guess_lexer(ref.path))
    markdown = ReportMarkdown(text, justify="left")
    # A quote or list level takes about two cells; leave room for the text itself.
    if markdown.nesting >= min(MAX_NESTING, (width - 8) // 2):
        return "正文 · 原文（嵌套过深）", source_block(text, "markdown")
    return "正文 · Markdown", markdown


def render_report(
    record: VACase,
    ref: CaseMaterial,
    report: ReportKind | None,
    text: str,
    *,
    width: int | None = None,
    console: Console | None = None,
    metadata_console: Console | None = None,
) -> None:
    """Metadata stays on stderr; only the framed Markdown body goes to stdout."""
    console = console or Console(highlight=False, markup=False, emoji=False)
    metadata_console = metadata_console or Console(
        stderr=True,
        width=console.width,
        highlight=False,
        markup=False,
        emoji=False,
    )
    # Default fills the current terminal, leaving two cells on each side.
    # Explicit narrower pages are centered instead of stranded on the left.
    available_width = max(1, console.width - (4 if console.width >= 40 else 0))
    page_width = min(width or available_width, available_width)
    metadata_console.print(
        Align.center(
            Panel(
                reading_header(record, ref, report),
                title=Text("V U L N A R C  /  报告阅读", style="bold cyan"),
                title_align="left",
                border_style="cyan",
                width=page_width,
                padding=(1, 2),
            )
        )
    )
    title, body = report_body(text, ref, page_width - 6)
    console.print()
    console.print(
        Align.center(
            Panel(
                body,
                title=Text(title, style="bold"),
                title_align="left",
                border_style="bright_black",
                width=page_width,
                padding=(1, 2),
            )
        )
    )
