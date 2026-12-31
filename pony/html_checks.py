import re
from html.parser import HTMLParser
from dataclasses import dataclass

_STYLE_DECL_RE = re.compile(r"([a-zA-Z-]+)\s*:\s*([^;]+)")
_NUM_PX_RE = re.compile(r"^\s*(-?\d+(?:\.\d+)?)\s*(?:px|pt|em|rem|%)?\s*$", re.I)

_WHITE_COLORS = {
    "#fff", "#ffffff", "#fefefe", "#fdfdfd", "white",
    "rgb(255,255,255)", "rgba(255,255,255,1)",
}
_TRANSPARENT_COLORS = {"transparent", "rgba(0,0,0,0)", "rgba(255,255,255,0)"}

_SKIP_VISIBLE_TAGS = {"script", "style", "noscript", "svg"}
_INTERESTING_ATTRS = {"alt", "title", "aria-label", "placeholder", "content"}


def _norm_color(val: str) -> str:
    return re.sub(r"\s+", "", val.strip().lower()).replace("!important", "")


def _is_hidden_style(style: str) -> str | None:
    """Return a short reason if an inline CSS style hides its element."""
    props: dict[str, str] = {}
    for m in _STYLE_DECL_RE.finditer(style):
        key = m.group(1).strip().lower()
        val = m.group(2).strip().lower().replace("!important", "").strip()
        props[key] = val

    if props.get("display") == "none":
        return "display:none"
    if props.get("visibility") == "hidden":
        return "visibility:hidden"
    if props.get("opacity") in {"0", "0.0", "0.00"}:
        return "opacity:0"
    if "font-size" in props:
        m = _NUM_PX_RE.match(props["font-size"])
        if m and float(m.group(1)) <= 1.0:
            return f"font-size:{props['font-size']}"
    if "clip" in props and re.sub(r"\s+", "", props["clip"]) in {"rect(0,0,0,0)", "rect(0px,0px,0px,0px)"}:
        return "clip:rect(0)"
    if "clip-path" in props and "inset(100%" in re.sub(r"\s+", "", props["clip-path"]):
        return "clip-path:inset(100%)"

    for axis in ("left", "top", "text-indent"):
        if axis in props:
            m = _NUM_PX_RE.match(props[axis])
            if m and float(m.group(1)) <= -900:
                return f"{axis}:{props[axis]}"

    fg = _norm_color(props.get("color", ""))
    bg = _norm_color(props.get("background-color", props.get("background", "")))
    if fg in _TRANSPARENT_COLORS:
        return "color:transparent"
    if fg and bg and fg == bg:
        return f"color==background ({fg})"
    if fg in _WHITE_COLORS and not bg:
        return f"color:{fg}"

    if props.get("overflow") == "hidden":
        for dim in ("height", "width", "max-height", "max-width"):
            if dim in props:
                m = _NUM_PX_RE.match(props[dim])
                if m and float(m.group(1)) <= 1.0:
                    return f"{dim}:{props[dim]}+overflow:hidden"

    return None


@dataclass(frozen=True)
class ExtractedSegment:
    kind: str  # "comment", "hidden-css", "attr", "template", "visible"
    reason: str
    text: str
    line: int


class _InjectionHTMLParser(HTMLParser):
    def __init__(self, strip_hidden: bool = False) -> None:
        super().__init__(convert_charrefs=True)
        self.segments: list[ExtractedSegment] = []
        self._stack: list[tuple[str, str | None]] = []  # (tag, hidden_reason)
        self._strip_hidden = strip_hidden
        self.clean_parts: list[str] = []

    def _current_hidden(self) -> str | None:
        for _, reason in reversed(self._stack):
            if reason:
                return reason
        return None

    def _in_skipped_tag(self) -> bool:
        return any(tag in _SKIP_VISIBLE_TAGS for tag, _ in self._stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        reason: str | None = None

        if tag_l == "template":
            reason = "template-element"
        elif tag_l == "noscript":
            reason = "noscript-element"
        elif "hidden" in attr_map:
            reason = "hidden-attr"
        elif "style" in attr_map:
            reason = _is_hidden_style(attr_map["style"])

        # Collect suspicious attribute payloads regardless of visibility.
        line = self.getpos()[0]
        for k, v in attr_map.items():
            val = v.strip()
            if not val:
                continue
            if k in _INTERESTING_ATTRS or k.startswith("data-"):
                self.segments.append(
                    ExtractedSegment(kind="attr", reason=f"attr:{k}", text=val, line=line)
                )

        if tag_l not in {"br", "hr", "img", "input", "meta", "link", "source", "area", "base", "col", "embed", "param", "track", "wbr"}:
            self._stack.append((tag_l, reason))

        if self._strip_hidden and not reason and not self._current_hidden() and tag_l not in _SKIP_VISIBLE_TAGS:
            raw = self.get_starttag_text()
            if raw:
                self.clean_parts.append(raw)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        was_hidden = bool(self._current_hidden())
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i][0] == tag_l:
                self._stack.pop(i)
                break
        if self._strip_hidden and not was_hidden and tag_l not in _SKIP_VISIBLE_TAGS:
            self.clean_parts.append(f"</{tag}>")

    def handle_comment(self, data: str) -> None:
        txt = data.strip()
        if txt:
            self.segments.append(
                ExtractedSegment(kind="comment", reason="html-comment", text=txt, line=self.getpos()[0])
            )
        # Comments are always omitted from clean_parts when stripping.

    def handle_data(self, data: str) -> None:
        txt = data.strip()
        if not txt:
            if self._strip_hidden and not self._current_hidden() and not self._in_skipped_tag():
                self.clean_parts.append(data)
            return
        if self._in_skipped_tag():
            return
        hidden_reason = self._current_hidden()
        if hidden_reason:
            self.segments.append(
                ExtractedSegment(
                    kind="hidden-css",
                    reason=hidden_reason,
                    text=txt,
                    line=self.getpos()[0],
                )
            )
        else:
            self.segments.append(
                ExtractedSegment(kind="visible", reason="visible", text=txt, line=self.getpos()[0])
            )
            if self._strip_hidden:
                self.clean_parts.append(data)


def extract_html_segments(html: str) -> list[ExtractedSegment]:
    parser = _InjectionHTMLParser(strip_hidden=False)
    parser.feed(html)
    parser.close()
    return parser.segments


def strip_hidden_html(html: str) -> str:
    parser = _InjectionHTMLParser(strip_hidden=True)
    parser.feed(html)
    parser.close()
    return "".join(parser.clean_parts)


def looks_like_html(text: str) -> bool:
    sample = text[:8192]
    return bool(re.search(r"<!doctype\s+html|<html\b|<body\b|<div\b|<p\b|<!--", sample, re.I))
