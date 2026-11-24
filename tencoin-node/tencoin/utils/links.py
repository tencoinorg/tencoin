"""
Links in message text.  (No Qt in this module, NO network access of any kind.)

Since 1.5.8 Tencoin Core has no link previews and no privacy proxy: the node never contacts a website on its
own.  A link inside a decrypted message is shown as clickable text; clicking it only opens the confirmation
warning in gui/link_widgets.py (it reveals the user's IP address to the website), and the browser is started
only after the user confirms.

This module only looks at the TEXT of a link: it finds links, makes them clickable (with everything else
HTML-escaped, so a message can never inject markup) and guesses what a link points to from its address alone.
"""

import html
import re
import urllib.parse
from typing import List, Optional

MAX_URL_LENGTH = 2048

KIND_PAGE = "page"
KIND_IMAGE = "image"
KIND_MEDIA = "media"      # video / audio / streaming sites
KIND_FILE = "file"        # pdf, archives, executables, anything else that is not a web page

_MEDIA_EXTENSIONS = {
    "mp4", "m4v", "mkv", "webm", "mov", "avi", "wmv", "flv", "3gp", "mpg", "mpeg", "ts", "m3u8",
    "mp3", "wav", "flac", "ogg", "oga", "opus", "m4a", "aac", "wma", "mid", "midi",
}
_IMAGE_EXTENSIONS = {"jpg", "jpeg", "png", "gif", "webp", "avif", "bmp", "ico", "svg", "tif", "tiff"}
_FILE_EXTENSIONS = {
    "pdf", "zip", "rar", "7z", "gz", "tar", "exe", "msi", "apk", "dmg", "iso", "bin", "jar", "bat", "sh",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "json", "csv", "xml",
}
_MEDIA_HOSTS = (
    "youtube.com", "youtu.be", "vimeo.com", "twitch.tv", "dailymotion.com", "tiktok.com", "rumble.com",
    "odysee.com", "soundcloud.com", "spotify.com", "bandcamp.com", "music.apple.com", "netflix.com",
    "deezer.com", "mixcloud.com",
)

_URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)


# --------------------------------------------------------------------------------------- URLs
def _trim_url(url: str) -> str:
    """Drop punctuation that belongs to the sentence, not to the link."""
    while url:
        if url[-1] in ".,;:!?*'\"":
            url = url[:-1]
            continue
        for opener, closer in ("()", "[]", "{}"):
            if url.endswith(closer) and url.count(closer) > url.count(opener):
                url = url[:-1]
                break
        else:
            break
    return url


def is_http_url(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
        return parts.scheme.lower() in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


def extract_urls(text: str, limit: int = 50) -> List[str]:
    """http(s) links found in `text`, in order, without duplicates."""
    found: List[str] = []
    for match in _URL_RE.finditer(text or ""):
        url = _trim_url(match.group(0))
        if url and len(url) <= MAX_URL_LENGTH and is_http_url(url) and url not in found:
            found.append(url)
            if len(found) >= limit:
                break
    return found


def linkify_html(text: str, link_color: str = "#2563eb") -> str:
    """
    Rich-text version of `text` where every link is clickable. EVERYTHING is HTML-escaped first, so a message
    can never inject markup; the link text is always the real URL (no disguised links).
    """
    def esc(chunk: str) -> str:
        return html.escape(chunk).replace("\n", "<br>")

    out, pos = [], 0
    for match in _URL_RE.finditer(text or ""):
        url = _trim_url(match.group(0))
        start = match.start()
        out.append(esc(text[pos:start]))
        if url and len(url) <= MAX_URL_LENGTH and is_http_url(url):
            out.append(
                f'<a href="{html.escape(url, quote=True)}"><span style="color:{link_color}; '
                f'text-decoration:underline;">{html.escape(url)}</span></a>'
            )
        else:
            out.append(esc(url))
        pos = start + len(url)
    out.append(esc(text[pos:]))
    return "".join(out)


def url_host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def classify_url(url: str) -> str:
    """Guess what a link points to from its address alone (no request): page / image / media / file."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return KIND_PAGE
    host = (parts.hostname or "").lower()
    if any(host == h or host.endswith("." + h) for h in _MEDIA_HOSTS):
        return KIND_MEDIA
    name = parts.path.rsplit("/", 1)[-1]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in _MEDIA_EXTENSIONS:
        return KIND_MEDIA
    if ext in _IMAGE_EXTENSIONS:
        return KIND_IMAGE
    if ext in _FILE_EXTENSIONS:
        return KIND_FILE
    return KIND_PAGE


def stricter_kind(a: Optional[str], b: Optional[str]) -> str:
    """The more dangerous of two link kinds (media > file > image > page)."""
    order = {KIND_PAGE: 0, KIND_IMAGE: 1, KIND_FILE: 2, KIND_MEDIA: 3}
    a, b = a or KIND_PAGE, b or KIND_PAGE
    return a if order.get(a, 0) >= order.get(b, 0) else b
