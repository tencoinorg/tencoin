"""
Qt side of link handling.

  * open_link_with_confirmation(): the ONLY place where a link is ever handed to the system browser.
    Opening a link is a DIRECT connection, so it always asks first and warns that the user's IP address will
    be revealed.  (Tencoin Core has no link previews and no privacy proxy since 1.5.8: the node itself never
    contacts a website.)
"""

try:
    from PyQt5.QtWidgets import QMessageBox
    from PyQt5.QtCore import Qt, QUrl
    from PyQt5.QtGui import QDesktopServices
    QT_AVAILABLE = True
except ImportError:
    QT_AVAILABLE = False

from ..utils.links import KIND_FILE, KIND_IMAGE, KIND_MEDIA, classify_url, is_http_url, stricter_kind, url_host


def _ask(parent, title: str, text: str, yes_text: str, cancel_text: str, critical: bool = True) -> bool:
    """A warning with the SAFE answer as default (Enter / Esc / closing the window all cancel)."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Critical if critical else QMessageBox.Warning)
    box.setWindowTitle(title)
    box.setTextFormat(Qt.PlainText)          # the text may contain an untrusted URL
    box.setText(text)
    yes = box.addButton(yes_text, QMessageBox.DestructiveRole)
    cancel = box.addButton(cancel_text, QMessageBox.RejectRole)
    box.setDefaultButton(cancel)
    box.setEscapeButton(cancel)
    box.exec_()
    return box.clickedButton() is yes


# --------------------------------------------------------------------------------------- opening links
_KIND_TEXT = {
    KIND_MEDIA: (
        "\u26A0 DANGER \u2013 open this video / audio link directly?",
        "This link points to VIDEO / AUDIO / a streaming site. Such pages connect to several servers "
        "(content delivery networks, trackers, players) and often start playing or loading by themselves, so "
        "your IP address is revealed to ALL of them."),
    KIND_FILE: (
        "\u26A0 DANGER \u2013 open this file link directly?",
        "This link points to a FILE (document, archive, program, ...). Opening it makes your browser download "
        "it straight from the server, and a malicious file can also harm your computer."),
    KIND_IMAGE: (
        "\u26A0 Open this image link directly?",
        "This link points to an image on an outside server."),
}


def open_link_with_confirmation(parent, url: str, kind: str = None) -> bool:
    """Ask a very direct question and, only if the user confirms, open `url` in the system browser."""
    if not is_http_url(url):
        QMessageBox.warning(parent, "Unsupported link", "Only http:// and https:// links can be opened.")
        return False
    kind = stricter_kind(kind, classify_url(url))
    title, extra = _KIND_TEXT.get(kind, ("\u26A0 Open this link directly?", "This link points to an outside website."))
    host = url_host(url)
    lines = [
        url, "",
        extra, "",
        f"Opening it connects your device DIRECTLY to {host}. This REVEALS YOUR IP ADDRESS (and so your "
        "approximate location and internet provider) to that website and to every server it uses.",
        "",
        "Messages on the blockchain can be sent by anyone. A link in a message from an unknown sender is a "
        "common way to find out who and where you are.",
    ]
    if "xn--" in host:
        lines += ["", "The address uses international characters that can imitate a well-known site (phishing)."]
    lines += ["", "Are you sure you want to open this link?"]
    if not _ask(parent, title, "\n".join(lines), "Yes, open it and expose my IP", "Cancel"):
        return False
    return bool(QDesktopServices.openUrl(QUrl(url)))
