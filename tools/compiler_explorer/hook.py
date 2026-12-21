"""MkDocs hook (mkdocs.yml "hooks"): a page's [text](ce:<id>/<example>) becomes the example's Compiler Explorer link
from docs/algorithms/compiler-explorer.json; a missing or stale one fails the build (ce.py --update makes it)."""
import os
import sys

from mkdocs.exceptions import PluginError

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ce  # noqa: E402


def on_page_markdown(markdown, page, config, files):
    if "](ce:" not in markdown:
        return markdown
    root = os.path.dirname(os.path.abspath(config["config_file_path"]))
    links = ce.load_map(root)

    def replace(m):
        try:
            return f"]({ce.link_of(m.group(1), links, root)})"
        except ce.Error as e:
            raise PluginError(f"{page.file.src_path}: {e}")

    return ce.CE_LINK_RE.sub(replace, markdown)
