# SPDX-License-Identifier: AGPL-3.0-or-later
"""MkDocs hook for the documentation site (mkdocs.yml).

The pages under docs/ are the same files people read on GitHub, so they
link to files outside docs/ (deploy/, extension/, SECURITY.md, AGENTS.md)
with relative paths. The site doesn't contain those files: this hook
rewrites such a link to the file on GitHub, but only if the file exists in
the repository. A link to a missing file is left as it is, so the strict
build fails on it like on any other broken link.
"""

import pathlib
import re

# Inline links and images: [text](target) or [text](target "title").
LINK = re.compile(r"(\]\()([^)\s]+)((?:\s+\"[^\"]*\")?\))")
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _rewrite(match, page_dir, docs_dir, repo_root, blob_base):
    target = match.group(2)
    if target.startswith(("#", "/")) or SCHEME.match(target):
        return match.group(0)
    path, sep, anchor = target.partition("#")
    resolved = (page_dir / path).resolve()
    if resolved == docs_dir or docs_dir in resolved.parents:
        return match.group(0)  # inside the site: MkDocs checks it
    if repo_root not in resolved.parents or not resolved.exists():
        return match.group(0)  # outside the repository, or missing: let it fail
    rel = resolved.relative_to(repo_root).as_posix()
    kind = "tree" if resolved.is_dir() else "blob"
    url = f"{blob_base}/{kind}/main/{rel}" + (sep + anchor if sep else "")
    return match.group(1) + url + match.group(3)


def on_page_markdown(markdown, page, config, files):
    docs_dir = pathlib.Path(config["docs_dir"]).resolve()
    repo_root = pathlib.Path(config["config_file_path"]).resolve().parent
    blob_base = config["repo_url"].rstrip("/")
    page_dir = (docs_dir / page.file.src_uri).parent
    return LINK.sub(
        lambda m: _rewrite(m, page_dir, docs_dir, repo_root, blob_base), markdown
    )
