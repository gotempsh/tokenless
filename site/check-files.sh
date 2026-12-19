#!/bin/sh
# SPDX-FileCopyrightText: 2026 tokenless contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# Checks the files the website image holds in /site, which Temps serves as
# they are: the pages, the 404 page, the install script, and each page's
# Markdown for agents next to its HTML. check.sh checks a running site.
# Usage:
#   container=$(docker create tokenless-site /none)
#   docker cp "$container:/site" site-out && docker rm "$container"
#   site/check-files.sh site-out
set -eu

dir=${1:?usage: site/check-files.sh <directory>}
failed=0

# has <file> [<text>]: the file exists, is not empty, and contains the text.
has() {
	if [ ! -s "$dir/$1" ]; then
		echo "FAIL $1: missing or empty"
		failed=1
	elif [ -n "${2:-}" ] && ! grep -qF "$2" "$dir/$1"; then
		echo "FAIL $1: no '$2'"
		failed=1
	else
		echo "ok   $1"
	fi
}

has index.html 'Copy prompt'
has 404.html 'Page not found'
has quickstart.html
has install.sh '#!/'
has index.md 'Set up tokenless on this machine'
has introduction.md 'Set up tokenless on this machine'
has install.md '# Install'
has llms.txt '[Quickstart](/quickstart)'
has llms-full.txt '# Concepts'
has api/search

# Every page is also Markdown at its address plus .md.
pages=$(cd "$dir" && find . -name '*.html' ! -name '404.html' ! -name '_not-found.html' ! -path './_next/*' | sed 's|^\./||; s|\.html$||')
for page in $pages; do
	if [ ! -s "$dir/$page.md" ]; then
		echo "FAIL $page.html: no $page.md"
		failed=1
	fi
done
echo "ok   $(echo "$pages" | wc -l | tr -d ' ') pages have their Markdown"

exit "$failed"
