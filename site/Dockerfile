# SPDX-FileCopyrightText: 2026 tokenless contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

# The website: the documentation (Next.js and Fumadocs, exported as static
# files), whose introduction is the home page, and the install script.
# Build it from this directory: `docker build -t tokenless-site site`.
#
# The image holds only files, in /site: it has no web server and does not
# run. Temps builds it, takes /site out of it (the project's static
# directory) and serves the files itself. See README.md.

FROM --platform=$BUILDPLATFORM oven/bun:1.4.2-alpine AS docs
WORKDIR /docs
COPY docs/package.json docs/bun.lock ./
# The postinstall step reads the content, which is not copied yet.
RUN bun install --frozen-lockfile --ignore-scripts
COPY docs ./
RUN bun run build

FROM scratch
COPY --from=docs /docs/out /site
COPY install.sh /site/
