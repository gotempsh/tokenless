<!--
SPDX-FileCopyrightText: 2026 tokenless contributors
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Website

The tokenless website: the documentation, whose introduction is the home
page, and the install script.

| Path | Served at | |
|---|---|---|
| `docs/content/` | `/` | The pages, in MDX; `meta.json` orders the sidebar. Screenshots are in `docs/content/screenshots/` |
| `docs/` | | A [Next.js](https://nextjs.org) and [Fumadocs](https://fumadocs.dev) app, exported as static files |
| `install.sh` | `/install.sh` | The install script (also used straight from GitHub) |

Every page is also Markdown at its address plus `.md` (`/install.md`),
which **Copy Markdown** copies; `/llms.txt` lists the pages and
`/llms-full.txt` holds them all. The home page's **Copy prompt** button
copies a set-up prompt for coding agents (`docs/components/prompt.ts`).
Search runs in the browser on an index built with the site.

Old `/docs/<page>.html` links redirect to the same page at the root; any
other `/docs/...` path redirects to the home page.

## Write and preview

```sh
cd site/docs
bun install
bun run dev        # http://localhost:3000, reloads as you edit
```

A new page is a file in `docs/content/`; add its name to
`docs/content/meta.json` to place it in the sidebar (a folder has its own
`meta.json`). Link to other pages by their file (`./quickstart.mdx#next`,
`../settings.mdx` from a folder), so the links also work on GitHub; the
site and each page's Markdown turn them into addresses.

Draw a diagram as a ` ```mermaid ` block with an `accTitle` and
`accDescr`, never as box-drawing text; `bun run test` fails on one. GitHub
draws the same block, and a page's Markdown keeps it as written.

The image holds only the files, in `/site`; it has no web server. To
check them as CI does:

```sh
docker build -t tokenless-site site
container=$(docker create tokenless-site /none)
docker cp "$container:/site" site-out && docker rm "$container"
site/check-files.sh site-out
```

`check.sh` checks a deployed site: its pages, headers, Markdown and
redirects (`site/check.sh https://<the site's domain>`).

## Deploy on Temps

Temps serves the site as static files: it builds the `Dockerfile`, takes
`/site` out of the image and serves it, with no container running. Clean
addresses (`/install` for `install.html`), the 404 page, long-lived caching
of `/_next/static/` and the content types of `.md` and `install.sh` come
with Temps' static hosting.

1. Create a project from the repository with the **Dockerfile** preset,
   **directory** `site`, and under **Build configuration**, **Serve as a
   static site** set to `/site` (`staticOutputDir` in the preset config).
2. Under the project's security settings, set the headers **X-Frame-Options**
   `DENY` and **Referrer-Policy** `strict-origin-when-cross-origin`. Temps
   sends `X-Content-Type-Options: nosniff` on every static file.
3. Add the redirects as edge rules, each a 308, in this order:

   | Path | Redirects to |
   |---|---|
   | `/.md` | `/index.md` |
   | `/introduction`, `/introduction.html`, `/docs/introduction.html` | `/` |
   | `/docs/<page>.html`, for each page the site had under `/docs/` (`install`, `quickstart`, `terminal`, `concepts`, `agents`, `placeholders`, `mcp`, `automation`, `embedding`, `deploy`, `settings`, `security`, `cli`) | `/<page>` |
   | `/docs` and anything under `/docs/` | `/` |

   The last rule names no part of the request in its target, so no
   `/docs/...` path can redirect off the site.
4. Add the site's domain to the project. Temps terminates TLS.
5. Deploy, then run `site/check.sh` against the domain.

## GitHub Pages

`.github/workflows/pages.yml` also publishes the site to
<https://gotempsh.github.io/tokenless/> on every push to `main` that
touches `site/`; a pull request only builds it. Pages serves a project
under `/tokenless`, so the workflow builds with `BASE_PATH=/tokenless`
and checks that no link leaves it. It also builds with
`TRAILING_SLASH=1`, which writes each page as `<page>/index.html`:
Pages serves a folder's `index.html`, and Next.js writes a `<page>/`
folder of navigation data next to every page, which would shadow a
`<page>.html`. Pages has no rewrites or redirects:
the build writes each page's Markdown to `/<page>.md` as a file
(`docs/scripts/markdown-files.mjs`), and old `/docs/<page>.html` links
only redirect on the Temps deployment.

To try a base-path build locally:

```sh
cd site/docs
BASE_PATH=/tokenless TRAILING_SLASH=1 bun run build    # out/, as Pages serves it
```
