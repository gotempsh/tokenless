// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

import { expect, test } from 'bun:test';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';

const content = join(import.meta.dir, '..', 'content');

function pages(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? pages(join(dir, e.name)) : e.name.endsWith('.mdx') ? [join(dir, e.name)] : [],
  );
}

// Box-drawing characters and drawn arrows: what an ASCII diagram is made of.
const DRAWING = /[─│┌┐└┘├┤┬┴┼▲▼▶◀►◄]/;

test('diagrams are Mermaid, never drawn in a code block', () => {
  const drawn: string[] = [];
  for (const file of pages(content)) {
    const text = readFileSync(file, 'utf8');
    // Backtick or tilde fences, indented too (a block inside a numbered step).
    for (const block of text.matchAll(/^[ \t]*(`{3,}|~{3,})(\w*)[^\n]*\n([\s\S]*?)^[ \t]*\1/gm)) {
      if (block[2] !== 'mermaid' && DRAWING.test(block[3])) {
        drawn.push(`${relative(content, file)}:${text.slice(0, block.index).split('\n').length}`);
      }
    }
  }
  expect(drawn).toEqual([]);
});

test('the invite example preserves retry files until acceptance succeeds', () => {
  const guide = readFileSync(join(content, 'cli.mdx'), 'utf8');
  const block = Array.from(guide.matchAll(/^```sh\n([\s\S]*?)^```/gm))
    .find(([, script]) => script.includes('POST /invites/accept'));
  if (!block) throw new Error('Missing invitation acceptance example');

  const work = mkdtempSync(join(tmpdir(), 'invite-'));
  const files = ['invite.json', 'proof.json', 'enrollment.json', 'proof.json~'];
  try {
    for (const file of files) writeFileSync(join(work, file), '{}');
    const script = 'jq() { echo "{}"; }\ntokenless() { cat >/dev/null; return "$status"; }\n' + block[1];
    const accept = (status: number) => Bun.spawnSync(['sh', '-c', script], {
      env: { ...process.env, work, status: String(status) },
    }).exitCode;
    expect(accept(1)).toBe(1);
    expect(readdirSync(work).sort()).toEqual(files.sort());
    expect(accept(0)).toBe(0);
    expect(existsSync(work)).toBe(false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('invitation setup and inspection can fail without closing the shell or losing the token', () => {
  const guide = readFileSync(join(content, 'cli.mdx'), 'utf8');
  const blocks = Array.from(guide.matchAll(/^```sh\n([\s\S]*?)^```/gm), match => match[1]);
  const setup = blocks.find(script => script.includes('work=$(mktemp -d)'));
  const inspect = blocks.find(script => script.includes('POST /invites/inspect'));
  if (!setup || !inspect) throw new Error('Missing invitation setup or inspection');
  const failed = Bun.spawnSync(['sh', '-c', 'mktemp() { return 1; }\n' + setup + 'echo "still here"']);
  expect(failed.stdout.toString().trim()).toBe('still here');

  const work = mkdtempSync(join(tmpdir(), 'invite-'));
  try {
    const file = join(work, 'invite.json');
    writeFileSync(file, '{"invite_token":"fixture"}');
    const shell = 'jq() { cat "$3"; }\ntokenless() { cat >/dev/null; return 1; }\n' + inspect + 'echo "$? $work"';
    const result = Bun.spawnSync(['sh', '-c', shell], { env: { ...process.env, work, EDITOR: 'code --wait' } });
    expect(result.stdout.toString().trim()).toBe(`1 ${work}`);
    expect(readFileSync(file, 'utf8')).toBe('{"invite_token":"fixture"}');
    expect(readdirSync(work)).toEqual(['invite.json']);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
