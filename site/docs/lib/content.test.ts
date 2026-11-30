// SPDX-FileCopyrightText: 2026 tokenless contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

import { expect, test } from 'bun:test';
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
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

test('disabling a rule requires its matching id and a revision from the GET', () => {
  const guide = readFileSync(join(content, 'cli.mdx'), 'utf8');
  const script = Array.from(guide.matchAll(/^```sh\n([\s\S]*?)^```/gm), match => match[1])
    .find(body => body.includes('request PATCH'))!;
  const work = mkdtempSync(join(tmpdir(), 'rule-'));
  try {
    const patch = (reply: object) => {
      writeFileSync(join(work, 'rule.json'), JSON.stringify(reply));
      return Bun.spawnSync(['sh', '-c', 'tokenless() { touch called; cat; }\n' + script],
        {cwd: work, env: {...process.env, rule_id: 'rule-a'}});
    };
    for (const reply of [{error: 'offline'}, {id: 'rule-a', updated_at: null}, {id: 'rule-b', updated_at: 'other'}]) {
      expect(patch(reply).exitCode).not.toBe(0);
      expect(readdirSync(work)).toEqual(['rule.json']);
    }
    const result = patch({id: 'rule-a', updated_at: '2026-01-15T12:34:56.789Z'});
    expect(result.exitCode).toBe(0);
    expect(JSON.parse(result.stdout.toString())).toEqual({expected_updated_at: '2026-01-15T12:34:56.789Z', enabled: false});
  } finally {
    rmSync(work, {recursive: true, force: true});
  }
});

test('only verified sign-in cleans the invitation files on their original broker', () => {
  const guide = readFileSync(join(content, 'cli.mdx'), 'utf8');
  const block = Array.from(guide.matchAll(/^```sh\n([\s\S]*?)^```/gm))
    .find(([, script]) => script.includes('POST /invites/accept'));
  if (!block) throw new Error('Missing invitation acceptance example');

  const work = mkdtempSync(join(tmpdir(), 'invite-'));
  const files = ['invite.json', 'enrollment.json'];
  try {
    writeFileSync(join(work, 'invite.json'), '{"broker":"https://original.example","username":"-ana","invite_token":"invitation"}');
    writeFileSync(join(work, 'enrollment.json'), '{"secret":"fixture-seed"}');
    // Run the guide's Python, substituting deterministic terminal input.
    const script = `python3() {
  command python3 -c 'import getpass, sys
getpass.getpass = lambda prompt: "fixture-proof"
exec(sys.argv[1])' "$2"
}
tokenless() {
  if [ "$1" = login ]; then
    [ "$#" = 4 ] && [ "$4" = "--username=-ana" ] && [ "$3" = "https://original.example" ] || return 2
    return "$login_status"
  fi
  [ "$*" = "api request POST /invites/accept --server https://original.example --anonymous --input -" ] || return 3
  jq -e '.password == "fixture-proof" and .totp_code == "fixture-proof" and .totp_secret == "fixture-seed" and .invite_token == "invitation"' >/dev/null || return 2
  echo "$reply"
  return "$status"
}
` + block[1];
    const accept = (status: number, reply: string, loginStatus = 0) => Bun.spawnSync(['sh', '-c', script], {
      env: { ...process.env, work, TOKENLESS_URL: "https://other.example", status: String(status),
        reply, login_status: String(loginStatus) },
    }).exitCode;
    const created = '{"id":"ab12","username":"-ana","totp_enrolled":true}';
    expect(accept(1, created)).toBe(1);
    expect(accept(0, '<html>maintenance</html>')).toBe(1);
    expect(accept(0, created, 1)).toBe(1);
    const recovery = Array.from(guide.matchAll(/^```sh\n([\s\S]*?)^```/gm))
      .find(([, body]) => body.includes('tokenless login --server "$broker"') && !body.includes('POST /invites/accept'));
    if (!recovery) throw new Error('Missing recovery login');
    // Even a successful recovery login to a pre-existing account retains the invitation.
    expect(Bun.spawnSync(['sh', '-c', 'tokenless() { return 0; }\n' + recovery[1]], {env: {...process.env, work}}).exitCode).toBe(0);
    expect(readdirSync(work).sort()).toEqual(files.sort());
    expect(guide).toContain('Wait for your authenticator to display a new code');
    writeFileSync(join(work, 'keep'), 'unrelated');
    accept(0, created);
    expect(readdirSync(work)).toEqual(['keep']);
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
    writeFileSync(file, '{"broker":"https://original.example","invite_token":"fixture"}');
    const shell = 'tokenless() { [ "$*" = "api request POST /invites/inspect --server https://original.example --anonymous --input -" ] || return 2; cat >/dev/null; return 1; }\n' + inspect + 'echo "$? $work"';
    const result = Bun.spawnSync(['sh', '-c', shell], { env: { ...process.env, work, EDITOR: 'code --wait' } });
    expect(result.stdout.toString().trim()).toBe(`1 ${work}`);
    expect(readFileSync(file, 'utf8')).toBe('{"broker":"https://original.example","invite_token":"fixture"}');
    expect(readdirSync(work)).toEqual(['invite.json']);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('resuming invitation enrollment preserves the scanned seed even when offline', () => {
  const guide = readFileSync(join(content, 'cli.mdx'), 'utf8');
  const block = Array.from(guide.matchAll(/^```sh\n([\s\S]*?)^```/gm))
    .find(([, script]) => script.includes('POST /invites/totp'));
  if (!block) throw new Error('Missing enrollment example');
  const work = mkdtempSync(join(tmpdir(), 'invite-'));
  try {
    writeFileSync(join(work, 'invite.json'), '{"broker":"https://original.example","invite_token":"fixture","username":"user"}');
    const enroll = () => Bun.spawnSync(['sh', '-c',
      'tokenless() { [ "$*" = "api request POST /invites/totp --server https://original.example --anonymous --input -" ] || return 2; cat >/dev/null; touch contacted; echo partial; return 1; }\n' + block[1]], { env: { ...process.env, work } });
    expect(enroll().exitCode).toBe(1);
    expect(readdirSync(work).sort()).toEqual(['contacted', 'invite.json']);
    rmSync(join(work, 'contacted'));
    const enrollment = (secret: string) => JSON.stringify({secret, otpauth_url: `otpauth://totp/user?secret=${secret}`});
    const short = enrollment('ABCDEF');
    writeFileSync(join(work, 'enrollment.json'), short);
    expect(enroll().exitCode).toBe(1);
    expect(readFileSync(join(work, 'enrollment.json'), 'utf8')).toBe(short);
    const seed = enrollment('A'.repeat(32));
    for (const query of ['digits=8', 'algorithm=SHA256', 'period=60', 'digits=6&digits=8', 'digits=']) {
      const incompatible = JSON.parse(seed);
      incompatible.otpauth_url += '&' + query;
      writeFileSync(join(work, 'enrollment.json'), JSON.stringify(incompatible));
      expect(enroll().exitCode).toBe(1);
    }
    writeFileSync(join(work, 'enrollment.json'), seed);
    expect(enroll().exitCode).toBe(0);
    expect(readdirSync(work).sort()).toEqual(['enrollment.json', 'invite.json']);
    expect(readFileSync(join(work, 'enrollment.json'), 'utf8')).toBe(seed);
    rmSync(join(work, 'enrollment.json'));
    const attempt = (reply: string) => Bun.spawnSync(['sh', '-c',
      'tokenless() { cat >/dev/null; echo "$reply"; }\n' + block[1]], {env: {...process.env, work, reply}});
    expect(attempt('{"secret":"","otpauth_url":""}').exitCode).toBe(1);
    expect(readdirSync(work)).toEqual(['invite.json']);
    expect(attempt(short).exitCode).toBe(1);
    expect(attempt(enrollment('A'.repeat(27))).exitCode).toBe(1);
    expect(attempt(enrollment('A'.repeat(26))).exitCode).toBe(0);
    rmSync(join(work, 'enrollment.json'));
    expect(attempt(seed).exitCode).toBe(0);
    const rename = Array.from(guide.matchAll(/^```sh\n([\s\S]*?)^```/gm))
      .find(([, script]) => script.includes("New username:"));
    if (!rename) throw new Error('Missing username conflict recovery');
    rmSync(join(work, 'enrollment.json'));
    expect(Bun.spawnSync(['sh', '-c', rename[1]], {env: {...process.env, work}, stdin: Buffer.from('Ana\n')}).exitCode).not.toBe(0);
    expect(JSON.parse(readFileSync(join(work, 'invite.json'), 'utf8')).username).toBe('user');
    const change = Bun.spawnSync(['sh', '-c', rename[1]], {env: {...process.env, work}, stdin: Buffer.from('new-user\n')});
    expect(change.exitCode).toBe(0);
    expect(readdirSync(work)).toEqual(['invite.json']);
    expect(JSON.parse(readFileSync(join(work, 'invite.json'), 'utf8'))).toEqual({
      broker: 'https://original.example', invite_token: 'fixture', username: 'new-user',
    });
    expect(attempt(seed).exitCode).toBe(0);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
