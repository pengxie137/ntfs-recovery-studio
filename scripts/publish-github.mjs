#!/usr/bin/env node
// scripts/publish-github.mjs
// Verifies GITHUB_TOKEN via GitHub REST API, creates repository if missing,
// and pushes `main` using a transient in-memory HTTP header (never persists token in .git/config).
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));

const args = process.argv.slice(2);
const isPrivate = args.includes('--private');
const repoName = pkg.name || 'ntfs-recovery-studio';
const token = (process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '').trim();

if (!token) {
  console.error(
    '[publish-github] Missing GITHUB_TOKEN environment variable.\n' +
      'Set $env:GITHUB_TOKEN="<your_pat>" (with repo scope) and re-run: npm run publish:github'
  );
  process.exit(1);
}

function probeLocalPort(port) {
  return new Promise((resolve) => {
    const sock = net.connect({ host: '127.0.0.1', port, timeout: 400 }, () => {
      sock.destroy();
      resolve(true);
    });
    sock.on('error', () => resolve(false));
    sock.on('timeout', () => {
      sock.destroy();
      resolve(false);
    });
  });
}

async function detectProxyUrl() {
  if (process.env.HTTPS_PROXY || process.env.HTTP_PROXY) {
    return process.env.HTTPS_PROXY || process.env.HTTP_PROXY;
  }
  for (const p of [7897, 7890]) {
    if (await probeLocalPort(p)) return `http://127.0.0.1:${p}`;
  }
  return null;
}

function findGitExe() {
  try {
    execFileSync('git', ['--version'], { stdio: 'ignore' });
    return 'git';
  } catch {}
  const fallbacks = [
    'C:\\Program Files\\Git\\cmd\\git.exe',
    path.join(process.env.LOCALAPPDATA || '', 'Programs\\Git\\cmd\\git.exe'),
  ];
  for (const f of fallbacks) if (fs.existsSync(f)) return f;
  // Scan PATH or portable codex runtime git if available
  const localCache = process.env.GIT_EXE;
  if (localCache && fs.existsSync(localCache)) return localCache;
  throw new Error('git executable not found in PATH (set GIT_EXE or add Git to PATH)');
}

function ghApiViaPowerShell(method, url, bodyObj, proxyUrl) {
  const psLines = [
    '$ErrorActionPreference = "Stop"',
    '$headers = @{ Authorization = "Bearer $env:_GH_TMP_TOK"; Accept = "application/vnd.github+json"; "User-Agent" = "ntfs-recovery-studio-publisher" }',
  ];
  const proxyArg = proxyUrl ? ` -Proxy '${proxyUrl}'` : '';
  if (bodyObj) {
    psLines.push(`$body = '${JSON.stringify(bodyObj).replace(/'/g, "''")}'`);
    psLines.push(
      `$r = Invoke-RestMethod -Method ${method} -Uri '${url}'${proxyArg} -Headers $headers -ContentType 'application/json; charset=utf-8' -Body ([System.Text.Encoding]::UTF8.GetBytes($body))`
    );
  } else {
    psLines.push(`$r = Invoke-RestMethod -Method ${method} -Uri '${url}'${proxyArg} -Headers $headers`);
  }
  psLines.push('$r | ConvertTo-Json -Depth 5 -Compress');

  const out = execFileSync('powershell.exe', ['-NoProfile', '-Command', psLines.join('; ')], {
    encoding: 'utf8',
    env: { ...process.env, _GH_TMP_TOK: token },
    windowsHide: true,
  }).trim();
  return out ? JSON.parse(out) : null;
}

// 1. Always enforce privacy audit before pushing!
execFileSync(process.execPath, [path.join(__dirname, 'privacy-audit.mjs')], {
  cwd: root,
  stdio: 'inherit',
});

const proxyUrl = await detectProxyUrl();
const user = ghApiViaPowerShell('Get', 'https://api.github.com/user', null, proxyUrl);
console.log(`[publish-github] Authenticated as GitHub user: ${user.login}`);

// 2. Ensure remote repository exists
let repoInfo = null;
try {
  repoInfo = ghApiViaPowerShell(
    'Get',
    `https://api.github.com/repos/${user.login}/${repoName}`,
    null,
    proxyUrl
  );
  console.log(`[publish-github] Repository exists: ${repoInfo.html_url}`);
} catch {
  repoInfo = ghApiViaPowerShell(
    'Post',
    'https://api.github.com/user/repos',
    {
      name: repoName,
      description: pkg.description,
      private: isPrivate,
      has_issues: true,
    },
    proxyUrl
  );
  console.log(`[publish-github] Created ${isPrivate ? 'private' : 'public'} repository: ${repoInfo.html_url}`);
}

// 3. Set clean token-free remote URL and push via transient basic auth header
const cleanRemoteUrl = `https://github.com/${user.login}/${repoName}.git`;
const gitExe = findGitExe();

try {
  execFileSync(gitExe, ['remote', 'set-url', 'origin', cleanRemoteUrl], { cwd: root, stdio: 'ignore' });
} catch {
  execFileSync(gitExe, ['remote', 'add', 'origin', cleanRemoteUrl], { cwd: root, stdio: 'ignore' });
}

const basicB64 = Buffer.from(`x-access-token:${token}`, 'utf8').toString('base64');
const gitArgs = [];
if (proxyUrl) {
  gitArgs.push('-c', `http.proxy=${proxyUrl}`, '-c', `https.proxy=${proxyUrl}`);
}
gitArgs.push(
  '-c',
  `http.https://github.com/.extraheader=AUTHORIZATION: basic ${basicB64}`,
  'push',
  '-u',
  'origin',
  'main'
);

execFileSync(gitExe, gitArgs, { cwd: root, stdio: 'inherit' });
console.log(`[publish-github] Successfully pushed main -> ${repoInfo.html_url}`);
