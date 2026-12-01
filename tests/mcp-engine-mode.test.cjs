'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const test = require('node:test');

const MCP_SERVER = path.join(__dirname, '..', 'mcp-server.js');

async function startFixture(responder = () => ({ statusCode: 200, body: { status: 'success' } })) {
  const requests = [];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const request = {
      method: req.method,
      path: req.url,
      headers: req.headers,
      body: chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : undefined
    };
    requests.push(request);
    const response = await responder(request, requests.length - 1);
    if (response.closeConnection) {
      req.socket.destroy();
      return;
    }
    res.writeHead(response.statusCode || 200, {
      'content-type': response.contentType || 'application/json'
    });
    res.end(response.rawBody === undefined ? JSON.stringify(response.body) : response.rawBody);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  return {
    requests,
    baseUrl: `http://127.0.0.1:${address.port}`,
    close: () => new Promise((resolve, reject) => server.close((err) => err ? reject(err) : resolve()))
  };
}

function startMcp(apiBase, fallbackBase = '') {
  const child = spawn(process.execPath, [MCP_SERVER], {
    env: {
      ...process.env,
      COBALT_API_URL: apiBase,
      COBALT_FALLBACK_URL: fallbackBase,
      COBALT_ACCESS_TOKEN: '',
      COBALT_SAVE_DIR: ''
    },
    stdio: ['pipe', 'pipe', 'pipe']
  });
  let pendingText = '';
  let stderr = '';
  let nextId = 1;
  const waiting = new Map();
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', (chunk) => { stderr += chunk; });
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    pendingText += chunk;
    while (pendingText.includes('\n')) {
      const newline = pendingText.indexOf('\n');
      const line = pendingText.slice(0, newline).trim();
      pendingText = pendingText.slice(newline + 1);
      if (!line) continue;
      const message = JSON.parse(line);
      const resolve = waiting.get(message.id);
      if (resolve) {
        waiting.delete(message.id);
        resolve(message);
      }
    }
  });
  child.on('exit', (code, signal) => {
    for (const [id, resolve] of waiting) {
      waiting.delete(id);
      resolve(Promise.reject(new Error(`MCP exited before response (${code ?? signal}): ${stderr}`)));
    }
  });
  return {
    request(method, params = {}) {
      const id = nextId++;
      return new Promise((resolve) => {
        waiting.set(id, resolve);
        child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
      });
    },
    async close() {
      child.stdin.end();
      if (child.exitCode === null && child.signalCode === null) {
        await new Promise((resolve) => child.once('exit', resolve));
      }
    }
  };
}

async function withMcp(t, responder, fallbackResponder) {
  const fixture = await startFixture(responder);
  const fallback = fallbackResponder ? await startFixture(fallbackResponder) : null;
  const mcp = startMcp(fixture.baseUrl, fallback?.baseUrl || '');
  t.after(async () => {
    await mcp.close();
    if (fallback) await fallback.close();
    await fixture.close();
  });
  return { fixture, fallback, mcp };
}

test('download tool schema declares the engine_mode choices', async (t) => {
  const { mcp } = await withMcp(t);
  const response = await mcp.request('tools/list');
  const download = response.result.tools.find((tool) => tool.name === 'cobalt_download_media');

  assert.deepEqual(download.inputSchema.properties.engine_mode.enum, ['auto', 'yt-dlp', 'cobalt-official']);
});

test('download forwards each engine_mode and defaults an omitted mode to auto', async (t) => {
  const { fixture, mcp } = await withMcp(t);
  const engineModes = ['auto', 'yt-dlp', 'cobalt-official'];

  for (const engineMode of engineModes) {
    const response = await mcp.request('tools/call', {
      name: 'cobalt_download_media',
      arguments: {
        url: 'https://fixture.invalid/watch',
        mode: 'audio',
        quality: '720',
        audio_format: 'wav',
        engine_mode: engineMode
      }
    });
    assert.equal(response.result.isError, false);
  }
  await mcp.request('tools/call', {
    name: 'cobalt_download_media',
    arguments: { url: 'https://fixture.invalid/watch' }
  });

  assert.deepEqual(fixture.requests.map((request) => request.body), [
    { url: 'https://fixture.invalid/watch', downloadMode: 'audio', videoQuality: '720', audioFormat: 'wav', engineMode: 'auto' },
    { url: 'https://fixture.invalid/watch', downloadMode: 'audio', videoQuality: '720', audioFormat: 'wav', engineMode: 'yt-dlp' },
    { url: 'https://fixture.invalid/watch', downloadMode: 'audio', videoQuality: '720', audioFormat: 'wav', engineMode: 'cobalt-official' },
    { url: 'https://fixture.invalid/watch', downloadMode: 'auto', videoQuality: '1080', audioFormat: 'mp3', engineMode: 'auto' }
  ]);
});

test('invalid engine_mode values fail before an HTTP request', async (t) => {
  const { fixture, mcp } = await withMcp(t);

  for (const engineMode of ['invalid', null, '', 3]) {
    const response = await mcp.request('tools/call', {
      name: 'cobalt_download_media',
      arguments: { url: 'https://fixture.invalid/watch', engine_mode: engineMode }
    });
    assert.equal(response.result.isError, true);
    assert.match(response.result.content[0].text, /Invalid engine_mode/);
  }

  assert.equal(fixture.requests.length, 0);
});

test('API failures retain a safe request id and bounded engine attempts summary', async (t) => {
  const { mcp } = await withMcp(t, () => ({
    statusCode: 500,
    body: {
      status: 'error',
      request_id: 'req-safe-123',
      server_body_marker: 'must-not-be-in-diagnostics',
      error: {
        code: 'error.api.engines.failed',
        message: 'Download failed for https://cdn.example.invalid/video.mp4?token=signed-media-secret',
        attempts: [
          {
            engine: 'yt-dlp',
            code: 'error.local.failed',
            status_code: 500,
            message: 'Local engine failed at https://cdn.example.invalid/video.mp4?signature=private-signature'
          },
          {
            engine: 'cobalt-official',
            code: 'error.upstream.failed',
            status_code: 502,
            message: 'Upstream failed; Cookie: session=private-cookie; Authorization: Bearer private-bearer'
          }
        ]
      }
    }
  }));
  const response = await mcp.request('tools/call', {
    name: 'cobalt_download_media',
    arguments: { url: 'https://fixture.invalid/watch' }
  });
  const diagnostic = response.result.content[0].text;

  assert.equal(response.result.isError, true);
  assert.match(diagnostic, /req-safe-123/);
  assert.match(diagnostic, /yt-dlp/);
  assert.match(diagnostic, /cobalt-official/);
  assert.match(diagnostic, /error\.local\.failed/);
  assert.match(diagnostic, /502/);
  for (const secret of [
    'cdn.example.invalid', 'signed-media-secret', 'private-signature',
    'private-cookie', 'private-bearer', 'must-not-be-in-diagnostics'
  ]) {
    assert.equal(diagnostic.includes(secret), false, `diagnostics leaked ${secret}`);
  }
});

test('terminal 4xx API errors are not replayed to the fallback base', async (t) => {
  const { fixture, fallback, mcp } = await withMcp(
    t,
    () => ({ statusCode: 400, body: { status: 'error', error: { code: 'error.invalid', message: 'Invalid request' } } }),
    () => ({ statusCode: 200, body: { status: 'success', url: 'https://fixture.invalid/result' } })
  );
  const response = await mcp.request('tools/call', {
    name: 'cobalt_download_media',
    arguments: { url: 'https://fixture.invalid/watch' }
  });

  assert.equal(response.result.isError, true);
  assert.equal(fixture.requests.length, 1);
  assert.equal(fallback.requests.length, 0);
});

test('network and 5xx errors retain one bounded fallback-base attempt', async (t) => {
  const scenarios = [
    { name: 'server error', primary: () => ({ statusCode: 503, body: { status: 'error', error: 'Unavailable' } }) },
    { name: 'network error', primary: () => ({ closeConnection: true }) }
  ];

  for (const scenario of scenarios) {
    const { fixture, fallback, mcp } = await withMcp(
      t,
      scenario.primary,
      () => ({ statusCode: 200, body: { status: 'success', url: 'https://fixture.invalid/result' } })
    );
    const response = await mcp.request('tools/call', {
      name: 'cobalt_download_media',
      arguments: { url: 'https://fixture.invalid/watch' }
    });

    assert.equal(response.result.isError, false, scenario.name);
    assert.equal(fixture.requests.length, 1, scenario.name);
    assert.equal(fallback.requests.length, 1, scenario.name);
  }
});

test('invalid 2xx JSON retains the fallback retry behavior', async (t) => {
  const successData = { status: 'success', result: 'from-fallback' };
  const { fixture, fallback, mcp } = await withMcp(
    t,
    () => ({ statusCode: 200, contentType: 'text/plain', rawBody: 'not-json' }),
    () => ({ statusCode: 200, body: successData })
  );
  const response = await mcp.request('tools/call', {
    name: 'cobalt_download_media',
    arguments: { url: 'https://fixture.invalid/watch' }
  });

  assert.equal(response.result.isError, false);
  assert.deepEqual(JSON.parse(response.result.content[0].text), successData);
  assert.equal(fixture.requests.length, 1);
  assert.equal(fallback.requests.length, 1);
});

test('legacy API error shapes remain readable', async (t) => {
  const legacyErrors = [
    { status: 'error', error: { code: 'legacy.code', message: 'Legacy API failure' } },
    { status: 'error', error: 'Legacy string failure' }
  ];
  const { mcp } = await withMcp(t, (_request, index) => ({
    statusCode: 400,
    body: legacyErrors[index]
  }));

  for (const expectedMessage of ['Legacy API failure', 'Legacy string failure']) {
    const response = await mcp.request('tools/call', {
      name: 'cobalt_download_media',
      arguments: { url: 'https://fixture.invalid/watch' }
    });
    assert.equal(response.result.isError, true);
    assert.equal(response.result.content[0].text, `Error: ${expectedMessage}`);
  }
});

test('successful response shape stays unchanged when saving is omitted', async (t) => {
  const successData = {
    status: 'success',
    url: 'https://fixture.invalid/result.mp4',
    filename: 'fixture.mp4',
    marker: 'response-shape-preserved'
  };
  const { fixture, mcp } = await withMcp(t, () => ({ statusCode: 200, body: successData }));
  const response = await mcp.request('tools/call', {
    name: 'cobalt_download_media',
    arguments: {
      url: 'https://fixture.invalid/watch',
      mode: 'mute',
      quality: '480',
      audio_format: 'ogg',
      engine_mode: 'yt-dlp'
    }
  });

  assert.equal(response.result.isError, false);
  assert.deepEqual(JSON.parse(response.result.content[0].text), successData);
  assert.deepEqual(fixture.requests[0].body, {
    url: 'https://fixture.invalid/watch',
    downloadMode: 'mute',
    videoQuality: '480',
    audioFormat: 'ogg',
    engineMode: 'yt-dlp'
  });
});

test('save_to_dir still saves a fixture response without changing request options', async (t) => {
  const scratchDir = process.env.TMPDIR || os.tmpdir();
  fs.mkdirSync(scratchDir, { recursive: true });
  const saveDir = fs.mkdtempSync(path.join(scratchDir, 'cobalt-mcp-save-'));
  t.after(() => fs.rmSync(saveDir, { recursive: true, force: true }));
  let fixtureBase = '';
  const { fixture, mcp } = await withMcp(t, (request) => {
    if (request.method === 'GET') {
      return { statusCode: 200, contentType: 'application/octet-stream', rawBody: Buffer.from('fixture file data') };
    }
    return {
      statusCode: 200,
      body: { status: 'success', url: `${fixtureBase}/fixture.bin`, filename: 'fixture.bin' }
    };
  });
  fixtureBase = fixture.baseUrl;
  const response = await mcp.request('tools/call', {
    name: 'cobalt_download_media',
    arguments: {
      url: 'https://fixture.invalid/watch',
      mode: 'mute',
      quality: '480',
      audio_format: 'ogg',
      engine_mode: 'cobalt-official',
      save_to_dir: saveDir
    }
  });
  const output = JSON.parse(response.result.content[0].text);
  const savedPath = path.join(saveDir, 'fixture.bin');

  assert.equal(response.result.isError, false);
  assert.deepEqual(output, {
    status: 'success',
    url: `${fixtureBase}/fixture.bin`,
    filename: 'fixture.bin',
    saved_paths: [savedPath]
  });
  assert.equal(fs.readFileSync(savedPath, 'utf8'), 'fixture file data');
  assert.deepEqual(fixture.requests.filter((request) => request.method === 'POST')[0].body, {
    url: 'https://fixture.invalid/watch',
    downloadMode: 'mute',
    videoQuality: '480',
    audioFormat: 'ogg',
    engineMode: 'cobalt-official'
  });
});
