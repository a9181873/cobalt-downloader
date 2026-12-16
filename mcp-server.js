#!/usr/bin/env node
'use strict';

/**
 * Cobalt Media Downloader — MCP (Model Context Protocol) Stdio Server
 * Zero-dependency Node.js MCP server for Hermes Agent / Claude / Cursor / Antigravity.
 */

const fs = require('fs');
const path = require('path');

const API_BASE = (process.env.COBALT_API_URL || 'http://localhost:3000').trim().replace(/\/+$/, '');
const FALLBACK_BASE = (process.env.COBALT_FALLBACK_URL || '').trim().replace(/\/+$/, '');
const ACCESS_TOKEN = (process.env.COBALT_ACCESS_TOKEN || '').trim();
const DEFAULT_SAVE_DIR = (process.env.COBALT_SAVE_DIR || '').trim();

const SERVER_INFO = {
  name: 'cobalt-downloader',
  version: '1.0.0'
};

const TOOLS = [
  {
    name: 'cobalt_preview_media',
    description:
      '查詢影音或社群貼文資訊（不下載檔案），回傳標題、作者、時長、平台與縮圖網址。支援 YouTube、Threads、Instagram、X (Twitter)、TikTok/抖音(無浮水印)、小紅書(無浮水印/圖集)、Bluesky、Pixiv、Pinterest、Bilibili、Facebook 等 2,100+ 影音與圖集網站。',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: '媒體或貼文網址（亦可直接傳入帶有分享文字的內容）'
        }
      },
      required: ['url']
    }
  },
  {
    name: 'cobalt_download_media',
    description:
      '透過自架多核心 Cobalt 伺服器下載影片 (.mp4)、抽取純音訊 (.mp3/.m4a/.wav，適合語音轉逐字稿與摘要)、動圖 (.gif) 或高畫質原圖/多圖輪播（支援 YouTube PO Token、Threads、IG、X、TikTok/抖音去浮水印、小紅書原片/圖集、Bluesky 及 gallery-dl 300+ 圖集站）。會回傳可直接下載的網址 (url)，若提供 save_to_dir 則同步存到本機並回傳 saved_paths。',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: '要下載的影片、音訊或貼文網址（支援 YouTube, Threads, IG, TikTok, X, Bilibili 等）'
        },
        mode: {
          type: 'string',
          enum: ['auto', 'audio', 'mute', 'gif'],
          description: '下載模式：auto=影片(含聲音)或原圖、audio=純音訊(適合轉逐字稿)、mute=無聲影片、gif=動圖（預設 auto）'
        },
        quality: {
          type: 'string',
          enum: ['max', '2160', '1440', '1080', '720', '480', '360'],
          description: '影片最高畫質（預設 1080）'
        },
        audio_format: {
          type: 'string',
          enum: ['mp3', 'best', 'wav', 'ogg', 'opus'],
          description: '當 mode=audio 時的音訊格式（預設 mp3）'
        },
        engine_mode: {
          type: 'string',
          enum: ['auto', 'yt-dlp', 'cobalt-official'],
          description: '下載引擎：auto=依序選擇可用引擎，yt-dlp=yt-dlp，cobalt-official=Cobalt 官方引擎（預設 auto）'
        },
        save_to_dir: {
          type: 'string',
          description: '選填：要將下載完的檔案存到本機哪個資料夾絕對路徑（例如 /path/to/downloads）。留空則只回傳下載連結。'
        }
      },
      required: ['url']
    }
  }
];

function authHeaders() {
  const h = {
    'Accept': 'application/json',
    'Content-Type': 'application/json'
  };
  if (ACCESS_TOKEN) {
    h['Authorization'] = `Bearer ${ACCESS_TOKEN}`;
  }
  return h;
}

async function downloadFileToDisk(fileUrl, targetDir, fallbackName) {
  fs.mkdirSync(targetDir, { recursive: true });
  const resp = await fetch(fileUrl);
  if (!resp.ok) {
    throw new Error(`拉取檔案失敗 (HTTP ${resp.status})`);
  }
  const safeName = String(fallbackName || 'media.mp4').replace(/[<>:"/\\|?*\x00-\x1F]/g, '_').slice(0, 150);
  const fullPath = path.join(targetDir, safeName);
  const buf = Buffer.from(await resp.arrayBuffer());
  fs.writeFileSync(fullPath, buf);
  return fullPath;
}

function sanitizeDiagnosticText(value, maxLength = 220) {
  if (typeof value !== 'string') return '';
  let text = value
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  text = text
    .replace(/\b(?:https?|ftp):\/\/[^\s"'<>]+/gi, '[URL redacted]')
    .replace(/\bhttps?%3a%2f%2f[^\s"'<>]+/gi, '[URL redacted]')
    .replace(/\b(?:authorization|cookie|set-cookie)\s*[:=].*$/i, '[sensitive header redacted]')
    .replace(/\bBearer\s+\S+/gi, 'Bearer [redacted]')
    .replace(/([?&](?:token|signature|sig|key|auth|credential|expires|policy|x-amz-[a-z0-9_-]+)=)[^&\s]+/gi, '$1[redacted]');
  return text.slice(0, maxLength);
}

function safeDiagnosticIdentifier(value, maxLength) {
  if (typeof value !== 'string' || value.length === 0 || value.length > maxLength) return '';
  return /^[A-Za-z0-9._:-]+$/.test(value) ? value : '';
}

function createApiError(data, statusCode) {
  const apiError = data?.error;
  const messageValue = typeof apiError === 'string'
    ? apiError
    : apiError?.message || apiError?.code || data?.message || `HTTP ${statusCode}`;
  const message = sanitizeDiagnosticText(messageValue) || `HTTP ${statusCode}`;
  const requestId = [data?.request_id, data?.requestId, apiError?.request_id, apiError?.requestId]
    .map((value) => safeDiagnosticIdentifier(value, 80))
    .find(Boolean) || '';
  const attempts = Array.isArray(apiError?.attempts)
    ? apiError.attempts.slice(0, 5).flatMap((attempt) => {
      if (!attempt || typeof attempt !== 'object') return [];
      const summary = {
        engine: safeDiagnosticIdentifier(attempt.engine, 40) || 'unknown',
        code: safeDiagnosticIdentifier(attempt.code, 80),
        status_code: Number.isInteger(attempt.status_code) && attempt.status_code >= 100 && attempt.status_code <= 599
          ? attempt.status_code
          : null,
        message: sanitizeDiagnosticText(attempt.message, 180)
      };
      return [summary];
    })
    : [];
  const details = [];
  if (requestId) details.push(`request_id: ${requestId}`);
  if (attempts.length) {
    details.push(`attempts: ${attempts.map((attempt, index) => {
      const fields = [`${index + 1}. ${attempt.engine}`];
      if (attempt.code) fields.push(attempt.code);
      if (attempt.status_code !== null) fields.push(`HTTP ${attempt.status_code}`);
      if (attempt.message) fields.push(attempt.message);
      return fields.join(' — ');
    }).join(' | ')}`);
  }
  const error = new Error(details.length ? `${message} (${details.join('; ')})` : message);
  error.statusCode = statusCode;
  if (requestId) error.requestId = requestId;
  if (attempts.length) error.attempts = attempts;
  return error;
}

async function postWithFallback(endpointPath, payload) {
  const bases = [API_BASE];
  if (FALLBACK_BASE && FALLBACK_BASE !== API_BASE) bases.push(FALLBACK_BASE);

  let lastError = null;
  for (const base of bases) {
    try {
      const resp = await fetch(`${base}${endpointPath}`, {
        method: 'POST',
        headers: authHeaders(),
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(150000)
      });
      let data;
      try {
        data = await resp.json();
      } catch (parseError) {
        if (resp.ok) throw new Error('Cobalt API 回傳無效 JSON');
      }
      if (!resp.ok || data?.status === 'error') {
        const apiError = createApiError(data, resp.status);
        if (resp.status >= 400 && resp.status < 500) throw apiError;
        lastError = apiError;
        continue;
      }
      return data;
    } catch (err) {
      if (err?.statusCode >= 400 && err.statusCode < 500) throw err;
      lastError = err;
    }
  }
  if (!lastError) throw new Error('無法連線至 Cobalt 下載伺服器');
  const safeError = new Error(sanitizeDiagnosticText(lastError.message) || '無法連線至 Cobalt 下載伺服器');
  if (lastError.statusCode !== undefined) safeError.statusCode = lastError.statusCode;
  if (lastError.requestId) safeError.requestId = lastError.requestId;
  if (lastError.attempts) safeError.attempts = lastError.attempts;
  throw safeError;
}

async function callTool(name, args) {
  if (name === 'cobalt_preview_media') {
    return postWithFallback('/api/preview', { url: String(args?.url || '') });
  }

  if (name === 'cobalt_download_media') {
    const engineMode = args?.engine_mode === undefined ? 'auto' : args.engine_mode;
    if (!['auto', 'yt-dlp', 'cobalt-official'].includes(engineMode)) {
      throw new Error('Invalid engine_mode: expected auto, yt-dlp, or cobalt-official');
    }
    const payload = {
      url: String(args?.url || ''),
      downloadMode: args?.mode || 'auto',
      videoQuality: args?.quality || '1080',
      audioFormat: args?.audio_format || 'mp3',
      engineMode
    };
    const data = await postWithFallback('/api/cobalt', payload);

    const saveDir = String(args?.save_to_dir || DEFAULT_SAVE_DIR || '').trim();
    if (saveDir) {
      const savedPaths = [];
      if (data.status === 'picker' && Array.isArray(data.picker)) {
        for (let i = 0; i < data.picker.length; i += 1) {
          const item = data.picker[i];
          if (item?.url) {
            const p = await downloadFileToDisk(item.url, saveDir, item.filename || `item_${i + 1}.mp4`);
            savedPaths.push(p);
          }
        }
      } else if (data.url) {
        const p = await downloadFileToDisk(data.url, saveDir, data.filename || 'download.mp4');
        savedPaths.push(p);
      }
      data.saved_paths = savedPaths;
    }
    return data;
  }

  throw new Error(`Unknown tool: ${name}`);
}

// ---------------------------------------------------------------------------
// MCP Stdio Transport (supports both newline-delimited JSON-RPC & Content-Length)
// ---------------------------------------------------------------------------
let useContentLength = false;

function sendMessage(msg) {
  const json = JSON.stringify(msg);
  if (useContentLength) {
    const byteLen = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

async function handleRpc(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;

  // Notifications have no id and require no response
  if (id === undefined || id === null) return;

  try {
    if (method === 'initialize') {
      const clientProto = params?.protocolVersion || '2024-11-05';
      return sendMessage({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: clientProto,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO
        }
      });
    }

    if (method === 'ping') {
      return sendMessage({ jsonrpc: '2.0', id, result: {} });
    }

    if (method === 'tools/list') {
      return sendMessage({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      try {
        const output = await callTool(toolName, toolArgs);
        return sendMessage({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
            isError: false
          }
        });
      } catch (toolErr) {
        return sendMessage({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: `Error: ${toolErr.message}` }],
            isError: true
          }
        });
      }
    }

    if (method === 'resources/list') {
      return sendMessage({ jsonrpc: '2.0', id, result: { resources: [] } });
    }

    if (method === 'prompts/list') {
      return sendMessage({ jsonrpc: '2.0', id, result: { prompts: [] } });
    }

    return sendMessage({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` }
    });
  } catch (err) {
    return sendMessage({
      jsonrpc: '2.0',
      id,
      error: { code: -32603, message: err.message || 'Internal error' }
    });
  }
}

let buffer = Buffer.alloc(0);

function drainBuffer() {
  while (buffer.length > 0) {
    const preview = buffer.slice(0, 32).toString('utf8');
    if (preview.startsWith('Content-Length:')) {
      useContentLength = true;
      const headerEnd = buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) return;
      const headerStr = buffer.slice(0, headerEnd).toString('utf8');
      const m = headerStr.match(/Content-Length:\s*(\d+)/i);
      const len = m ? Number(m[1]) : 0;
      const totalNeeded = headerEnd + 4 + len;
      if (buffer.length < totalNeeded) return;
      const bodyStr = buffer.slice(headerEnd + 4, totalNeeded).toString('utf8');
      buffer = buffer.slice(totalNeeded);
      try { handleRpc(JSON.parse(bodyStr)); } catch (_) {}
    } else {
      const nlIndex = buffer.indexOf('\n');
      if (nlIndex === -1) return;
      const line = buffer.slice(0, nlIndex).toString('utf8').trim();
      buffer = buffer.slice(nlIndex + 1);
      if (line) {
        try { handleRpc(JSON.parse(line)); } catch (_) {}
      }
    }
  }
}

process.stdin.on('data', (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  drainBuffer();
});
