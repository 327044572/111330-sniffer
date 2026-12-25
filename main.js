/**
 * 网页媒体嗅探（独立插件）。
 *
 * 组成：
 * - 插件主窗口：嗅探列表、下载任务、历史、设置（ui/index.html，走 _kit 底座）。
 * - 浏览器视图：插件自己的一个 BrowserWindow，打开用户输入的任意网址；导航 / 前进后退 / 刷新
 *   都由插件主进程控制。宿主没有给插件开放 <webview>（进程隔离下 BrowserWindow 的
 *   webPreferences.webviewTag 会被宿主白名单过滤），也没有 BrowserView / WebContentsView，
 *   所以这里用独立的浏览窗口，而不是嵌在插件页面里。
 * - 网络监听：ctx.partition 上的 session.webRequest.onHeadersReceived。它监听整个会话，
 *   页面自己、所有 iframe、fetch/xhr、video/audio 发出的请求都能看到；按响应头与地址判定媒体类型。
 * - 下载：插件自己用 Node 的 fetch 流式写盘（lib/download.js），带桌面 UA、来源页 Referer 和会话 Cookie；
 *   不走客户端下载中心 —— 嗅探在会话上注册了 webRequest 监听，客户端内核会把带跨域 Referer 的
 *   session.fetch 请求直接拦掉（net::ERR_BLOCKED_BY_CLIENT）。按来源域名建子目录，失败自动重试一次并翻译中文原因；
 *   没有 content-length 的 FLV 是直播流，按「录制」处理：点「停止」保存已录到的部分。
 */

'use strict';

const fs = require('fs');
const path = require('path');
const electron = require('electron');
const { createApp } = require('./kit/main/app');
const util = require('./kit/main/util');
const { UA } = require('./kit/main/http');
const sniff = require('./lib/sniff');
const download = require('./lib/download');
const netease = require('./lib/netease');

const SETTINGS = {
  maxItems: 800,
  probeM3u8: true,
  mergeStream: true
};

const MAX_BATCH = 200;
const PROBE_CONCURRENCY = 2;
const PROBE_TIMEOUT_MS = 15000;
const PROBE_MAX_BYTES = 4 * 1024 * 1024;
const NAV_TIMEOUT_MS = 20000;
const VOD_SIG_MAX = 80;
const VOD_SIG_TTL_MS = 6 * 60 * 60 * 1000;
const NETEASE_KEY_MAX_BYTES = 4096;

const AUTO_PLAY_JS = `(() => {
  const els = document.querySelectorAll('video, audio');
  let n = 0;
  for (const el of els) {
    try {
      const p = el.play();
      if (p && p.catch) p.catch(() => {
        try { el.muted = true; el.play().catch(() => {}); } catch (e) { /* ignore */ }
      });
      n += 1;
    } catch (e) { /* ignore */ }
  }
  return n;
})()`;

const state = {
  store: new sniff.SnifferStore(),
  session: null,
  captureInstalled: false,
  limitWarned: false,
  probeHttp: null,
  probeQueue: [],
  probing: 0,
  probed: new Set(),
  /** 云课堂播放器请求过的 vod 信息接口：videoId → { url, at }（下载时再请求一次拿新密钥） */
  vodSigs: new Map(),
  browser: {
    win: null,
    history: [],
    index: -1,
    loading: false,
    url: '',
    title: '',
    error: '',
    nav: null
  }
};

let app = null;

/** 正在录制的直播流：token → AbortController（点「停止」时让它正常收尾） */
const liveStops = new Map();

// ---------------- 小工具 ----------------

function clamp(value, min, max, fallback) {
  const n = Math.round(Number(value));
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
}

function view(entry) {
  const formatKey = sniff.formatKey(entry);
  return Object.assign({}, entry, {
    typeLabel: sniff.TYPE_LABELS[entry.type] || entry.type,
    formatKey,
    formatLabel: sniff.formatLabel(entry),
    formatKeyLabel: sniff.formatKeyLabel(formatKey),
    stream: sniff.isStream(entry),
    host: sniff.hostFolder(entry.url),
    filename: sniff.filenameFor(entry),
    mergeFilename: sniff.isStream(entry) ? sniff.mergeFilenameFor(entry) : ''
  });
}

function headerValue(headers, name) {
  if (!headers || typeof headers !== 'object') return '';
  const want = String(name).toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (String(key).toLowerCase() !== want) continue;
    if (Array.isArray(value)) return value.length ? String(value[0]) : '';
    return String(value === undefined || value === null ? '' : value);
  }
  return '';
}

/** webRequest 的事件对象会被宿主序列化成 {}；不同事件的第一个参数因此可能是事件、也可能是数据 */
function stripEvent(args) {
  const list = Array.isArray(args) ? args.slice() : [];
  if (list.length >= 2 && (list[0] === null || typeof list[0] === 'object')) list.shift();
  return list;
}

// ---------------- 浏览器视图 ----------------

function snapshot() {
  const b = state.browser;
  return {
    open: !!(b.win && !b.win.isDestroyed()),
    url: b.url,
    title: b.title,
    loading: b.loading,
    error: b.error,
    canBack: b.index > 0,
    canForward: b.index >= 0 && b.index < b.history.length - 1,
    historyLength: b.history.length
  };
}

function emitBrowser() {
  if (app) app.emit('browser:state', snapshot());
}

function resetBrowserState() {
  const b = state.browser;
  if (b.nav && b.nav.timer) clearTimeout(b.nav.timer);
  b.history = [];
  b.index = -1;
  b.loading = false;
  b.url = '';
  b.title = '';
  b.error = '';
  b.nav = null;
}

function autoPlaySafely(win) {
  if (!win || win.isDestroyed()) return;
  win.webContents.executeJavaScript(AUTO_PLAY_JS, false).catch(() => {});
}

function attachBrowserEvents(win) {
  const wc = win.webContents;

  wc.on('did-start-loading', () => {
    state.browser.loading = true;
    emitBrowser();
  });
  wc.on('did-stop-loading', () => {
    state.browser.loading = false;
    emitBrowser();
  });
  wc.on('did-navigate', (...args) => {
    const list = stripEvent(args);
    onNavigated(String(list[0] || ''), false);
  });
  wc.on('did-navigate-in-page', (...args) => {
    const list = stripEvent(args);
    if (list[1] === false) return;
    onNavigated(String(list[0] || ''), true);
  });
  wc.on('page-title-updated', (...args) => {
    const list = stripEvent(args);
    const title = String(list[0] || '');
    if (title) {
      state.browser.title = title;
      emitBrowser();
    }
  });
  wc.on('did-fail-load', (...args) => {
    const list = stripEvent(args);
    const code = Number(list[0]);
    const desc = String(list[1] || '');
    const url = String(list[2] || '');
    const isMain = list[3] !== false;
    if (!isMain) return;
    if (code === -3 || /ERR_ABORTED/i.test(desc)) return;
    onLoadFailed(desc || `ERR_${code}`, url);
  });
  wc.on('did-finish-load', () => {
    setTimeout(() => autoPlaySafely(win), 800);
    setTimeout(() => autoPlaySafely(win), 2600);
  });
  if (typeof wc.setWindowOpenHandler === 'function') {
    wc.setWindowOpenHandler(({ url }) => {
      const target = String(url || '').trim();
      if (/^https?:\/\//i.test(target)) {
        try { openUrl(target, { focus: false }); } catch (e) { /* ignore */ }
      }
      return { action: 'deny' };
    });
  }

  win.on('closed', () => {
    if (state.browser.win === win) {
      resetBrowserState();
      state.browser.win = null;
      emitBrowser();
    }
  });
}

function ensureBrowser() {
  const b = state.browser;
  if (b.win && !b.win.isDestroyed()) return b.win;
  const win = new electron.BrowserWindow({
    width: 1080,
    height: 820,
    minWidth: 640,
    minHeight: 480,
    title: `${app.title()} · 浏览器视图`,
    show: true,
    autoHideMenuBar: true,
    backgroundColor: '#ffffff',
    webPreferences: {
      partition: app.ctx.partition || undefined,
      contextIsolation: true,
      nodeIntegration: false,
      backgroundThrottling: false
    }
  });
  b.win = win;
  b.history = [];
  b.index = -1;
  b.loading = false;
  b.url = '';
  b.title = '';
  b.error = '';
  b.nav = null;
  // 站点经常按 UA 给不同页面；用和下载一致的桌面 Chrome UA
  try { win.webContents.setUserAgent(UA.desktop); } catch (e) { /* ignore */ }
  attachBrowserEvents(win);
  return win;
}

function pushHistory(url) {
  const b = state.browser;
  if (b.index >= 0 && b.history[b.index] === url) return;
  b.history = b.history.slice(0, b.index + 1);
  b.history.push(url);
  b.index = b.history.length - 1;
}

function onNavigated(url, inPage) {
  if (!/^https?:\/\//i.test(url)) return;
  const b = state.browser;
  const nav = b.nav;
  if (nav && nav.timer) clearTimeout(nav.timer);
  b.nav = null;
  b.url = url;
  b.error = '';
  b.loading = false;

  if (nav && nav.fromHistory) {
    // 前进 / 后退：只更新当前这一格，不能把前进记录截掉
    if (b.index < 0 || b.index >= b.history.length) {
      b.history = [url];
      b.index = 0;
    } else {
      b.history[b.index] = url;
    }
  } else if (inPage) {
    pushHistory(url);
  } else if (!(b.index >= 0 && b.history[b.index] === url)) {
    pushHistory(url);
  }
  emitBrowser();
}

function onLoadFailed(desc, url) {
  const b = state.browser;
  const nav = b.nav;
  if (nav && nav.timer) clearTimeout(nav.timer);
  b.nav = null;
  b.loading = false;
  // 后退 / 前进失败时把指针退回去，否则界面上的位置会和实际页面不一致
  if (nav && nav.fromHistory && b.index !== nav.prevIndex) b.index = nav.prevIndex;
  b.error = sniff.translateError({ message: `${desc} ${url}` });
  emitBrowser();
}

/** 打开（或复用）浏览器窗口并加载地址 */
function openUrl(raw, options) {
  const o = options || {};
  const target = sniff.normalizeAddress(raw);
  if (!target) throw util.userError('请输入完整网址，例如 https://example.com/（也可以直接粘贴媒体页面链接）');
  const win = ensureBrowser();
  const b = state.browser;
  if (b.nav && b.nav.timer) clearTimeout(b.nav.timer);
  b.url = target;
  b.error = '';
  b.loading = true;
  b.nav = {
    fromHistory: false,
    prevIndex: b.index,
    timer: setTimeout(() => { if (b.nav) b.nav = null; }, NAV_TIMEOUT_MS)
  };
  emitBrowser();
  Promise.resolve(win.loadURL(target)).catch((err) => {
    const text = String((err && err.message) || err || '');
    if (/ERR_ABORTED/i.test(text)) return;
    onLoadFailed(text, target);
  });
  if (o.focus !== false) {
    try { win.show(); win.focus(); } catch (e) { /* ignore */ }
  }
  return snapshot();
}

function goHistory(delta) {
  const b = state.browser;
  const next = b.index + delta;
  if (!b.win || b.win.isDestroyed() || next < 0 || next >= b.history.length) return snapshot();
  const prevIndex = b.index;
  b.index = next;
  b.url = b.history[next];
  b.error = '';
  b.loading = true;
  b.nav = {
    fromHistory: true,
    prevIndex,
    timer: setTimeout(() => { if (b.nav) b.nav = null; }, NAV_TIMEOUT_MS)
  };
  emitBrowser();
  const target = b.history[next];
  Promise.resolve(b.win.loadURL(target)).catch((err) => {
    const text = String((err && err.message) || err || '');
    if (/ERR_ABORTED/i.test(text)) return;
    onLoadFailed(text, target);
  });
  return snapshot();
}

function reloadBrowser() {
  const b = state.browser;
  if (!b.win || b.win.isDestroyed()) throw util.userError('浏览器视图还没有打开');
  b.error = '';
  b.loading = true;
  b.win.webContents.reload();
  emitBrowser();
  return snapshot();
}

function focusBrowser() {
  const b = state.browser;
  if (!b.win || b.win.isDestroyed()) throw util.userError('浏览器视图还没有打开');
  b.win.show();
  b.win.focus();
  return snapshot();
}

function closeBrowser() {
  const b = state.browser;
  if (b.win && !b.win.isDestroyed()) b.win.close();
  return snapshot();
}

// ---------------- 嗅探 ----------------

function currentMax() {
  return clamp(app.settings.get('maxItems'), 100, 5000, SETTINGS.maxItems);
}

function installCapture() {
  if (state.captureInstalled) return;
  const ses = electron.session.fromPartition(app.ctx.partition);
  if (!ses || !ses.webRequest || typeof ses.webRequest.onHeadersReceived !== 'function') {
    app.log('当前会话不支持 webRequest，无法嗅探');
    return;
  }
  state.session = ses;
  ses.webRequest.onHeadersReceived({ urls: ['<all_urls>'] }, (details, callback) => {
    try {
      capture(details || {});
    } catch (err) {
      app.log('处理嗅探请求失败：', (err && err.message) || err);
    }
    try { callback({}); } catch (e) { /* 宿主已收回回调 */ }
  });
  state.captureInstalled = true;
}

function warnLimitOnce(text) {
  if (state.limitWarned) return;
  state.limitWarned = true;
  app.emit('sniff:notice', { text: text || '嗅探列表已达到上限，后面的请求没有继续记录；可以点「清空」后重新嗅探，或在设置里调大上限。' });
}

function pickPageUrl(referrer) {
  const ref = String(referrer || '');
  if (/^https?:\/\//i.test(ref)) return ref;
  const current = state.browser.url;
  return /^https?:\/\//i.test(current) ? current : '';
}

/**
 * 云课堂播放器每次播放前会请求 vod 信息接口（带 videoId + signature）。
 * 下载时用这条 signature 再请求一次，就能拿到新的密钥；signature 本身不放进嗅探列表。
 */
function rememberVodRequest(url) {
  const info = netease.parseVodRequest(url);
  if (!info) return;
  if (!netease.isNeteaseHost(url)) return;
  state.vodSigs.set(info.videoId, { url: info.url, at: Date.now() });
  const now = Date.now();
  for (const [id, rec] of state.vodSigs) {
    if (!rec || now - rec.at > VOD_SIG_TTL_MS) state.vodSigs.delete(id);
  }
  while (state.vodSigs.size > VOD_SIG_MAX) {
    const oldest = state.vodSigs.keys().next().value;
    if (oldest === undefined) break;
    state.vodSigs.delete(oldest);
  }
}

function vodSignatureFor(videoId) {
  const rec = state.vodSigs.get(String(videoId || ''));
  if (!rec) return null;
  if (Date.now() - rec.at > VOD_SIG_TTL_MS) {
    state.vodSigs.delete(String(videoId));
    return null;
  }
  return rec;
}

function capture(details) {
  const url = String(details.url || '');
  if (!/^https?:\/\//i.test(url)) return;
  if (sniff.shouldIgnoreRequest(details)) return;
  rememberVodRequest(url);
  const contentType = headerValue(details.responseHeaders, 'content-type');
  const size = Number(headerValue(details.responseHeaders, 'content-length')) || 0;
  const result = sniff.classify(url, { contentType, resourceType: details.resourceType });
  if (result.skip) return;

  state.store.setMax(currentMax());
  const pageUrl = pickPageUrl(details.referrer);
  const add = state.store.add({
    url,
    type: result.type,
    format: result.format,
    contentType,
    resourceType: details.resourceType,
    size,
    pageUrl,
    referrer: details.referrer,
    status: details.statusCode,
    at: Date.now()
  });
  if (add.skipped === 'limit') {
    warnLimitOnce();
    return;
  }
  if (!add.entry) return;
  if (add.duplicate) {
    app.emit('sniff:update', view(add.entry));
    return;
  }
  app.emit('sniff:add', view(add.entry));
  if (add.entry.type === 'm3u8') scheduleProbe(add.entry);
}

function scheduleProbe(entry) {
  if (!entry || state.probed.has(entry.key)) return;
  state.probed.add(entry.key);
  if (!app.settings.get('probeM3u8')) {
    entry.probeState = 'skipped';
    app.emit('sniff:update', view(entry));
    return;
  }
  entry.probeState = 'pending';
  app.emit('sniff:update', view(entry));
  state.probeQueue.push(entry);
  pumpProbes();
}

function pumpProbes() {
  while (state.probing < PROBE_CONCURRENCY && state.probeQueue.length) {
    const entry = state.probeQueue.shift();
    state.probing += 1;
    runProbe(entry)
      .catch(() => {})
      .then(() => {
        state.probing -= 1;
        pumpProbes();
      });
  }
}

async function runProbe(entry) {
  try {
    const text = await state.probeHttp.text(entry.url, {
      referer: entry.pageUrl || '',
      ua: 'desktop',
      timeout: PROBE_TIMEOUT_MS,
      maxBytes: PROBE_MAX_BYTES
    });
    if (!/^\s*#EXTM3U/i.test(String(text || ''))) throw new Error('服务器返回的不是 m3u8 清单');
    const info = sniff.parsePlaylist(text);
    entry.encrypted = info.encrypted;
    entry.keyMethod = info.keyMethod;
    entry.playlist = {
      kind: info.kind,
      variants: info.variants,
      segments: info.segments,
      keyCount: info.keyCount
    };
    if (info.kind === 'master') entry.format = 'master';
    else if (info.kind === 'media') entry.format = 'media';
    entry.probeState = 'done';
    entry.probeError = '';
  } catch (err) {
    entry.probeState = 'failed';
    entry.encrypted = null;
    entry.probeError = sniff.translateError(err);
  }
  if (app) app.emit('sniff:update', view(entry));
}

// ---------------- 下载 ----------------

function resolveEntries(urls) {
  const list = Array.isArray(urls) ? urls.slice(0, MAX_BATCH) : [];
  const out = [];
  for (const raw of list) {
    const entry = state.store.get(String(raw || ''));
    if (entry && !out.includes(entry)) out.push(entry);
  }
  return out;
}

async function runJob(job, entry, target) {
  const dir = target.dir;
  const file = path.join(dir, target.filename);
  const live = !!target.live;
  const stop = new AbortController();
  if (live) liveStops.set(target.token, stop);
  let lastError = null;
  try {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      job.throwIfCanceled();
      if (live && stop.signal.aborted) break;
      try {
        const text = live ? '录制中（点「停止」保存）' : '下载中';
        job.update({ text: attempt === 0 ? text : '失败后正在重试一次…' });
        const headers = sniff.downloadHeaders(entry, UA.desktop);
        const cookie = await cookieHeaderFor(entry.url);
        if (cookie) headers.Cookie = cookie;
        job.throwIfCanceled();
        const result = await download.saveFile(entry.url, file, {
          headers,
          signal: job.signal,
          stopSignal: live ? stop.signal : null,
          onProgress: (info) => {
            if (live) {
              job.update({ received: info.received, speed: info.speed, text });
              return;
            }
            const percent = info.total > 0 ? Math.min(99.9, (info.received / info.total) * 100) : 0;
            job.update({ received: info.received, total: info.total, speed: info.speed, percent });
          }
        });
        entry.downloadedPath = result.path;
        app.emit('sniff:downloaded', { url: entry.url, path: result.path, size: result.size });
        return { path: result.path, size: result.size, quality: sniff.TYPE_LABELS[entry.type] || '' };
      } catch (err) {
        if (err && err.code === 'ABORTED') throw err;
        lastError = err;
        if (live && stop.signal.aborted) break;
        if (attempt === 0) {
          try {
            await util.sleep(700, job.signal);
          } catch (e) {
            throw e;
          }
        }
      }
    }
  } finally {
    if (live) liveStops.delete(target.token);
  }
  if (live && stop.signal.aborted) {
    job.update({ text: '已停止录制' });
    throw Object.assign(new Error('已停止录制：还没录到内容'), { code: 'DOWNLOAD_FAILED' });
  }
  job.update({ text: '已自动重试一次，仍然失败' });
  throw Object.assign(new Error(sniff.translateError(lastError)), { code: 'DOWNLOAD_FAILED' });
}

/** 「停止录制」：只结束直播流的读取，已写入的内容照常保存成一个文件 */
function stopLive(token) {
  const key = String(token || '');
  const controller = liveStops.get(key);
  if (!controller) return { stopped: false };
  try { controller.abort(); } catch (e) { /* ignore */ }
  return { stopped: true };
}

/** 用浏览器会话里的 Cookie 拼请求头：很多片源要登录态才能取清单 / 分片 / 密钥 */
async function cookieHeaderFor(url) {
  try {
    const ses = state.session || electron.session.fromPartition(app.ctx.partition);
    if (!ses || !ses.cookies || typeof ses.cookies.get !== 'function') return '';
    const list = await ses.cookies.get({ url: String(url || '') });
    return (Array.isArray(list) ? list : [])
      .filter((c) => c && c.name && c.value !== undefined && c.value !== null)
      .map((c) => `${c.name}=${c.value}`)
      .join('; ');
  } catch (e) {
    return '';
  }
}

/**
 * 图片预览：按地址取回原图，缩到需要的大小再回给页面。
 * 列表里直接写 <img src=远程地址> 也可以显示，但很多图床要 Referer / Cookie 才给，
 * 所以失败时页面会回头调这里，由主进程带着来源页和会话 Cookie 重新取一次。
 */
const previewCache = new Map();
const PREVIEW_CACHE_MAX = 200;
const PREVIEW_MAX_BYTES = 24 * 1024 * 1024;

async function imagePreview(payload) {
  const url = String((payload && payload.url) || '');
  if (!/^https?:\/\//i.test(url)) throw util.userError('图片地址无效');
  const max = clamp(payload && payload.max, 48, 1600, 96);
  const key = `${max}|${url}`;
  if (previewCache.has(key)) return { dataUrl: previewCache.get(key) };
  const headers = sniff.downloadHeaders({ url, pageUrl: payload && payload.referer }, UA.desktop);
  const cookie = await cookieHeaderFor(url);
  if (cookie) headers.Cookie = cookie;
  let buffer;
  try {
    buffer = await app.http.buffer(url, { headers, timeout: 15000, maxBytes: PREVIEW_MAX_BYTES });
  } catch (err) {
    throw Object.assign(new Error(`取图片失败：${(err && err.message) || err}`), { code: 'PREVIEW_FAILED' });
  }
  const image = electron.nativeImage.createFromBuffer(buffer);
  if (image.isEmpty()) throw util.userError('这个图片格式没法预览（可以点「复制」在浏览器里打开）');
  const size = image.getSize();
  if (!size.width || !size.height) throw util.userError('这张图读不出尺寸，没法预览（可以点「复制」在浏览器里打开）');
  const scale = Math.min(1, max / Math.max(size.width, size.height));
  const small = scale < 1
    ? image.resize({ width: Math.max(1, Math.round(size.width * scale)), height: Math.max(1, Math.round(size.height * scale)), quality: 'good' })
    : image;
  const dataUrl = max > 200
    ? `data:image/jpeg;base64,${small.toJPEG(85).toString('base64')}`
    : small.toDataURL();
  if (!dataUrl) throw util.userError('这张图没法预览（可以点「复制」在浏览器里打开）');
  previewCache.set(key, dataUrl);
  if (previewCache.size > PREVIEW_CACHE_MAX) previewCache.delete(previewCache.keys().next().value);
  return { dataUrl, width: size.width, height: size.height };
}

/** ffmpeg 的 -headers 参数：一行一个，末尾带 CRLF */

/**
 * 网易云课堂的清单把密钥写成了 `http://127.0.0.1/hls.key` 占位符，ffmpeg 直接读会失败。
 * 这里按播放器同样的链路把真实密钥取回来，把清单和密钥挂在本机回环地址上给 ffmpeg 读。
 * 不是这种情况时返回 null，走原来的 ffmpeg 直连流程。
 * @returns {Promise<{url: string, close: () => Promise<void>}|null>}
 */
async function prepareNeteasePlaylist(job, entry, headers) {
  // 只对云课堂自己的地址、且本次抓到过它 vod 接口的片子多读一次清单；别的站点不受影响
  const urlVideoId = netease.videoIdFromPlaylist(entry.url, '');
  const maybeNetease = netease.isNeteaseHost(entry.url) || (urlVideoId && state.vodSigs.has(urlVideoId));
  if (!maybeNetease) return null;
  job.update({ text: '检查清单是否需要单独取密钥' });
  const text = await app.http.text(entry.url, {
    headers,
    timeout: PROBE_TIMEOUT_MS,
    maxBytes: PROBE_MAX_BYTES
  });
  if (!netease.hasLocalKeyPlaceholder(text)) return null;

  const videoId = urlVideoId || netease.videoIdFromPlaylist(entry.url, text);
  const sig = videoId ? vodSignatureFor(videoId) : null;
  if (!sig) {
    throw util.userError('网易云课堂的视频信息还没抓到：请先在浏览器视图里点一下播放，等视频开始播放后再点下载');
  }
  job.throwIfCanceled();
  job.update({ text: '解析网易云课堂密钥' });
  const info = await app.http.json(sig.url, {
    headers,
    timeout: PROBE_TIMEOUT_MS,
    maxBytes: PROBE_MAX_BYTES
  });
  const variant = netease.pickVariant(info, entry.url);
  if (!variant) {
    throw util.userError('这个课时没有拿到可下载的地址：可能没有购买 / 学习权限，或云课堂改了接口');
  }
  let keyUrl = '';
  try {
    keyUrl = netease.resolveKeyUrl(netease.decodeK(variant.k).keyUrl, entry.url);
  } catch (err) {
    throw util.userError(`网易云课堂密钥解析失败：${(err && err.message) || err}`);
  }
  if (!/^https?:\/\//i.test(keyUrl)) throw util.userError('网易云课堂返回的密钥地址无效');
  job.throwIfCanceled();
  const key = await app.http.buffer(keyUrl, {
    headers,
    timeout: PROBE_TIMEOUT_MS,
    maxBytes: NETEASE_KEY_MAX_BYTES
  });
  if (!key || key.length !== 16) {
    throw util.userError('网易云课堂返回的密钥长度不对：可能没有学习权限，或云课堂改了加密方式');
  }

  const served = await netease.servePlaylist({ text, key, playlistUrl: entry.url });
  if (!served.keys || !served.segments) {
    await served.close();
    throw util.userError('网易云课堂清单里没有分片：这个课时可能已经下架');
  }
  app.log(`网易云课堂：已取回密钥（videoId=${videoId}，${served.segments} 个分片）`);
  return { url: served.url, close: served.close };
}

/**
 * m3u8 / mpd 合并下载：交给组件市场的 ffmpeg 直接读清单，边下分片边合并成一个 MP4。
 * 带 UA、Referer 和浏览器会话里的 Cookie，过防盗链；AES-128 的 HLS 由 ffmpeg 自己解密。
 * 云课堂这种密钥不可直连的片源，先换成本地清单再交给 ffmpeg。
 */
async function runStreamJob(job, entry, target) {
  const output = target.path;
  job.update({ text: '检查 ffmpeg 组件' });
  await app.requireTools(['ffmpeg']);
  job.throwIfCanceled();

  const headers = sniff.downloadHeaders(entry, UA.desktop);
  const cookie = await cookieHeaderFor(entry.url);
  if (cookie) headers.Cookie = cookie;
  job.throwIfCanceled();

  let prep = null;
  try {
    prep = await prepareNeteasePlaylist(job, entry, headers);
  } catch (err) {
    // 取消 / 已经写好的中文提示原样抛出，其余翻成中文原因
    if (err && (err.code === 'ABORTED' || err.code === 'INVALID')) throw err;
    throw Object.assign(new Error(sniff.translateError(err)), { code: (err && err.code) || 'DOWNLOAD_FAILED' });
  }

  const label = entry.format === 'mpd' || entry.format === 'f4m' ? 'ffmpeg 合并 DASH 中…' : 'ffmpeg 合并下载中…';
  // 分片点击后可能已经进过嗅探列表；这里整份清单交给 ffmpeg，让它自己选最高码率
  const args = prep
    ? sniff.ffmpegArgsForLocalPlaylist(prep.url, output, headers)
    : sniff.ffmpegArgsFor(entry, { headers, output });

  job.update({ percent: 1, text: label });
  try {
    await app.media.ffmpeg(args, {
      signal: job.signal,
      onProgress: (p) => {
        if (!p) return;
        if (typeof p.percent === 'number' && Number.isFinite(p.percent)) {
          job.update({ percent: Math.min(99, Math.max(1, p.percent)), text: label });
        } else if (p.seconds) {
          job.update({ text: `${label}（已处理 ${Math.round(p.seconds)} 秒）` });
        }
      }
    });
  } catch (err) {
    try { fs.rmSync(output, { force: true }); } catch (e) { /* ignore */ }
    throw err;
  } finally {
    if (prep) {
      try { await prep.close(); } catch (e) { /* ignore */ }
    }
  }

  let size = 0;
  try { size = fs.statSync(output).size; } catch (e) { size = 0; }
  if (!size) {
    try { fs.rmSync(output, { force: true }); } catch (e) { /* ignore */ }
    throw Object.assign(new Error('ffmpeg 没有生成有效文件：清单可能需要登录、分片地址已失效，或片源是 DRM 加密'), { code: 'DOWNLOAD_FAILED' });
  }
  entry.downloadedPath = output;
  app.emit('sniff:downloaded', { url: entry.url, path: output, size });
  return { path: output, size, quality: entry.format === 'mpd' ? 'DASH → MP4' : 'M3U8 → MP4' };
}

function startDownloads(payload) {
  const items = resolveEntries(payload && payload.urls);
  if (!items.length) throw util.userError('请先勾选要下载的媒体（也可以直接点某一行的「下载」）');
  const raw = !!(payload && payload.raw);
  const merge = app.settings.get('mergeStream') !== false;
  let started = 0;
  const names = [];
  for (const entry of items) {
    const dir = app.subDir(sniff.hostFolder(entry.url));
    const streaming = !raw && merge && sniff.isStream(entry);
    const base = streaming ? sniff.mergeFilenameFor(entry) : sniff.filenameFor(entry);
    const filename = path.basename(util.uniquePath(dir, base));
    // 没有 content-length 的 FLV 是直播：一直推流、永远下不完，按「录制」处理
    const live = !streaming && sniff.isLiveStream(entry);
    const token = live ? `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}` : '';
    app.jobs.start({
      title: filename,
      kind: live ? 'live' : sniff.jobKind(entry.type),
      source: entry.pageUrl || entry.url,
      meta: {
        key: `sniff:${entry.key}`,
        url: entry.url,
        referer: entry.pageUrl || '',
        merge: streaming
      },
      retry: { name: 'download', payload: { urls: [entry.url], raw } },
      stop: live ? { name: 'sniff.stop', payload: { token }, text: '停止录制' } : null
    }, streaming
      ? (job) => runStreamJob(job, entry, { dir, path: path.join(dir, filename) })
      : (job) => runJob(job, entry, { dir, filename, live, token }));
    names.push(filename);
    started += 1;
  }
  return { started, names };
}

async function exportList(payload) {
  const entries = state.store.list();
  if (!entries.length) throw util.userError('嗅探列表是空的，没有可导出的内容');
  const csv = sniff.toCsv(entries);
  const target = payload && payload.path ? path.resolve(String(payload.path)) : '';
  if (target) {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, csv, 'utf8');
    return { path: target, count: entries.length };
  }
  const res = await electron.dialog.showSaveDialog(app.win || undefined, {
    title: '导出嗅探列表',
    defaultPath: path.join(app.downloadDir(), sniff.csvFilename('web-sniffer')),
    filters: [{ name: 'CSV 表格', extensions: ['csv'] }, { name: '所有文件', extensions: ['*'] }]
  });
  if (!res || res.canceled || !res.filePath) return { canceled: true };
  fs.mkdirSync(path.dirname(res.filePath), { recursive: true });
  fs.writeFileSync(res.filePath, csv, 'utf8');
  return { path: res.filePath, count: entries.length };
}

// ---------------- 入口 ----------------

module.exports = createApp({
  title: '网页媒体嗅探',
  page: 'ui/index.html',
  width: 1180,
  height: 800,
  minWidth: 980,
  minHeight: 620,
  historyMax: 2000,
  tools: ['ffmpeg'],
  settings: SETTINGS,
  setup(instance) {
    app = instance;
    state.probeHttp = app.http;
    state.store = new sniff.SnifferStore({ max: currentMax() });
    installCapture();

    app.handle('browser.open', (p) => openUrl(p && p.url));
    app.handle('browser.navigate', (p) => openUrl(p && p.url));
    app.handle('browser.back', () => goHistory(-1));
    app.handle('browser.forward', () => goHistory(1));
    app.handle('browser.reload', () => reloadBrowser());
    app.handle('browser.focus', () => focusBrowser());
    app.handle('browser.close', () => closeBrowser());
    app.handle('browser.state', () => snapshot());

    app.handle('sniff.list', () => {
      state.store.setMax(currentMax());
      return {
        entries: state.store.list().map(view),
        total: state.store.entries.length,
        max: state.store.max,
        browser: snapshot()
      };
    });
    app.handle('sniff.clear', () => {
      state.store.clear();
      state.limitWarned = false;
      state.probeQueue.length = 0;
      state.probed.clear();
      state.vodSigs.clear();
      app.emit('sniff:reset', { total: 0 });
      return { total: 0 };
    });

    app.handle('download', (p) => startDownloads(p));
    app.handle('sniff.stop', (p) => stopLive(p && p.token));
    app.handle('export.list', (p) => exportList(p));
    app.handle('sniff.preview', (p) => imagePreview(p));
  },
  teardown() {
    for (const controller of liveStops.values()) {
      try { controller.abort(); } catch (e) { /* ignore */ }
    }
    liveStops.clear();
    try {
      if (state.session && state.captureInstalled && state.session.webRequest) {
        state.session.webRequest.onHeadersReceived(null);
      }
    } catch (e) { /* ignore */ }
    state.captureInstalled = false;
    state.session = null;
    state.probeQueue.length = 0;
    state.probed.clear();
    state.vodSigs.clear();
    const win = state.browser.win;
    if (win && !win.isDestroyed()) {
      try { win.destroy(); } catch (e) { /* ignore */ }
    }
    state.browser.win = null;
    resetBrowserState();
    state.store.clear();
    app = null;
  }
});