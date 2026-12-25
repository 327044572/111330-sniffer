/**
 * 网易云课堂（study.163.com / vod.study.163.com）HLS 适配。
 *
 * 云课堂的 m3u8 里密钥地址被写成了占位符 `http://127.0.0.1/hls.key`：
 * 播放器自己从 vod 接口拿一个加密的 k 字段，解出真实的密钥地址再去取 16 字节密钥，
 * 所以通用 ffmpeg 直接读清单会因为连不上 127.0.0.1 而失败。
 *
 * 这里负责把这条链路补上（只处理用户自己已经能在网页里播放的课）：
 * - 从播放器请求的 `vod.study.163.com/eds/api/v1/vod/video?...` 里认出 videoId / signature；
 * - 用 signature 再取一次视频信息，拿到 k；
 * - 解开 k 得到密钥地址，取回 16 字节密钥；
 * - 把清单里的占位密钥换成插件自己的密钥地址、分片补成绝对地址，
 *   挂在本机回环地址上交给 ffmpeg（走 http 输入，Referer / Cookie 才会带到每个分片请求）。
 *
 * 本文件不依赖 Electron；网络请求由 main.js 用插件底座的 http 发，测试可以直接 require。
 */

'use strict';

const crypto = require('crypto');
const http = require('http');

/** k 字段的 AES-CBC 密码（云课堂网页播放器里用的固定值，站点改动时需要跟着更新） */
const KEY_PASSWORD = '3fp4xs922ouw5q72';

const VOD_PATH_RE = /\/eds\/api\/v1\/vod\/video(?:\/|$)/i;
const LOCAL_HOST_RE = /^(?:https?:)?\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i;
const LOCAL_KEY_URI_RE = /URI="((?:https?:)?\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d+)?\/[^"]*)"/i;
const VIDEO_ID_RE = /(\d{5,})_[0-9a-zA-Z]+_/;

/** 云课堂的链路只对这些域名生效（避免误碰别的站点） */
function isNeteaseHost(url) {
  try {
    const host = new URL(String(url || '')).hostname.toLowerCase();
    return /(^|\.)126\.net$/i.test(host) || /(^|\.)study\.163\.com$/i.test(host) || /(^|\.)163\.com$/i.test(host);
  } catch (e) {
    return false;
  }
}

/** vod 信息接口：?videoId=...&signature=...&clientType=1 */
function parseVodRequest(raw) {
  const url = String(raw || '');
  if (!/^https?:\/\//i.test(url)) return null;
  let u;
  try { u = new URL(url); } catch (e) { return null; }
  if (!VOD_PATH_RE.test(u.pathname)) return null;
  const videoId = u.searchParams.get('videoId') || '';
  const signature = u.searchParams.get('signature') || '';
  if (!/^\d{3,}$/.test(videoId) || !signature) return null;
  return { videoId, signature, url };
}

function isLocalKeyUri(uri) {
  return LOCAL_HOST_RE.test(String(uri || '').trim());
}

/** 清单里是否有「指向本机」的密钥占位（云课堂的特征） */
function hasLocalKeyPlaceholder(text) {
  const lines = String(text || '').split(/\r?\n/);
  for (const line of lines) {
    if (!/^#EXT-X-(?:SESSION-)?KEY:/i.test(line.trim())) continue;
    if (LOCAL_KEY_URI_RE.test(line)) return true;
  }
  return false;
}

/** 从清单地址（或分片名）里取 videoId：1008005900_0eeb...._esd.m3u8 */
function videoIdFromPlaylist(url, text) {
  const fromPath = (value) => {
    const raw = String(value || '');
    try {
      const name = new URL(raw).pathname.split('/').pop() || '';
      const m = name.match(VIDEO_ID_RE);
      if (m) return m[1];
    } catch (e) { /* 相对地址交给下面的裸串匹配 */ }
    const m = raw.split('?')[0].match(VIDEO_ID_RE);
    return m ? m[1] : '';
  };
  const direct = fromPath(url);
  if (direct) return direct;
  const lines = String(text || '').split(/\r?\n/);
  for (const line of lines) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const id = fromPath(t);
    if (id) return id;
  }
  return '';
}

/**
 * 解开 vod 接口返回的 k：Base64 → 前 16 字节是 IV，其余是 AES-CBC 密文，明文是 JSON。
 * @returns {{keyUrl: string}}
 */
function decodeK(k, password) {
  const text = String(k || '').trim();
  if (!text) throw new Error('视频信息里没有 k 字段');
  let raw;
  try { raw = Buffer.from(text, 'base64'); } catch (e) { raw = null; }
  if (!raw || raw.length <= 16) throw new Error('k 字段格式不对');
  const pass = String(password || KEY_PASSWORD);
  if (Buffer.byteLength(pass, 'utf8') !== 16) throw new Error('k 解密密码长度不对');
  let plain;
  try {
    const decipher = crypto.createDecipheriv('aes-128-cbc', Buffer.from(pass, 'utf8'), raw.subarray(0, 16));
    plain = Buffer.concat([decipher.update(raw.subarray(16)), decipher.final()]).toString('utf8');
  } catch (e) {
    throw new Error('k 解密失败：云课堂可能改了加密方式');
  }
  let data;
  try { data = JSON.parse(plain); } catch (e) { throw new Error('k 解密结果不是 JSON：云课堂可能改了加密方式'); }
  const keyUrl = data && typeof data.k === 'string' ? data.k.trim() : '';
  if (!keyUrl) throw new Error('k 里没有密钥地址：云课堂可能改了加密方式');
  return { keyUrl };
}

/** `//host/x` 按清单地址的协议补全；已经是 http(s) 的原样返回 */
function absoluteUrl(base, ref) {
  const value = String(ref || '').trim();
  if (!value) return value;
  try { return new URL(value, base).href; } catch (e) { return value; }
}

function resolveKeyUrl(keyUrl, playlistUrl) {
  let value = String(keyUrl || '').trim();
  if (!value) return '';
  if (value.startsWith('//')) {
    let scheme = 'https:';
    try { scheme = new URL(String(playlistUrl || '')).protocol || 'https:'; } catch (e) { scheme = 'https:'; }
    return scheme + value;
  }
  if (/^https?:\/\//i.test(value)) return value;
  return absoluteUrl(playlistUrl, value);
}

/** 分片名里的清晰度后缀（esd / ehd / shd）→ vod 接口的 quality（1 / 2 / 3） */
function qualityFromName(url) {
  try {
    const name = new URL(String(url || '')).pathname.split('/').pop() || '';
    const m = name.match(/_([a-z]{2,4})\.(?:m3u8|mp4)$/i);
    if (!m) return 0;
    const tag = m[1].toLowerCase();
    if (tag === 'sd' || tag === 'esd') return 1;
    if (tag === 'hd' || tag === 'ehd') return 2;
    if (tag === 'shd') return 3;
    return 0;
  } catch (e) {
    return 0;
  }
}

function basenameNoQuery(url) {
  try {
    const parts = new URL(String(url || '')).pathname.split('/');
    return parts[parts.length - 1] || '';
  } catch (e) {
    return '';
  }
}

/** 在一次 vod 接口返回里挑出与当前清单对应的那一档（带 k 的） */
function pickVariant(payload, playlistUrl) {
  const videos = payload && payload.result && Array.isArray(payload.result.videos) ? payload.result.videos : [];
  const usable = videos.filter((v) => v && v.videoUrl && v.k);
  if (!usable.length) return null;
  const want = basenameNoQuery(playlistUrl);
  const byName = usable.find((v) => basenameNoQuery(v.videoUrl) === want);
  if (byName) return byName;
  const quality = qualityFromName(playlistUrl);
  if (quality) {
    const byQuality = usable.find((v) => Number(v.quality) === quality);
    if (byQuality) return byQuality;
  }
  const def = Number(payload && payload.result && payload.result.defaultQuality);
  if (def) {
    const byDefault = usable.find((v) => Number(v.quality) === def);
    if (byDefault) return byDefault;
  }
  return usable.slice().sort((a, b) => Number(b.quality || 0) - Number(a.quality || 0))[0];
}

/**
 * 把云课堂清单改写成本地可直接读的版本：
 * - 密钥占位换成同目录的 key.bin；
 * - 分片、EXT-X-MAP / EXT-X-MEDIA 等属性里的相对地址补成绝对地址（清单本身在本地）。
 * @returns {{text: string, segments: number, keys: number}}
 */
function rewritePlaylist(text, playlistUrl, keyName) {
  const keyFile = String(keyName || 'key.bin');
  const lines = String(text || '').split(/\r?\n/);
  const out = [];
  let segments = 0;
  let keys = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) { out.push(line); continue; }
    if (trimmed.startsWith('#')) {
      if (/^#EXT-X-(?:SESSION-)?KEY:/i.test(trimmed)) {
        out.push(trimmed.replace(LOCAL_KEY_URI_RE, () => { keys += 1; return `URI="${keyFile}"`; }));
        continue;
      }
      if (/^#EXT-X-(?:MAP|MEDIA|I-FRAME-STREAM-INF|PART):/i.test(trimmed) && /URI="/i.test(trimmed)) {
        out.push(trimmed.replace(/URI="([^"]*)"/gi, (m, uri) => `URI="${absoluteUrl(playlistUrl, uri)}"`));
        continue;
      }
      out.push(line);
      continue;
    }
    segments += 1;
    out.push(absoluteUrl(playlistUrl, trimmed));
  }
  return { text: out.join('\n'), segments, keys };
}

/**
 * 把改写后的清单和密钥挂在本机回环地址上，交给 ffmpeg 读。
 *
 * 为什么不直接写成本地文件：ffmpeg 对 `file` 输入不接受 `-headers`，分片请求就带不上
 * Referer / Cookie，云课堂的 CDN 可能因此拒绝。走 http 输入时 `-headers` 会带到每一个分片请求上，
 * 和浏览器播放时的请求一致。
 *
 * @param {{text: string, key: Buffer, playlistUrl?: string}} options
 * @returns {Promise<{url: string, segments: number, keys: number, close: () => Promise<void>}>}
 */
function servePlaylist(options) {
  const opts = options || {};
  const key = Buffer.from(opts.key || []);
  const bodyRef = { text: '' };
  const KEY_PATH = '/key.bin';
  const LIST_PATH = '/playlist.m3u8';
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const pathname = String(req.url || '').split('?')[0];
      if (pathname === LIST_PATH) {
        const body = Buffer.from(bodyRef.text, 'utf8');
        res.writeHead(200, { 'content-type': 'application/vnd.apple.mpegurl', 'content-length': String(body.length) });
        res.end(body);
        return;
      }
      if (pathname === KEY_PATH) {
        res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': String(key.length) });
        res.end(key);
        return;
      }
      res.writeHead(404, { 'content-length': '0' });
      res.end();
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const base = `http://127.0.0.1:${server.address().port}`;
      const rewritten = rewritePlaylist(String(opts.text || ''), opts.playlistUrl, base + KEY_PATH);
      bodyRef.text = rewritten.text;
      resolve({
        url: base + LIST_PATH,
        segments: rewritten.segments,
        keys: rewritten.keys,
        close: () => new Promise((done) => {
          try { server.close(() => done()); } catch (e) { done(); }
          if (typeof server.closeAllConnections === 'function') {
            try { server.closeAllConnections(); } catch (e) { /* ignore */ }
          }
        })
      });
    });
  });
}

module.exports = {
  KEY_PASSWORD,
  isNeteaseHost,
  parseVodRequest,
  hasLocalKeyPlaceholder,
  isLocalKeyUri,
  videoIdFromPlaylist,
  decodeK,
  resolveKeyUrl,
  qualityFromName,
  pickVariant,
  rewritePlaylist,
  servePlaylist,
  absoluteUrl
};
