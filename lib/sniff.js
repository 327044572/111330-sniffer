/**
 * 网页媒体嗅探：媒体类型判定、列表去重与排序、文件名、地址规范化、m3u8 清单解析和错误翻译。
 *
 * 这里全部是纯函数 / 纯内存结构，不依赖 Electron、不联网，单元测试可以直接 require。
 * 窗口和 webRequest 在 main.js 里接；本文件只负责「拿到一条请求后怎么记、怎么显示、怎么命名」。
 */

'use strict';

const crypto = require('crypto');
const path = require('path');

// 列表里展示的六种类型（大类；具体格式看「格式」一栏）
const TYPES = ['mp4', 'm3u8', 'segment', 'audio', 'image', 'other'];
const TYPE_LABELS = {
  mp4: '视频',
  m3u8: 'M3U8',
  segment: '分段',
  audio: '音频',
  image: '图片',
  other: '其它'
};
const TYPE_ORDER = { mp4: 0, m3u8: 1, segment: 2, audio: 3, image: 4, other: 5 };
const VIDEO_TYPES = new Set(['mp4', 'm3u8', 'segment', 'other']);

// 扩展名表尽量全覆盖：网页上真出现的老格式（avi / wmv / rmvb 等）也认，
// 认不出来的还有响应头 content-type 和浏览器的 media 标记兜底。
const VIDEO_EXT = new Set([
  'mp4', 'webm', 'ogv', 'mov', 'flv', 'm4v', 'mkv', '3gp', '3g2', 'ts', 'm2ts', 'mts',
  'avi', 'wmv', 'asf', 'mpg', 'mpeg', 'm2v', 'vob', 'rmvb', 'rm', 'f4v', 'ogm', 'divx', 'dv'
]);
const AUDIO_EXT = new Set([
  'm4a', 'mp3', 'ogg', 'oga', 'wav', 'flac', 'aac', 'opus', 'weba', 'aiff', 'aif', 'amr',
  'ac3', 'eac3', 'dts', 'mka', 'ape', 'wv', 'mid', 'midi'
]);
const IMAGE_EXT = new Set([
  'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'bmp', 'svg', 'ico', 'tif', 'tiff',
  'heic', 'heif', 'jxl', 'apng', 'cur'
]);
const SEGMENT_EXT = new Set(['ts', 'm4s', 'f4f']);
const M3U8_EXT = new Set(['m3u8', 'm3u']);
const MPD_EXT = new Set(['mpd', 'f4m']);

// 页面 / 脚本 / 样式这类扩展名后面就算响应头说是视频，也按视频命名（视频站常见的 /play.php 之类）
const PAGE_EXT = new Set([
  'php', 'asp', 'aspx', 'jsp', 'jspx', 'cgi', 'do', 'action', 'html', 'htm', 'xhtml', 'shtml',
  'json', 'txt', 'js', 'mjs', 'css', 'xml'
]);

const CONTENT_TYPE_EXT = {
  'video/mp4': '.mp4',
  'video/webm': '.webm',
  'video/ogg': '.ogv',
  'video/quicktime': '.mov',
  'video/x-flv': '.flv',
  'video/mp2t': '.ts',
  'video/iso.segment': '.m4s',
  'video/x-matroska': '.mkv',
  'video/x-msvideo': '.avi',
  'video/avi': '.avi',
  'video/x-ms-wmv': '.wmv',
  'video/x-ms-asf': '.asf',
  'video/mpeg': '.mpg',
  'video/mpv': '.mpg',
  'video/3gpp': '.3gp',
  'video/3gpp2': '.3g2',
  'video/x-m4v': '.m4v',
  'audio/mpeg': '.mp3',
  'audio/mp4': '.m4a',
  'audio/x-m4a': '.m4a',
  'audio/aac': '.aac',
  'audio/aacp': '.aac',
  'audio/ogg': '.ogg',
  'audio/wav': '.wav',
  'audio/x-wav': '.wav',
  'audio/wave': '.wav',
  'audio/flac': '.flac',
  'audio/x-flac': '.flac',
  'audio/webm': '.weba',
  'audio/opus': '.opus',
  'audio/x-aiff': '.aiff',
  'audio/aiff': '.aiff',
  'audio/amr': '.amr',
  'audio/ac3': '.ac3',
  'audio/midi': '.mid',
  'image/jpeg': '.jpg',
  'image/pjpeg': '.jpg',
  'image/png': '.png',
  'image/apng': '.apng',
  'image/gif': '.gif',
  'image/webp': '.webp',
  'image/avif': '.avif',
  'image/bmp': '.bmp',
  'image/svg+xml': '.svg',
  'image/tiff': '.tiff',
  'image/heic': '.heic',
  'image/heif': '.heif',
  'image/jxl': '.jxl',
  'image/x-icon': '.ico',
  'image/vnd.microsoft.icon': '.ico',
  'application/dash+xml': '.mpd',
  'application/vnd.apple.mpegurl': '.m3u8',
  'application/x-mpegurl': '.m3u8'
};

// 埋点 / 统计 / 日志请求，原程序（抖音下载器 universalSniffer.js）同样忽略这些
const NOISE_RE = /(\/log\/|\/logs\/|\/log\b|\/spi\/|\/report\b|beacon|\/pv\?|h5log|clog|analytics|telemetry|\/track\b|\/ping\b)/i;
const TRACKER_HOST_RE = /(^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|hm\.baidu\.com|cnzz\.com|umeng\.com)$/i;

const WIN_RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
const MAX_NAME_CHARS = 120;

// ---------------- 地址 ----------------

function safeDecode(text) {
  try {
    return decodeURIComponent(String(text || ''));
  } catch (e) {
    return String(text || '');
  }
}

/**
 * 规范成可请求的 http(s) 地址，用作去重键：
 * - 去掉首尾空白和 #hash；
 * - 省略协议时补 https（本机地址补 http）；
 * - 统一小写协议 / 主机名，去掉默认端口；
 * - data: / blob: / javascript: / file: 一律返回空字符串。
 * 保留路径与查询串的原始大小写（很多 CDN 的签名区分大小写）。
 */
function normalizeUrl(input) {
  let text = String(input === undefined || input === null ? '' : input).trim();
  if (!text) return '';
  if (text.startsWith('//')) text = 'https:' + text;
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(text);
  if (!hasScheme) {
    // localhost:3000/page 这种会被 URL 当成协议，先按「主机:端口」判断
    const hostPort = /^(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::\d+)?(?:[/?#]|$)/.test(text);
    if (!hostPort) return '';
    const local = /^(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?::\d+)?(?:[/?#]|$)/i.test(text);
    text = (local ? 'http://' : 'https://') + text;
  }
  let u;
  try {
    u = new URL(text);
  } catch (e) {
    return '';
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
  u.hash = '';
  if ((u.protocol === 'http:' && u.port === '80') || (u.protocol === 'https:' && u.port === '443')) u.port = '';
  return u.href;
}

/** 地址栏输入：和 normalizeUrl 一样，但明确写了 http:// 时保持 http */
function normalizeAddress(input) {
  return normalizeUrl(input);
}

/** 去重键：就是规范化后的地址；解析失败返回空字符串 */
function dedupeKey(url) {
  return normalizeUrl(url);
}

// ---------------- 类型判定 ----------------

function extOfUrl(url) {
  try {
    const u = new URL(String(url || ''));
    const last = safeDecode((u.pathname.split('/').pop() || ''));
    const ext = path.extname(last);
    return ext ? ext.slice(1).toLowerCase() : '';
  } catch (e) {
    return '';
  }
}

function cleanContentType(contentType) {
  return String(contentType || '').split(';')[0].trim().toLowerCase();
}

/** 响应头能对应到哪种格式（去掉点，拿不到就返回空） */
function contentTypeFormat(contentType) {
  const ext = CONTENT_TYPE_EXT[cleanContentType(contentType)] || '';
  return ext.replace(/^\./, '');
}

function isNoise(url) {
  let u;
  try {
    u = new URL(String(url || ''));
  } catch (e) {
    return false;
  }
  if (TRACKER_HOST_RE.test(u.hostname)) return true;
  return NOISE_RE.test(u.pathname + u.search);
}

function shouldIgnoreRequest(details) {
  if (!details || typeof details !== 'object') return false;
  const method = String(details.method || '').trim().toUpperCase();
  if (method === 'HEAD' || method === 'OPTIONS') return true;
  const status = Number(details.statusCode || 0);
  if (status === 204) return true;
  return false;
}

/**
 * 判定一条请求是不是媒体、属于哪种类型。
 * @param {string} url
 * @param {object|string} [options] 字符串按 content-type 处理；对象可带 contentType / resourceType / contentDisposition
 * @returns {{type: string, format: string, media: boolean, skip: boolean, reason: string}}
 *   type: mp4 | m3u8 | segment | audio | image | other；skip=true 表示这条请求不是要嗅探的媒体
 */
function classify(url, options) {
  const opts = typeof options === 'string' ? { contentType: options } : (options || {});
  const ct = cleanContentType(opts.contentType);
  const resourceType = String(opts.resourceType || '').toLowerCase();
  const ext = extOfUrl(url);
  const value = normalizeUrl(url);

  if (!value) return { type: '', format: '', media: false, skip: true, reason: '无效地址' };
  if (resourceType === 'ping' || resourceType === 'cspreport' || resourceType === 'websocket') {
    return { type: '', format: '', media: false, skip: true, reason: '埋点请求' };
  }
  if (isNoise(value)) return { type: '', format: '', media: false, skip: true, reason: '埋点请求' };

  // m3u8 / mpd
  if (M3U8_EXT.has(ext) || /mpegurl/.test(ct)) {
    return { type: 'm3u8', format: 'playlist', media: true, skip: false, reason: '' };
  }
  if (MPD_EXT.has(ext) || /dash\+xml/.test(ct)) {
    return { type: 'other', format: 'mpd', media: true, skip: false, reason: '' };
  }
  // 分片
  if (SEGMENT_EXT.has(ext) || /mp2t|iso\.segment/.test(ct)) {
    return { type: 'segment', format: SEGMENT_EXT.has(ext) ? ext : 'ts', media: true, skip: false, reason: '' };
  }
  // 明确是页面的内容类型：先跳过，免得把 HTML 当媒体
  if (/^text\//.test(ct) || /^application\/(json|ld\+json|xml|xhtml\+xml|javascript|ecmascript|wasm)/.test(ct)
    || /^application\/(x-)?font/.test(ct) || /^font\//.test(ct) || ct === 'application/vnd.ms-fontobject') {
    return { type: '', format: '', media: false, skip: true, reason: '网页资源' };
  }

  if (ct.startsWith('video/')) return { type: 'mp4', format: ext || contentTypeFormat(ct) || 'mp4', media: true, skip: false, reason: '' };
  if (ct.startsWith('audio/')) return { type: 'audio', format: ext || contentTypeFormat(ct) || 'audio', media: true, skip: false, reason: '' };
  if (ct.startsWith('image/')) return { type: 'image', format: ext || contentTypeFormat(ct) || 'image', media: true, skip: false, reason: '' };

  if (VIDEO_EXT.has(ext)) return { type: 'mp4', format: ext, media: true, skip: false, reason: '' };
  if (AUDIO_EXT.has(ext)) return { type: 'audio', format: ext, media: true, skip: false, reason: '' };
  if (IMAGE_EXT.has(ext)) return { type: 'image', format: ext, media: true, skip: false, reason: '' };

  // 没有可用响应头、地址也没扩展名，但浏览器认为它是媒体（DASH 的 MSE 流常见）
  if (resourceType === 'media') {
    return { type: 'other', format: 'unknown', media: true, skip: false, reason: '' };
  }
  return { type: '', format: '', media: false, skip: true, reason: ct ? `不认识的类型 ${ct}` : '不是媒体' };
}

// ---------------- m3u8 清单 ----------------

/**
 * 解析 m3u8 文本：主列表（#EXT-X-STREAM-INF）、分片列表、是否疑似加密（#EXT-X-KEY / #EXT-X-SESSION-KEY）。
 * @returns {{kind: 'master'|'media'|'unknown', encrypted: boolean, keyMethod: string, keyCount: number, variants: number, segments: number}}
 */
const DRM_SYSTEM_RULES = [
  { re: /com\.apple\.streamingkeydelivery|fairplay/i, system: 'FairPlay' },
  { re: /edef8ba9-79d6-4ace-a3c8-27dcd51d21ed|widevine/i, system: 'Widevine' },
  { re: /9a04f079-9840-4286-ab92-e65be0885f95|com\.microsoft\.playready|playready/i, system: 'PlayReady' },
  { re: /3d5e6d35-9b9a-41e8-b843-dd3c6e72c42c|chinadrm/i, system: 'ChinaDRM' }
];

function parsePlaylist(text) {
  const out = { kind: 'unknown', encrypted: false, keyMethod: '', keyCount: 0, variants: 0, segments: 0, drm: false, drmSystem: '' };
  const source = String(text || '');
  // 不认识的文本（例如 403 的 HTML 错误页）不能当成清单
  if (!/^\s*#EXTM3U/i.test(source)) return out;
  const lines = source.split(/\r?\n/);
  const methods = [];
  let extinf = 0;
  let uriLines = 0;
  let expectVariant = false;
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    if (/^#EXT-X-STREAM-INF:/i.test(line)) {
      out.variants += 1;
      expectVariant = true;
      continue;
    }
    if (/^#EXT-X(-SESSION)?-KEY:/i.test(line)) {
      out.keyCount += 1;
      const m = /METHOD\s*=\s*([^,\s]+)/i.exec(line);
      const method = m ? String(m[1]).toUpperCase() : '';
      if (method) methods.push(method);
      if (!out.drm) {
        const hit = DRM_SYSTEM_RULES.find((r) => r.re.test(line));
        if (hit) {
          out.drm = true;
          out.drmSystem = hit.system;
        } else if (/^SAMPLE-AES/i.test(method) || method === 'CBCS' || method === 'CENC') {
          out.drm = true;
          out.drmSystem = method;
        }
      }
      continue;
    }
    if (/^#EXTINF:/i.test(line)) {
      extinf += 1;
      continue;
    }
    if (line.startsWith('#')) continue;
    uriLines += 1;
    expectVariant = false;
  }
  const keyed = methods.filter((m) => m && m !== 'NONE');
  out.encrypted = keyed.length > 0;
  out.keyMethod = keyed.length ? Array.from(new Set(keyed)).join(',') : (methods.length ? 'NONE' : '');
  if (out.variants > 0) out.kind = 'master';
  else if (extinf > 0 || uriLines > 0) out.kind = 'media';
  out.segments = out.kind === 'master' ? 0 : Math.max(extinf, uriLines);
  return out;
}

// ---------------- 文件名 ----------------

function shortHash(text) {
  return crypto.createHash('sha1').update(String(text || '')).digest('hex').slice(0, 8);
}

/** 与 _kit/main/util 相同的 Windows 文件名规则（这里自带一份，保持 lib 零依赖，单测不用建 kit 联接） */
function sanitizeFilename(name, fallback, maxLength) {
  const limit = Number(maxLength) > 8 ? Number(maxLength) : MAX_NAME_CHARS;
  let out = String(name === undefined || name === null ? '' : name)
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[. ]+$/g, '');
  if (!out) out = String(fallback || 'file');
  if (WIN_RESERVED.test(out)) out = '_' + out;
  const chars = Array.from(out);
  if (chars.length > limit) {
    const ext = path.extname(out);
    const keepExt = ext && ext.length <= 10 && Array.from(ext).length < limit / 2 ? ext : '';
    const head = Array.from(keepExt ? out.slice(0, -keepExt.length) : out)
      .slice(0, limit - Array.from(keepExt).length)
      .join('')
      .replace(/[. ]+$/g, '');
    out = (head || String(fallback || 'file')) + keepExt;
  }
  return out;
}

function extForType(type, format, contentType) {  const fmt = String(format || '').toLowerCase();
  if (type === 'm3u8') return '.m3u8';
  if (type === 'other' && fmt === 'mpd') return '.mpd';
  if (type === 'segment') {
    if (fmt === 'm4s') return '.m4s';
    if (fmt === 'f4f') return '.f4f';
    return '.ts';
  }
  if (type === 'mp4') return fmt && /^[a-z0-9]{2,5}$/.test(fmt) && VIDEO_EXT.has(fmt) ? `.${fmt}` : '.mp4';
  if (type === 'audio') {
    if (fmt && /^[a-z0-9]{2,5}$/.test(fmt) && AUDIO_EXT.has(fmt)) return `.${fmt}`;
    return CONTENT_TYPE_EXT[cleanContentType(contentType)] || '.m4a';
  }
  if (type === 'image') {
    if (fmt && /^[a-z0-9]{2,5}$/.test(fmt) && IMAGE_EXT.has(fmt)) return fmt === 'jpeg' ? '.jpg' : `.${fmt}`;
    return CONTENT_TYPE_EXT[cleanContentType(contentType)] || '.jpg';
  }
  return '';
}

/**
 * 下载用的文件名：取地址最后一段，缺扩展名时按类型补；页面 / 脚本扩展名（play.php）换成媒体扩展名。
 * 没有可用名字时用 media-<地址哈希>，保证同一个地址每次得到同一个名字。
 */
function filenameFor(entry) {
  const info = entry || {};
  const url = String(info.url || '');
  let last = '';
  try {
    const u = new URL(url);
    last = safeDecode(u.pathname.split('/').pop() || '');
  } catch (e) {
    last = '';
  }
  let base = last ? sanitizeFilename(last, '') : '';
  const want = extForType(info.type, info.format, info.contentType);
  if (!base) {
    base = `media-${shortHash(url)}${want}`;
  } else {
    const ext = path.extname(base);
    if (!ext) {
      base += want;
    } else if (want && PAGE_EXT.has(ext.slice(1).toLowerCase())) {
      base = base.slice(0, -ext.length) + want;
    }
  }
  return sanitizeFilename(base, `media-${shortHash(url)}${want}`, MAX_NAME_CHARS);
}

/** 按来源域名建子目录用的文件夹名 */
function hostFolder(url) {
  try {
    const host = new URL(String(url || '')).hostname.toLowerCase();
    return sanitizeFilename(host, 'unknown', 80);
  } catch (e) {
    return 'unknown';
  }
}

/** 下载时带的请求头：UA 用浏览器的，Referer 用发起请求的页面地址（防盗链） */
function downloadHeaders(entry, ua) {
  const headers = { 'User-Agent': String(ua || '') };
  const ref = String((entry && (entry.pageUrl || entry.referrer)) || '');
  if (/^https?:\/\//i.test(ref)) headers.Referer = ref;
  if (!headers['User-Agent']) delete headers['User-Agent'];
  return headers;
}

function jobKind(type) {
  if (type === 'audio') return 'audio';
  if (type === 'image') return 'image';
  if (type === 'mp4' || type === 'm3u8' || type === 'segment' || type === 'other') return 'video';
  return '';
}

/** 清单类（m3u8 / mpd）需要 ffmpeg 合并下载，不是直接存文件 */
function isStream(entry) {
  const info = entry || {};
  const fmt = String(info.format || '').toLowerCase();
  if (info.type === 'm3u8') return true;
  return info.type === 'other' && (fmt === 'mpd' || fmt === 'dash' || fmt === 'f4m');
}

/**
 * 直播流：FLV 且响应头里没有 content-length。这种地址会一直往外推数据、永远下不完，
 * 只能按「录制」处理（点停止时保存录到的部分），不能当成普通文件下载完。
 */
function isLiveStream(entry) {
  const info = entry || {};
  if (Number(info.size) > 0) return false;
  if (info.type === 'm3u8' || info.type === 'segment') return false;
  return formatKey(info) === 'flv';
}

/** 「格式」一栏的显示文案：具体到扩展名，清单和分段给出直白的名字 */
function formatLabel(entry) {
  const info = entry || {};
  const type = String(info.type || '');
  const fmt = String(info.format || '').toLowerCase();
  if (type === 'm3u8') {
    if (fmt === 'master') return 'M3U8 主列表';
    if (fmt === 'media') return 'M3U8 分片列表';
    return 'M3U8';
  }
  if (type === 'other' && (fmt === 'mpd' || fmt === 'dash' || fmt === 'f4m')) return 'MPD / DASH';
  if (type === 'segment') return fmt === 'm4s' ? 'M4S' : fmt === 'f4f' ? 'F4F' : 'TS';
  if (type === 'other' && fmt === 'unknown') return '未知';
  if (fmt === 'audio' || fmt === 'image') return '未知';
  const known = fmt && /^[a-z0-9]{2,6}$/.test(fmt) ? fmt : contentTypeFormat(info.contentType);
  if (!known) return '未知';
  if (known === 'jpeg') return 'JPG';
  if (known === 'webm') return 'WebM';
  if (known === 'webp') return 'WebP';
  if (known === 'mpg' || known === 'mpeg') return 'MPEG';
  return known.toUpperCase();
}

/** 格式筛选用的键：同一格式合并成一项（jpeg 并到 jpg、master/media 并到 m3u8） */
function formatKey(entry) {
  const info = entry || {};
  const type = String(info.type || '');
  const fmt = String(info.format || '').toLowerCase();
  if (type === 'm3u8') return 'm3u8';
  if (type === 'other' && (fmt === 'mpd' || fmt === 'dash' || fmt === 'f4m')) return 'mpd';
  if (type === 'other' && (fmt === 'unknown' || !fmt)) return 'unknown';
  if (type === 'segment') return fmt === 'm4s' || fmt === 'f4f' ? fmt : 'ts';
  const raw = fmt && fmt !== 'audio' && fmt !== 'image' ? fmt : contentTypeFormat(info.contentType);
  if (!raw) return 'unknown';
  return raw === 'jpeg' ? 'jpg' : raw;
}

/** 格式筛选下拉里每一项的文案 */
function formatKeyLabel(key) {
  const k = String(key || '');
  if (!k) return '';
  if (k === 'm3u8') return 'M3U8';
  if (k === 'mpd') return 'MPD / DASH';
  if (k === 'unknown') return '未知';
  if (k === 'jpeg') return 'JPG';
  if (k === 'webm') return 'WebM';
  if (k === 'webp') return 'WebP';
  if (k === 'mpg' || k === 'mpeg') return 'MPEG';
  return k.toUpperCase();
}

/** m3u8 / mpd 用 ffmpeg 合并后的文件名：清单扩展名换成 .mp4 */
function mergeFilenameFor(entry) {
  const name = filenameFor(entry);
  const base = name.replace(/\.(m3u8|m3u|mpd|f4m)$/i, '');
  return `${base || 'media'}.mp4`;
}

/** ffmpeg 的 -headers 参数：一行一个、末尾 CRLF；UA 单独走 -user_agent */
function ffmpegHeaderText(headers) {
  return Object.entries(headers || {})
    .filter(([name, value]) => value && String(name).toLowerCase() !== 'user-agent')
    .map(([name, value]) => `${name}: ${String(value).replace(/[\r\n]+/g, ' ')}\r\n`)
    .join('');
}

/**
 * 生成「list → 单个 MP4」的 ffmpeg 参数：直接读远程清单，音视频流原样拷贝不转码。
 * 只是拼参数，不执行；单元测试可以断言。
 */
function ffmpegArgsFor(entry, options) {
  const o = options || {};
  const headers = o.headers || {};
  const args = [];
  const headerText = ffmpegHeaderText(headers);
  if (headerText) args.push('-headers', headerText);
  if (headers['User-Agent']) args.push('-user_agent', headers['User-Agent']);
  args.push('-i', String((entry && entry.url) || ''));
  args.push('-map', '0:v:0?', '-map', '0:a:0?', '-c', 'copy');
  args.push('-movflags', '+faststart', String(o.output || ''));
  return args;
}

/**
 * 读「插件自己改写过的清单」（云课堂这种要先自己取回密钥的片源）：清单挂在 127.0.0.1，
 * 分片是绝对远程地址。清单走 http 而不是 file，是为了让 -headers 能带到每个分片请求上。
 * 同时显式放开 http(s) 协议（本地清单默认只允许 file / crypto / data）。
 */
function ffmpegArgsForLocalPlaylist(playlistUrl, output, headers) {
  const args = [];
  const headerText = ffmpegHeaderText(headers || {});
  if (headerText) args.push('-headers', headerText);
  const ua = headers && headers['User-Agent'];
  if (ua) args.push('-user_agent', String(ua));
  args.push(
    '-protocol_whitelist', 'file,crypto,data,http,https,tcp,tls',
    '-allowed_extensions', 'ALL',
    '-i', String(playlistUrl || ''),
    '-map', '0:v:0?', '-map', '0:a:0?', '-c', 'copy',
    '-movflags', '+faststart', String(output || '')
  );
  return args;
}

// ---------------- 列表：去重 / 排序 / 筛选 ----------------

function clampNumber(value, min, max, fallback) {
  const n = Math.round(Number(value));
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
}

/**
 * 嗅探结果列表。同一条地址只保留一行；再次出现时 hits+1（界面显示「重复」），
 * 后续拿到更准确的 content-type 时把「MP4 分段」升级成视频 / 音频。
 */
class SnifferStore {
  constructor(options) {
    const o = options || {};
    this.max = clampNumber(o.max, 50, 5000, 800);
    this.maxImages = clampNumber(o.maxImages, 20, 2000, 300);
    this.maxSegments = clampNumber(o.maxSegments, 50, 3000, 400);
    this.entries = [];
    this.byKey = new Map();
    this.seq = 0;
    this.counts = { image: 0, segment: 0 };
  }

  setMax(max) {
    this.max = clampNumber(max, 50, 5000, this.max);
    while (this.entries.length > this.max) {
      const drop = this.entries.shift();
      this.byKey.delete(drop.key);
      if (this.counts[drop.type] !== undefined) this.counts[drop.type] = Math.max(0, this.counts[drop.type] - 1);
    }
  }

  /** 还装得下吗：不同类型分别限量，图片和分片最容易刷屏 */
  canInsert(type) {
    if (this.entries.length >= this.max) return false;
    if (type === 'image' && this.counts.image >= this.maxImages) return false;
    if (type === 'segment' && this.counts.segment >= this.maxSegments) return false;
    return true;
  }

  /**
   * @param {object} info { url, type, format, contentType, resourceType, size, pageUrl, referrer, status }
   * @returns {{entry: object|null, added: boolean, duplicate: boolean, skipped: string}}
   */
  add(info) {
    const src = info || {};
    const key = dedupeKey(src.url);
    if (!key) return { entry: null, added: false, duplicate: false, skipped: 'url' };
    const now = Number(src.at) || Date.now();
    const prev = this.byKey.get(key);
    if (prev) {
      prev.hits += 1;
      prev.lastAt = now;
      if (!prev.size && Number(src.size) > 0) prev.size = Math.round(Number(src.size));
      if (!prev.contentType && src.contentType) prev.contentType = String(src.contentType);
      if (!prev.pageUrl && src.pageUrl) prev.pageUrl = String(src.pageUrl);
      if (!prev.referrer && src.referrer) prev.referrer = String(src.referrer);
      if (!prev.status && src.status) prev.status = Number(src.status);
      // 先按扩展名记成「MP4 分段」，响应头到了再升级成视频 / 音频
      if (prev.type === 'segment' && src.type && src.type !== 'segment' && src.type !== 'other') {
        this.counts.segment = Math.max(0, this.counts.segment - 1);
        prev.type = src.type;
        prev.format = src.format || prev.format;
        if (this.counts[prev.type] !== undefined) this.counts[prev.type] += 1;
      }
      prev.m3u8 = prev.type === 'm3u8';
      return { entry: prev, added: false, duplicate: true, skipped: '' };
    }
    const type = String(src.type || '');
    if (!TYPES.includes(type)) return { entry: null, added: false, duplicate: false, skipped: 'type' };
    if (!this.canInsert(type)) return { entry: null, added: false, duplicate: false, skipped: 'limit' };
    this.seq += 1;
    const entry = {
      id: `r${this.seq}`,
      seq: this.seq,
      url: String(src.url),
      key,
      type,
      format: String(src.format || ''),
      contentType: String(src.contentType || ''),
      resourceType: String(src.resourceType || ''),
      size: Math.max(0, Math.round(Number(src.size) || 0)),
      pageUrl: String(src.pageUrl || ''),
      referrer: String(src.referrer || ''),
      status: Number(src.status) || 0,
      hits: 1,
      at: now,
      lastAt: now,
      m3u8: type === 'm3u8',
      encrypted: null,
      keyMethod: '',
      playlist: null,
      probeState: 'none',
      probeError: '',
      downloadedPath: ''
    };
    this.entries.push(entry);
    this.byKey.set(key, entry);
    if (this.counts[type] !== undefined) this.counts[type] += 1;
    return { entry, added: true, duplicate: false, skipped: '' };
  }

  get(url) {
    return this.byKey.get(dedupeKey(url)) || null;
  }

  list() {
    return this.entries.slice();
  }

  clear() {
    this.entries = [];
    this.byKey.clear();
    this.counts = { image: 0, segment: 0 };
    this.seq = 0;
  }
}

/** 排序：time=最新发现的在前；size=大的在前；type=按类型分组、组内新的在前 */
function sortResources(list, key) {
  const items = Array.isArray(list) ? list.slice() : [];
  const mode = key || 'time';
  const byTime = (a, b) => (Number(b.at) || 0) - (Number(a.at) || 0) || (Number(b.seq) || 0) - (Number(a.seq) || 0);
  if (mode === 'size') {
    items.sort((a, b) => (Number(b.size) || 0) - (Number(a.size) || 0) || byTime(a, b));
  } else if (mode === 'type') {
    items.sort((a, b) => {
      const ta = TYPE_ORDER[a.type] === undefined ? 99 : TYPE_ORDER[a.type];
      const tb = TYPE_ORDER[b.type] === undefined ? 99 : TYPE_ORDER[b.type];
      return ta - tb || byTime(a, b);
    });
  } else {
    items.sort(byTime);
  }
  return items;
}

/** 筛选：type 为 all 或六种类型之一；videoOnly 只看视频 / 流媒体 */
function filterResources(list, options) {
  const o = options || {};
  const type = String(o.type || 'all');
  const videoOnly = !!o.videoOnly;
  return (Array.isArray(list) ? list : []).filter((entry) => {
    if (!entry) return false;
    if (videoOnly && !VIDEO_TYPES.has(entry.type)) return false;
    if (type !== 'all' && entry.type !== type) return false;
    return true;
  });
}

// ---------------- 导出 ----------------

function csvCell(value) {
  const text = value === undefined || value === null ? '' : String(value);
  return `"${text.replace(/"/g, '""')}"`;
}

function displayTime(ms) {
  const d = new Date(Number(ms) || 0);
  if (!Number(ms) || Number.isNaN(d.getTime())) return '';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** 导出 CSV（带 UTF-8 BOM，Excel 直接打开不乱码） */
function toCsv(list) {
  const rows = [[
    '类型', '格式', '大小（字节）', '地址', '来源页', '是否 M3U8', '疑似加密', '重复次数', '首次发现', '最后发现'
  ]];
  for (const entry of Array.isArray(list) ? list : []) {
    const encrypted = entry.encrypted === true
      ? (entry.keyMethod && entry.keyMethod !== 'NONE' ? `是（${entry.keyMethod}）` : '是')
      : entry.encrypted === false ? '否'
        : entry.probeState === 'pending' ? '检测中' : '未知';
    rows.push([
      TYPE_LABELS[entry.type] || entry.type,
      formatLabel(entry),
      entry.size || 0,
      entry.url,
      entry.pageUrl || '',
      entry.m3u8 ? '是' : '否',
      encrypted,
      entry.hits || 1,
      displayTime(entry.at),
      displayTime(entry.lastAt)
    ]);
  }
  return '\uFEFF' + rows.map((row) => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function csvFilename(prefix) {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  const stamp = `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
  return sanitizeFilename(`${prefix || 'sniffer'}-${stamp}.csv`, 'sniffer.csv', 120);
}

// ---------------- 错误翻译 ----------------

/**
 * 把 Chromium / Node / 下载中心的英文错误翻译成中文原因。
 * 已经是中文的错误原样返回（前面的前缀按需补）。
 */
function translateError(err) {
  const raw = err && typeof err === 'object'
    ? String(err.message || err.error || err.code || '')
    : String(err || '');
  const text = raw.trim();
  if (!text) return '下载失败：未知错误';
  if (/[\u4e00-\u9fa5]/.test(text)) return text;
  const has = (re) => re.test(text);

  if (has(/ERR_NAME_NOT_RESOLVED|ENOTFOUND|EAI_AGAIN/i)) return '域名解析失败：请检查网址是否正确、网络是否正常，必要时更换 DNS 后重试';
  if (has(/ERR_CONNECTION_REFUSED|ECONNREFUSED/i)) return '服务器拒绝连接：目标地址可能已失效，或对方不允许直接下载';
  if (has(/ERR_CONNECTION_TIMED_OUT|ERR_TIMED_OUT|ETIMEDOUT|timeout|超时/i)) return '连接超时：请检查网络或代理后重试';
  if (has(/ERR_INTERNET_DISCONNECTED|ENETDOWN|ENETUNREACH|EHOSTUNREACH/i)) return '网络已断开：请检查网络连接后重试';
  if (has(/ERR_CONNECTION_RESET|ECONNRESET|ERR_EMPTY_RESPONSE|ERR_CONTENT_LENGTH_MISMATCH/i)) return '连接被重置：服务器主动断开了连接，稍后重试即可';
  if (has(/ERR_CERT|ERR_SSL|SSL_ERROR|certificate/i)) return '网站证书有问题，无法建立安全连接';
  if (has(/ERR_BLOCKED_BY_CLIENT|ERR_BLOCKED_BY_RESPONSE/i)) return '请求被浏览器拦截：可能被广告拦截规则或目标网站的限制挡住';
  if (has(/ERR_ABORTED|ABORTED/i)) return '下载被中断（页面跳转或请求被取消）';
  if (has(/HTTP\s*403|\b403\b|Forbidden/i)) return '服务器拒绝访问（403）：可能需要登录，或 Referer / UA 不正确';
  if (has(/HTTP\s*401|\b401\b|Unauthorized/i)) return '需要登录（401）：请先在浏览器视图里登录该网站再下载';
  if (has(/HTTP\s*404|\b404\b|Not Found/i)) return '地址不存在（404）：这个媒体可能已被删除';
  if (has(/HTTP\s*429|\b429\b|Too Many Requests/i)) return '请求太频繁（429）：请稍等一会儿再试';
  if (has(/HTTP\s*5\d\d|\b5\d\d\b|Internal Server Error|Bad Gateway|Service Unavailable/i)) return '服务器出错（HTTP 5xx）：请稍后再试';
  if (has(/ENOSPC|no space left/i)) return '磁盘空间不足：请清理磁盘或换一个下载目录';
  if (has(/EACCES|EPERM|permission denied/i)) return '没有权限写入下载目录：请换一个目录或检查文件夹权限';
  if (has(/ENOENT|no such file/i)) return '文件或目录不存在：可能被移动或删除了';
  if (has(/ENAMETOOLONG|name too long/i)) return '文件名太长：请缩短文件名后重试';
  if (has(/TOOL_MISSING/i)) return '缺少组件：请先在设置里安装需要的组件';
  if (has(/无法写入文件|write.*fail|写入失败/i)) return '无法写入文件：请检查磁盘空间和目录权限';
  return `下载失败：${text}`;
}

module.exports = {
  TYPES,
  TYPE_LABELS,
  TYPE_ORDER,
  VIDEO_TYPES,
  normalizeUrl,
  normalizeAddress,
  dedupeKey,
  extOfUrl,
  cleanContentType,
  isNoise,
  shouldIgnoreRequest,
  classify,
  parsePlaylist,
  sanitizeFilename,
  extForType,
  filenameFor,
  hostFolder,
  downloadHeaders,
  jobKind,
  isStream,
  isLiveStream,
  formatLabel,
  formatKey,
  formatKeyLabel,
  mergeFilenameFor,
  ffmpegHeaderText,
  ffmpegArgsFor,
  ffmpegArgsForLocalPlaylist,
  SnifferStore,
  sortResources,
  filterResources,
  toCsv,
  csvFilename,
  displayTime,
  translateError
};