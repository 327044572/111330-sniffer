/**
 * 插件内的流式下载。
 *
 * 为什么不用客户端下载中心（ctx.download / session.fetch）：
 * 客户端内核（Chromium）在会话里注册过 webRequest 监听（本插件嗅探就靠它）以后，
 * 只要请求带了跨域的 Referer 头，就会直接失败并报 net::ERR_BLOCKED_BY_CLIENT
 * （被翻译成「请求被浏览器拦截」）。而媒体地址几乎都和来源页不同域，
 * 所以走下载中心必然失败。这里改用 Node 自带的 fetch：UA / Referer / Cookie
 * 按传入的原样发出，和 _kit 的 app.http 是同一套。
 *
 * 行为：
 * - 先写 `<文件名>.part`，成功后再改成正式文件名；失败 / 取消会删掉临时文件。
 * - 直播流（没有 content-length、一直不结束）由 stopSignal 正常收尾：保留已写的内容。
 * - 有 content-length 时给百分比；没有时只报已收到的字节和速度。
 */

'use strict';

const fs = require('fs');
const path = require('path');

const HTML_PAGE_RE = /^(?:\uFEFF)?\s*<(?:!doctype\s+html|html|head|body|script|meta)\b/i;
const TEXT_MEDIA_EXT_RE = /\.(?:html?|xhtml|xml|txt|vtt|srt|ass|m3u8?|mpd|json|csv)$/i;

function looksLikeErrorPage(buf, total, target, contentType) {
  if (!buf || !buf.length || TEXT_MEDIA_EXT_RE.test(String(target || ''))) return false;
  const ct = String(contentType || '').toLowerCase();
  const head = buf.subarray(0, 1024).toString('utf8');
  if (HTML_PAGE_RE.test(head)) return true;
  if ((!ct || ct.includes('text/html') || ct.includes('application/json')) && total > 1 && total < 1024 && !/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(head)) {
    return true;
  }
  return false;
}

const SPEED_INTERVAL_MS = 500;
const STALL_TIMEOUT_MS = 60000;

function abortError() {
  const err = new Error('已取消');
  err.code = 'ABORTED';
  return err;
}

function removeQuiet(file) {
  try { fs.rmSync(file, { force: true }); } catch (e) { /* ignore */ }
}

function closeStream(stream) {
  return new Promise((resolve) => {
    if (!stream || stream.closed || stream.destroyed) { resolve(); return; }
    try { stream.end(resolve); } catch (e) { resolve(); }
  });
}

/**
 * 把 url 下到 target。
 *
 * @param {string} url
 * @param {string} target 最终文件名（.part 临时文件由内部管理）
 * @param {object} options
 *   headers, signal（取消：删掉临时文件）, stopSignal（停止录制：保留已写入的内容）,
 *   onProgress({ received, total, speed })
 * @returns {Promise<{ path: string, size: number, total: number, live: boolean, stopped: boolean }>}
 */
async function saveFile(url, target, options) {
  const o = options || {};
  const temp = `${target}.part`;
  fs.mkdirSync(path.dirname(target), { recursive: true });

  const controller = new AbortController();
  let cancelled = false;
  let stopped = false;
  let stalled = false;

  const onCancel = () => {
    cancelled = true;
    try { controller.abort(); } catch (e) { /* ignore */ }
  };
  const onStop = () => {
    stopped = true;
    try { controller.abort(); } catch (e) { /* ignore */ }
  };

  if (o.signal) {
    if (o.signal.aborted) throw abortError();
    o.signal.addEventListener('abort', onCancel, { once: true });
  }
  if (o.stopSignal) {
    if (o.stopSignal.aborted) stopped = true;
    else o.stopSignal.addEventListener('abort', onStop, { once: true });
  }
  const detach = () => {
    try { if (o.signal) o.signal.removeEventListener('abort', onCancel); } catch (e) { /* ignore */ }
    try { if (o.stopSignal) o.stopSignal.removeEventListener('abort', onStop); } catch (e) { /* ignore */ }
  };

  let out = null;
  let stallTimer = null;
  const armStall = () => {
    if (!STALL_TIMEOUT_MS) return;
    clearTimeout(stallTimer);
    stallTimer = setTimeout(() => {
      stalled = true;
      try { controller.abort(); } catch (e) { /* ignore */ }
    }, STALL_TIMEOUT_MS);
  };
  const disarmStall = () => clearTimeout(stallTimer);

  try {
    if (stopped) throw new Error('没有录到内容（已停止）');

    let res;
    try {
      armStall();
      res = await fetch(String(url), {
        method: 'GET',
        headers: o.headers || undefined,
        redirect: 'follow',
        signal: controller.signal
      });
      disarmStall();
    } catch (err) {
      if (cancelled) throw abortError();
      if (stopped) throw new Error('没有录到内容（已停止）');
      if (stalled) throw new Error('连接超时：服务器 60 秒没有发来数据');
      throw err;
    }

    if (!res || !res.ok) {
      try { if (res && res.body) await res.body.cancel(); } catch (e) { /* ignore */ }
      throw new Error(`HTTP ${res ? res.status : '未知'}`);
    }

    const total = Number(res.headers.get('content-length')) || 0;
    const responseCt = res.headers.get('content-type') || '';
    if (!res.body) throw new Error('响应没有可读数据');

    let received = 0;
    let checkedHead = false;
    let lastBytes = 0;
    let lastTs = Date.now();
    let lastTick = Date.now();
    const report = (speed) => {
      if (typeof o.onProgress !== 'function') return;
      try { o.onProgress({ received, total, speed: Math.max(0, Math.round(speed || 0)) }); } catch (e) { /* ignore */ }
    };

    out = fs.createWriteStream(temp);
    // 写盘错误（磁盘满、无权限）和「取消时正在写」的后续报错都从这里收，
    // 不让它变成未处理的 'error' 事件把主进程带崩；真错误在下面抛出去。
    let writeError = null;
    out.on('error', (err) => { writeError = writeError || err; });
    const waitDrain = () => new Promise((resolve) => {
      const done = () => {
        out.removeListener('drain', done);
        out.removeListener('error', done);
        out.removeListener('close', done);
        resolve();
      };
      out.once('drain', done);
      out.once('error', done);
      out.once('close', done);
    });
    const reader = res.body.getReader();
    while (true) {
      if (cancelled) throw abortError();
      if (stopped) break;
      armStall();
      let chunk;
      try {
        chunk = await reader.read();
      } catch (err) {
        if (cancelled) throw abortError();
        if (stopped) break;
        if (stalled) throw new Error('下载中断：60 秒没有收到新数据');
        throw err;
      }
      disarmStall();
      if (chunk.done) break;
      const bytes = chunk.value;
      if (!bytes || !bytes.byteLength) continue;
      const buf = Buffer.from(bytes);
      if (!checkedHead) {
        checkedHead = true;
        if (looksLikeErrorPage(buf, total, target, responseCt)) {
          try { await reader.cancel(); } catch (e) { /* ignore */ }
          throw new Error('收到的是网页或错误提示，不是媒体文件（可能是公共 Wi-Fi 未登录、地址过期或防盗链拦截）');
        }
      }
      if (!out.write(buf)) {
        await waitDrain();
      }
      if (writeError) throw writeError;
      received += bytes.byteLength;
      const now = Date.now();
      if (now - lastTick >= SPEED_INTERVAL_MS) {
        report(((received - lastBytes) * 1000) / Math.max(1, now - lastTs));
        lastBytes = received;
        lastTs = now;
        lastTick = now;
      }
    }
    report(0);

    await closeStream(out);
    out = null;
    if (writeError) throw writeError;

    if (!received) {
      removeQuiet(temp);
      throw new Error(stopped ? '没有录到内容（已停止）' : '服务器返回了空文件');
    }

    fs.renameSync(temp, target);
    return { path: target, size: received, total, live: !total, stopped };
  } catch (err) {
    if (out) { try { out.destroy(); } catch (e) { /* ignore */ } }
    removeQuiet(temp);
    throw err;
  } finally {
    disarmStall();
    detach();
  }
}

module.exports = { saveFile, STALL_TIMEOUT_MS };
