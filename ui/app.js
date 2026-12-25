/* 网页媒体嗅探 · 页面 */
(function () {
  'use strict';

  const { h, $, $$, clear, invoke, on, toast, modal, busy, handleError, formatBytes } = Kit;

  const TYPE_ORDER = { mp4: 0, m3u8: 1, segment: 2, audio: 3, image: 4, other: 5 };
  const VIDEO_TYPES = new Set(['mp4', 'm3u8', 'segment', 'other']);
  const TYPE_BADGE = { mp4: 'brand', m3u8: 'info', segment: 'warn', audio: 'ok', image: '', other: '' };
  const FORMAT_ORDER = [
    'mp4', 'webm', 'mov', 'flv', 'mkv', 'm4v', '3gp', 'm3u8', 'mpd', 'ts', 'm4s', 'f4f',
    'mp3', 'm4a', 'aac', 'wav', 'flac', 'ogg', 'opus',
    'jpg', 'png', 'gif', 'webp', 'avif', 'svg', 'ico', 'unknown', 'other'
  ];

  const state = {
    entries: new Map(),
    selected: new Set(),
    filterType: 'all',
    filterFormat: 'all',
    videoOnly: false,
    sort: 'time',
    browser: { open: false, url: '', title: '', loading: false, error: '', canBack: false, canForward: false },
    jobs: null,
    history: null,
    renderTimer: null,
    downloadedMark: new Map(),
    formatLabels: new Map(),
    thumbs: new Map()
  };

  // ---------------- 列表 ----------------

  function filtered() {
    const list = Array.from(state.entries.values()).filter((entry) => {
      if (state.videoOnly && !VIDEO_TYPES.has(entry.type)) return false;
      if (state.filterType !== 'all' && entry.type !== state.filterType) return false;
      if (state.filterFormat !== 'all' && entry.formatKey !== state.filterFormat) return false;
      return true;
    });
    const byTime = (a, b) => (b.at || 0) - (a.at || 0) || (b.seq || 0) - (a.seq || 0);
    if (state.sort === 'size') list.sort((a, b) => (b.size || 0) - (a.size || 0) || byTime(a, b));
    else if (state.sort === 'type') {
      list.sort((a, b) => {
        const ta = TYPE_ORDER[a.type] === undefined ? 99 : TYPE_ORDER[a.type];
        const tb = TYPE_ORDER[b.type] === undefined ? 99 : TYPE_ORDER[b.type];
        return ta - tb || byTime(a, b);
      });
    } else list.sort(byTime);
    return list;
  }

  function encryptedCell(entry) {
    if (entry.probeState === 'pending') return h('span', { class: 'kit-badge', title: '正在读取 m3u8 清单…' }, '检测中');
    if (entry.encrypted === true) {
      const label = entry.keyMethod && entry.keyMethod !== 'NONE' ? `是（${entry.keyMethod}）` : '是';
      return h('span', { class: 'kit-badge danger', title: '清单里有 #EXT-X-KEY，播放器需要密钥才能解密' }, label);
    }
    if (entry.encrypted === false) return h('span', { class: 'kit-badge ok', title: '清单里没有加密标记' }, '否');
    if (entry.probeState === 'failed') {
      return h('span', { class: 'kit-badge', title: entry.probeError || '读取 m3u8 清单失败' }, '未知');
    }
    return h('span', { class: 'kit-muted', title: entry.probeError || '' }, entry.m3u8 ? '—' : '');
  }

  function formatTag(entry) {
    return entry.formatLabel || '—';
  }

  // 图片直接写远程地址也行；很多图床要 Referer / Cookie，加载失败时再让主进程带着会话重取。
  async function loadThumb(entry, img) {
    if (img.dataset.loading === '1') return;
    img.dataset.loading = '1';
    try {
      const r = await invoke('sniff.preview', { url: entry.url, referer: entry.pageUrl || '', max: 96 });
      if (!r || !r.dataUrl) throw new Error('no preview');
      state.thumbs.set(entry.url, r.dataUrl);
      img.src = r.dataUrl;
    } catch (err) {
      state.thumbs.set(entry.url, 'failed');
      if (img.parentNode) img.parentNode.replaceChild(fallbackThumb(), img);
    }
  }

  function fallbackThumb() {
    return h('span', {
      class: 'sniffer-thumb-fallback',
      title: '预览取不回来，可以点「复制」在浏览器里打开'
    }, '🖼');
  }

  function previewCell(entry) {
    const td = h('td', { class: 'sniffer-preview' });
    if (entry.type !== 'image') return td;
    const cached = state.thumbs.get(entry.url);
    if (cached === 'failed') {
      td.append(fallbackThumb());
      return td;
    }
    const img = h('img', {
      class: 'sniffer-thumb',
      src: cached || entry.url,
      alt: '',
      loading: 'lazy',
      decoding: 'async',
      title: '点击查看大图'
    });
    if (!cached) img.addEventListener('error', () => loadThumb(entry, img), { once: true });
    img.addEventListener('click', () => showImage(entry));
    td.append(img);
    return td;
  }

  async function showImage(entry) {
    const img = h('img', { class: 'sniffer-preview-image', src: entry.url, alt: '' });
    const info = h('div', { class: 'sniffer-preview-info kit-muted' }, entry.url);
    const body = h('div', { class: 'sniffer-preview-body' }, img, info);
    invoke('sniff.preview', { url: entry.url, referer: entry.pageUrl || '', max: 1400 })
      .then((r) => {
        if (!r || !r.dataUrl) return;
        img.src = r.dataUrl;
        if (r.width && r.height) info.textContent = `${r.width} × ${r.height} · ${entry.url}`;
      })
      .catch(() => {});
    const choice = await modal({
      title: '图片预览',
      body,
      actions: [
        { text: '关闭', value: null },
        { text: '下载这张', kind: 'primary', value: 'download' }
      ]
    });
    if (choice === 'download') {
      const r = await invoke('download', { urls: [entry.url] });
      toast(`已加入 ${r.started} 个下载任务：${entry.filename || ''}`, 'ok');
    }
  }

  function rowFor(entry) {
    const cb = h('input', { type: 'checkbox', 'aria-label': '选择这条媒体' });
    cb.checked = state.selected.has(entry.id);
    const tr = h('tr', { dataset: { id: entry.id }, class: cb.checked ? 'selected' : '' },
      h('td', { class: 'sniffer-check' }, cb),
      previewCell(entry),
      h('td', { class: 'sniffer-type' },
        h('span', { class: `kit-badge ${TYPE_BADGE[entry.type] || ''}` }, entry.typeLabel || entry.type)),
      h('td', { class: 'sniffer-format-cell' },
        h('span', { class: 'sniffer-format' }, formatTag(entry))),
      h('td', { class: 'num kit-muted' }, entry.size ? formatBytes(entry.size) : '—'),
      h('td', { class: 'sniffer-source' },
        h('div', { class: 'sniffer-name', title: entry.filename || entry.url }, entry.filename || entry.url),
        h('div', { class: 'kit-ellipsis kit-muted sniffer-url', title: entry.url }, entry.url),
        entry.pageUrl ? h('div', { class: 'kit-ellipsis kit-muted sniffer-page', title: entry.pageUrl }, `来源：${entry.pageUrl}`) : null),
      h('td', null, entry.m3u8
        ? h('span', { class: 'kit-badge brand' }, entry.format === 'master' ? '主列表' : (entry.format === 'media' ? '分片列表' : '是'))
        : h('span', { class: 'kit-muted' }, '—')),
      h('td', null, encryptedCell(entry)),
      h('td', null, entry.hits > 1
        ? h('span', { class: 'kit-badge warn', title: `这个地址被请求了 ${entry.hits} 次` }, `×${entry.hits}`)
        : h('span', { class: 'kit-muted' }, '—')),
      h('td', { class: 'sniffer-actions' },
        entry.downloadedPath ? h('span', { class: 'kit-badge ok', title: entry.downloadedPath }, '已下载') : null,
        entry.stream ? h('button', {
          class: 'kit-btn sm ghost',
          type: 'button',
          title: '只保存清单文件本身（不合并）',
          onClick: (e) => busy(e.currentTarget, async () => {
            const r = await invoke('download', { urls: [entry.url], raw: true });
            toast(`已加入 ${r.started} 个下载任务：${entry.filename || ''}`, 'ok');
          })
        }, '存清单') : null,
        h('button', {
          class: 'kit-btn sm ghost',
          type: 'button',
          onClick: () => busy(null, async () => {
            await invoke('kit:clipboard.write', { text: entry.url });
            toast('地址已复制', 'ok', 1200);
          })
        }, '复制'),
        h('button', {
          class: 'kit-btn sm',
          type: 'button',
          title: entry.stream ? `用 ffmpeg 合并成 ${entry.mergeFilename || 'mp4'}` : '',
          onClick: (e) => busy(e.currentTarget, async () => {
            const r = await invoke('download', { urls: [entry.url] });
            toast(`已加入 ${r.started} 个下载任务：${entry.stream ? (entry.mergeFilename || entry.filename || '') : (entry.filename || '')}`, 'ok');
          })
        }, '下载')));

    cb.addEventListener('change', () => {
      if (cb.checked) state.selected.add(entry.id);
      else state.selected.delete(entry.id);
      tr.classList.toggle('selected', cb.checked);
      updateBatchButton();
    });
    return tr;
  }

  function updateBatchButton() {
    const btn = $('#btn-batch');
    btn.disabled = state.selected.size === 0;
    btn.textContent = state.selected.size ? `批量下载 (${state.selected.size})` : '批量下载';
  }

  function refreshFormatOptions() {
    const keys = new Set();
    for (const entry of state.entries.values()) if (entry.formatKey) keys.add(entry.formatKey);
    if (state.filterFormat !== 'all' && !keys.has(state.filterFormat)) state.filterFormat = 'all';
    const list = Array.from(keys).sort((a, b) => {
      const ia = FORMAT_ORDER.indexOf(a);
      const ib = FORMAT_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
    const sel = $('#filter-format');
    const sig = list.join('|');
    if (sel.dataset.sig !== sig) {
      sel.dataset.sig = sig;
      clear(sel);
      sel.append(h('option', { value: 'all' }, '全部格式'));
      for (const key of list) {
        sel.append(h('option', { value: key }, state.formatLabels.get(key) || key.toUpperCase()));
      }
    }
    sel.value = state.filterFormat;
  }

  function renderList() {
    state.renderTimer = null;
    refreshFormatOptions();
    const visible = filtered();
    const body = clear($('#sniff-body'));
    for (const entry of visible) body.append(rowFor(entry));
    const empty = $('#sniff-empty');
    const wrap = $('#sniff-wrap');
    empty.classList.toggle('kit-hidden', visible.length > 0);
    wrap.classList.toggle('kit-hidden', visible.length === 0);
    $('#sniff-count').textContent = visible.length === state.entries.size
      ? `共 ${visible.length} 条`
      : `显示 ${visible.length} / 共 ${state.entries.size} 条`;
    const all = $('#check-all');
    const checked = visible.filter((entry) => state.selected.has(entry.id)).length;
    all.checked = visible.length > 0 && checked === visible.length;
    all.indeterminate = checked > 0 && checked < visible.length;
    updateBatchButton();
  }

  function scheduleRender() {
    if (state.renderTimer) return;
    state.renderTimer = setTimeout(renderList, 150);
  }

  function applyEntry(entry) {
    if (!entry || !entry.id) return;
    state.entries.set(entry.id, entry);
    if (entry.formatKey) {
      state.formatLabels.set(entry.formatKey, entry.formatKeyLabel || entry.formatLabel || entry.formatKey.toUpperCase());
    }
    if (state.downloadedMark.has(entry.url)) entry.downloadedPath = state.downloadedMark.get(entry.url);
  }

  // ---------------- 浏览器视图 ----------------

  function updateBrowserBar() {
    const b = state.browser || {};
    const badge = $('#browser-badge');
    if (!b.open) {
      badge.className = 'kit-badge';
      badge.textContent = '未打开';
    } else if (b.error) {
      badge.className = 'kit-badge danger';
      badge.textContent = '打开失败';
    } else if (b.loading) {
      badge.className = 'kit-badge warn';
      badge.textContent = '加载中…';
    } else {
      badge.className = 'kit-badge ok';
      badge.textContent = '已打开';
    }
    $('#browser-title').textContent = b.title || '';
    const err = $('#browser-error');
    err.textContent = b.error || '';
    err.classList.toggle('kit-hidden', !b.error);
    $('#btn-back').disabled = !b.canBack;
    $('#btn-forward').disabled = !b.canForward;
    $('#btn-reload').disabled = !b.open;
    $('#btn-focus').disabled = !b.open;
    if (document.activeElement !== $('#url') && b.url) $('#url').value = b.url;
  }

  function openAddress() {
    const input = $('#url');
    const value = String(input.value || '').trim();
    if (!value) {
      toast('请先粘贴网址', 'warn');
      input.focus();
      return;
    }
    busy($('#btn-go'), async () => {
      const b = await invoke('browser.open', { url: value });
      state.browser = b;
      updateBrowserBar();
    });
  }

  // ---------------- 下载与导出 ----------------

  async function downloadSelected() {
    const urls = Array.from(state.entries.values())
      .filter((entry) => state.selected.has(entry.id))
      .map((entry) => entry.url);
    if (!urls.length) {
      toast('请先勾选要下载的媒体', 'warn');
      return;
    }
    busy($('#btn-batch'), async () => {
      const r = await invoke('download', { urls });
      toast(`已加入 ${r.started} 个下载任务`, 'ok');
      // 已经入队的取消勾选，避免再点一次又排一遍
      for (const entry of state.entries.values()) state.selected.delete(entry.id);
      renderList();
    });
  }

  async function exportList() {
    busy($('#btn-export'), async () => {
      const r = await invoke('export.list', {});
      if (!r || r.canceled) return;
      toast(`已导出 ${r.count} 条到 ${r.path}`, 'ok', 4000);
    });
  }

  async function clearList() {
    if (!state.entries.size) {
      toast('列表已经是空的', 'warn');
      return;
    }
    const ok = await modal({
      title: '清空嗅探列表？',
      body: h('p', { style: { margin: 0 } }, `当前有 ${state.entries.size} 条记录，清空后不会删除已经下载的文件。`),
      actions: [
        { text: '取消', value: false },
        { text: '清空', kind: 'danger', value: true }
      ]
    });
    if (!ok) return;
    await invoke('sniff.clear');
    state.entries.clear();
    state.selected.clear();
    renderList();
  }

  // ---------------- 启动 ----------------

  async function main() {
    await Kit.init();
    Kit.tabs(document, (view) => {
      // 切到哪一页就把那一页上的 kit-hidden 一起清掉（.kit-hidden 是 !important，不清会切出空白页）
      for (const section of $$('.kit-view', document)) {
        if (section.id === `view-${view}`) section.classList.remove('kit-hidden');
      }
      if (view === 'history' && state.history) state.history.refresh().catch(() => {});
    });

    await Kit.bindSettings(document);
    await Kit.mountTools($('#tools'));

    state.jobs = await Kit.mountJobs($('#jobs'), {
      emptyText: '在「嗅探」页点「下载」或「批量下载」后，进度会显示在这里。',
      onChange: (c) => {
        const el = $('#job-count');
        el.textContent = c.active ? String(c.active) : '';
        el.classList.toggle('kit-hidden', !c.active);
      }
    });
    state.history = await Kit.mountHistory($('#history'), {
      emptyText: '下载完成的媒体会记在这里，方便找回文件和原链接。'
    });

    on('browser:state', (b) => {
      state.browser = b || state.browser;
      updateBrowserBar();
    });
    on('sniff:add', (entry) => {
      applyEntry(entry);
      scheduleRender();
    });
    on('sniff:update', (entry) => {
      if (entry && state.entries.has(entry.id)) {
        applyEntry(entry);
        scheduleRender();
      }
    });
    on('sniff:reset', () => {
      state.entries.clear();
      state.selected.clear();
      renderList();
    });
    on('sniff:notice', (payload) => {
      if (payload && payload.text) toast(payload.text, 'warn', 6000);
    });
    on('sniff:downloaded', (payload) => {
      if (!payload || !payload.url) return;
      state.downloadedMark.set(payload.url, payload.path || '');
      for (const entry of state.entries.values()) {
        if (entry.url === payload.url) entry.downloadedPath = payload.path || '';
      }
      scheduleRender();
    });

    $('#btn-go').addEventListener('click', openAddress);
    $('#url').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') openAddress();
    });
    $('#btn-back').addEventListener('click', () => busy(null, async () => {
      state.browser = await invoke('browser.back');
      updateBrowserBar();
    }));
    $('#btn-forward').addEventListener('click', () => busy(null, async () => {
      state.browser = await invoke('browser.forward');
      updateBrowserBar();
    }));
    $('#btn-reload').addEventListener('click', () => busy(null, async () => {
      state.browser = await invoke('browser.reload');
      updateBrowserBar();
    }));
    $('#btn-focus').addEventListener('click', () => busy(null, async () => {
      state.browser = await invoke('browser.focus');
      updateBrowserBar();
    }));

    $('#filter-type').addEventListener('change', (e) => {
      state.filterType = e.target.value;
      renderList();
    });
    $('#filter-format').addEventListener('change', (e) => {
      state.filterFormat = e.target.value;
      renderList();
    });
    $('#filter-video').addEventListener('change', (e) => {
      state.videoOnly = e.target.checked;
      renderList();
    });
    $('#sort').addEventListener('change', (e) => {
      state.sort = e.target.value;
      renderList();
    });
    $('#check-all').addEventListener('change', (e) => {
      const visible = filtered();
      if (e.target.checked) for (const entry of visible) state.selected.add(entry.id);
      else for (const entry of visible) state.selected.delete(entry.id);
      renderList();
    });
    $('#btn-batch').addEventListener('click', downloadSelected);
    $('#btn-export').addEventListener('click', exportList);
    $('#btn-clear').addEventListener('click', () => busy($('#btn-clear'), clearList));
    $('#btn-clear-jobs').addEventListener('click', () => busy($('#btn-clear-jobs'), () => state.jobs.clearFinished()));

    const initial = await invoke('sniff.list');
    for (const entry of (initial && initial.entries) || []) applyEntry(entry);
    if (initial && initial.browser) state.browser = initial.browser;
    if (initial && initial.max) $('#filter-type').title = `按类型筛选（列表上限 ${initial.max} 条）`;
    updateBrowserBar();
    renderList();
    window.__snifferReady = true;
  }

  main().catch((err) => {
    handleError(err);
    window.__snifferReady = true;
  });
})();