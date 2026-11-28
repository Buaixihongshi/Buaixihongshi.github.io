(function () {
  // 1. TOC 目录生成、移动端折叠与滚动高亮
  function initToc() {
    var toc = document.getElementById('toc');
    var content = document.querySelector('.content');

    if (!toc || !content) {
      return;
    }

    var wrapper = toc.closest('.post-toc');
    var headings = Array.prototype.slice.call(
      content.querySelectorAll('h1, h2, h3, h4')
    ).filter(function (heading) {
      return !heading.hasAttribute('data-toc-skip') && heading.textContent.trim();
    });

    if (headings.length === 0) {
      if (wrapper) {
        wrapper.hidden = true;
      }
      return;
    }

    var links = [];
    headings.forEach(function (heading, index) {
      if (!heading.id) {
        heading.id = 'section-' + String(index + 1);
      }

      var link = document.createElement('a');
      var level = heading.tagName.toLowerCase();

      link.className = 'post-toc__link post-toc__link--' + level;
      link.href = '#' + encodeURIComponent(heading.id);
      link.dataset.targetId = heading.id;
      link.textContent = heading.textContent.trim();

      toc.appendChild(link);
      links.push(link);
    });

    // 移动端折叠开关
    if (wrapper) {
      var toggleBtn = wrapper.querySelector('.post-toc__summary');
      var toggleTag = wrapper.querySelector('.post-toc__summary-tag');
      if (toggleBtn) {
        toggleBtn.addEventListener('click', function () {
          var isOpen = wrapper.classList.toggle('is-open');
          toggleBtn.setAttribute('aria-expanded', String(isOpen));
          if (toggleTag) {
            toggleTag.textContent = isOpen ? '收起目录 ▴' : '展开目录 ▾';
          }
        });
      }
    }

    // 滚动高亮 (Scroll-Spy)
    var activeId = '';
    var tocRaf = 0;

    function setActiveToc(id) {
      if (!id || id === activeId) return;
      activeId = id;
      var activeLink = null;
      links.forEach(function (link) {
        var matched = link.dataset.targetId === id;
        link.classList.toggle('is-active', matched);
        if (matched) activeLink = link;
      });

      if (activeLink && wrapper && wrapper.scrollHeight > wrapper.clientHeight) {
        var linkTop = activeLink.offsetTop;
        var linkBottom = linkTop + activeLink.offsetHeight;
        if (linkTop < wrapper.scrollTop + 24) {
          wrapper.scrollTop = Math.max(0, linkTop - 24);
        } else if (linkBottom > wrapper.scrollTop + wrapper.clientHeight - 24) {
          wrapper.scrollTop = linkBottom - wrapper.clientHeight + 24;
        }
      }
    }

    function updateActiveToc() {
      tocRaf = 0;
      if (!headings.length) return;
      var atBottom = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4;
      if (atBottom) {
        setActiveToc(headings[headings.length - 1].id);
        return;
      }

      var current = headings[0];
      for (var i = 0; i < headings.length; i++) {
        if (headings[i].getBoundingClientRect().top <= 140) {
          current = headings[i];
        } else {
          break;
        }
      }
      if (current) {
        setActiveToc(current.id);
      }
    }

    links.forEach(function (link) {
      link.addEventListener('click', function () {
        if (link.dataset.targetId) {
          setActiveToc(link.dataset.targetId);
        }
      });
    });

    window.addEventListener('scroll', function () {
      if (!tocRaf) {
        tocRaf = requestAnimationFrame(updateActiveToc);
      }
    }, { passive: true });

    updateActiveToc();
  }

  // 2. 解析 GitHub 风格 Callout 提示框：[!TIP], [!NOTE], [!WARNING] 等
  function initCallouts() {
    var blockquotes = document.querySelectorAll('.prose blockquote');
    var alertTypes = {
      tip: {
        title: '提示 (Tip)',
        icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 14c.2-1 .7-1.7 1.5-2.5 1-.9 1.5-2.2 1.5-3.5A6 6 0 0 0 6 8c0 1 .2 2.2 1.5 3.5.7.7 1.3 1.5 1.5 2.5"/><path d="M9 18h6"/><path d="M10 22h4"/></svg>'
      },
      note: {
        title: '说明 (Note)',
        icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>'
      },
      warning: {
        title: '警告 (Warning)',
        icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
      },
      important: {
        title: '重要 (Important)',
        icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>'
      },
      caution: {
        title: '危险 (Caution)',
        icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>'
      }
    };

    blockquotes.forEach(function (bq) {
      var firstP = bq.querySelector('p');
      if (!firstP) return;

      var rawHtml = firstP.innerHTML;
      var match = rawHtml.match(/^\s*\[!(TIP|NOTE|WARNING|IMPORTANT|CAUTION)\]\s*(.*)/i);
      if (!match) return;

      var typeKey = match[1].toLowerCase();
      var meta = alertTypes[typeKey];
      if (!meta) return;

      bq.classList.add('callout', 'callout--' + typeKey);

      var remainingContent = match[2];
      if (remainingContent.trim()) {
        firstP.innerHTML = remainingContent;
      } else {
        firstP.remove();
      }

      var header = document.createElement('div');
      header.className = 'callout__title';
      header.innerHTML = meta.icon + '<span>' + meta.title + '</span>';
      bq.insertBefore(header, bq.firstChild);
    });
  }

  // 3. 自动美化 ASCII 架构层叠表（如 ┌───┐ ├───┤ └───┘），先于代码块工具栏执行
  function autoEnhanceAsciiTables() {
    var pres = document.querySelectorAll('.prose pre');
    pres.forEach(function (pre) {
      if (pre.closest('.agent-architecture-diagram') || pre.closest('.auto-architecture-stack')) return;

      var text = pre.innerText || pre.textContent;
      if (!text) return;

      if (text.indexOf('┌') !== -1 && text.indexOf('└') !== -1 && text.indexOf('├') !== -1) {
        var lines = text.split('\n');
        var items = [];
        lines.forEach(function (line) {
          line = line.trim();
          if (line.startsWith('│') && line.endsWith('│')) {
            var content = line.substring(1, line.length - 1).trim();
            if (content && !content.match(/^[─\s]+$/)) {
              items.push(content);
            }
          }
        });

        if (items.length >= 2) {
          var container = document.createElement('div');
          container.className = 'auto-architecture-stack';
          container.setAttribute('style', 'margin: 1.8em 0; border: 1px solid var(--archive-line); border-radius: 8px; background: #181b21; padding: 16px; display: grid; gap: 8px;');

          var colors = [
            { bg: '#1e232d', border: 'rgba(148, 163, 184, 0.3)', text: '#f1f5f9', badge: '#94a3b8' },
            { bg: '#152433', border: 'rgba(56, 189, 248, 0.3)', text: '#e0f2fe', badge: '#38bdf8' },
            { bg: '#241a31', border: 'rgba(192, 132, 252, 0.3)', text: '#f3e8ff', badge: '#c084fc' },
            { bg: '#282216', border: 'rgba(201, 162, 39, 0.4)', text: '#fef3c7', badge: '#fbbf24' }
          ];

          items.forEach(function (item, idx) {
            var c = colors[idx % colors.length];
            var card = document.createElement('div');
            card.setAttribute('style', 'display: flex; align-items: center; gap: 14px; padding: 10px 14px; border-radius: 6px; background: ' + c.bg + '; border: 1px solid ' + c.border + ';');

            var badge = document.createElement('span');
            badge.setAttribute('style', 'flex-shrink: 0; padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; color: ' + c.badge + '; background: rgba(255,255,255,0.06);');
            badge.textContent = 'Layer ' + (idx + 1);

            var title = document.createElement('span');
            title.setAttribute('style', 'font-size: 13.5px; font-weight: 600; color: ' + c.text + ';');
            title.textContent = item;

            card.appendChild(badge);
            card.appendChild(title);
            container.appendChild(card);
          });

          var wrapper = pre.closest('.highlighter-rouge') || pre;
          wrapper.parentNode.insertBefore(container, wrapper);
          wrapper.style.display = 'none';
          wrapper.dataset.enhancedAscii = '1';
        }
      }
    });
  }

  function copyTextToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {
        return legacyCopyText(text);
      });
    }
    return legacyCopyText(text);
  }

  function legacyCopyText(text) {
    return new Promise(function (resolve, reject) {
      var ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try {
        var ok = document.execCommand('copy');
        document.body.removeChild(ta);
        if (ok) resolve();
        else reject(new Error('copy failed'));
      } catch (err) {
        document.body.removeChild(ta);
        reject(err);
      }
    });
  }

  function detectCodeLang(wrapper) {
    if (!wrapper || !wrapper.classList) return 'CODE';
    for (var i = 0; i < wrapper.classList.length; i++) {
      var cls = wrapper.classList[i];
      if (cls.indexOf('language-') === 0) {
        var lang = cls.slice(9).toLowerCase();
        if (lang === 'plaintext' || lang === 'plain' || lang === 'text') return 'TEXT';
        return lang.toUpperCase();
      }
    }
    return 'CODE';
  }

  function attachCodeToolbar(wrapper, getCodeText) {
    if (!wrapper || wrapper.dataset.enhancedAscii === '1' || wrapper.style.display === 'none') return;
    if (wrapper.querySelector(':scope > .code-block-toolbar')) return;

    var toolbar = document.createElement('div');
    toolbar.className = 'code-block-toolbar';

    var langSpan = document.createElement('span');
    langSpan.className = 'code-lang';
    langSpan.textContent = detectCodeLang(wrapper);

    var copyBtn = document.createElement('button');
    copyBtn.className = 'code-copy-btn';
    copyBtn.type = 'button';
    copyBtn.textContent = '复制代码';

    copyBtn.addEventListener('click', function () {
      var text = getCodeText();
      copyTextToClipboard(text).then(function () {
        copyBtn.textContent = '已复制 ✓';
        copyBtn.classList.add('is-copied');
        clearTimeout(copyBtn._resetTimer);
        copyBtn._resetTimer = setTimeout(function () {
          copyBtn.textContent = '复制代码';
          copyBtn.classList.remove('is-copied');
        }, 1600);
      }).catch(function () {
        copyBtn.textContent = '复制失败';
        clearTimeout(copyBtn._resetTimer);
        copyBtn._resetTimer = setTimeout(function () {
          copyBtn.textContent = '复制代码';
        }, 1600);
      });
    });

    toolbar.appendChild(langSpan);
    toolbar.appendChild(copyBtn);
    wrapper.classList.add('has-code-toolbar');
    wrapper.insertBefore(toolbar, wrapper.firstChild);
  }

  // 4. 优化 Rouge 代码块：行号逐行对齐 + 语言标识与一键复制（保留自动折行，避免横向拖拽）
  function initCodeBlocks() {
    var rougeTables = document.querySelectorAll('.prose .rouge-table');
    rougeTables.forEach(function (table) {
      var gutterPre = table.querySelector('.rouge-gutter pre');
      var codePre = table.querySelector('.rouge-code pre');
      if (!gutterPre || !codePre) return;

      var rawCode = (codePre.textContent || '').replace(/\n$/, '');
      var gutterText = gutterPre.innerText.trim();
      if (!gutterText) return;

      var lineNumbers = gutterText.split('\n');
      var codeHtml = codePre.innerHTML;
      var codeLines = codeHtml.split('\n');
      if (codeLines[codeLines.length - 1] === '') {
        codeLines.pop();
      }

      var tbody = document.createElement('tbody');
      var total = Math.max(lineNumbers.length, codeLines.length);

      for (var i = 0; i < total; i++) {
        var tr = document.createElement('tr');
        tr.className = 'rouge-line';

        var tdGutter = document.createElement('td');
        tdGutter.className = 'rouge-gutter gl';
        tdGutter.textContent = lineNumbers[i] || '';

        var tdCode = document.createElement('td');
        tdCode.className = 'rouge-code';
        tdCode.innerHTML = codeLines[i] !== undefined ? (codeLines[i] || '&nbsp;') : '&nbsp;';

        tr.appendChild(tdGutter);
        tr.appendChild(tdCode);
        tbody.appendChild(tr);
      }

      table.innerHTML = '';
      table.appendChild(tbody);

      var wrapper = table.closest('.highlighter-rouge');
      if (wrapper) {
        attachCodeToolbar(wrapper, function () {
          return rawCode;
        });
      }
    });
  }

  // 5. 预计阅读时长校准（精确统计中英文字符与代码量）
  function initReadTime() {
    var readTimeEl = document.querySelector('.post-meta .read-time');
    var contentEl = document.querySelector('.content.prose');
    if (!readTimeEl || !contentEl) return;

    var text = contentEl.innerText || contentEl.textContent || '';
    var cjk = (text.match(/[\u4e00-\u9fa5]/g) || []).length;
    var nonCjk = (text.replace(/[\u4e00-\u9fa5]/g, ' ').match(/[a-zA-Z0-9_\-]+/g) || []).length;
    var totalWords = cjk + nonCjk;

    var minutes = Math.max(1, Math.ceil(totalWords / 300));
    readTimeEl.textContent = '预计阅读时长 ' + minutes + ' 分钟';
  }

  // 6. 开头区域交互：默认「暗纹活字光斑」，支持切换「头图 ASCII 透视」彩蛋
  function initHeroInteractive() {
    if (window.matchMedia('(pointer: coarse), (prefers-reduced-motion: reduce)').matches) {
      return;
    }

    var hosts = document.querySelectorAll('.hero-interactive');
    if (!hosts.length) return;

    var STORAGE_KEY = 'afk_blog_hero_mode';
    var mode = 'glyph';
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === 'ascii' || saved === 'glyph') {
        mode = saved;
      }
    } catch (_) {
      // 忽略无痕模式或沙箱存储限制
    }

    var toggleBtns = Array.prototype.slice.call(document.querySelectorAll('[data-hero-toggle]'));
    var instances = [];

    function syncButtons() {
      var isAscii = mode === 'ascii';
      toggleBtns.forEach(function (btn) {
        btn.setAttribute('aria-pressed', String(isAscii));
        var label = btn.querySelector('.hero-mode-toggle__label');
        if (label) {
          label.textContent = isAscii ? '透视 · 开' : '透视';
        }
      });
    }

    function paintArtwork(offCtx, w, h) {
      offCtx.clearRect(0, 0, w, h);
      var g = offCtx.createLinearGradient(0, 0, w, h);
      g.addColorStop(0, '#1e242d');
      g.addColorStop(0.55, '#252b34');
      g.addColorStop(1, '#1a1d22');
      offCtx.fillStyle = g;
      offCtx.fillRect(0, 0, w, h);

      var cx = w * 0.78;
      var cy = h * 0.46;
      var maxR = Math.max(80, Math.min(w, h) * 0.62);
      for (var r = maxR; r > 12; r -= 14) {
        offCtx.beginPath();
        offCtx.arc(cx, cy, r, 0, Math.PI * 2);
        offCtx.strokeStyle = r < maxR * 0.48
          ? 'rgba(201, 162, 39, 0.30)'
          : 'rgba(231, 226, 216, 0.14)';
        offCtx.lineWidth = r % 28 === 0 ? 2 : 1;
        offCtx.stroke();
      }

      offCtx.beginPath();
      offCtx.arc(cx, cy, maxR * 0.24, 0, Math.PI * 2);
      offCtx.fillStyle = 'rgba(201, 162, 39, 0.28)';
      offCtx.fill();

      offCtx.beginPath();
      offCtx.moveTo(0, h);
      offCtx.lineTo(0, h * 0.66);
      offCtx.quadraticCurveTo(w * 0.28, h * 0.42, w * 0.56, h * 0.72);
      offCtx.quadraticCurveTo(w * 0.78, h * 0.88, w, h * 0.54);
      offCtx.lineTo(w, h);
      offCtx.closePath();
      offCtx.fillStyle = 'rgba(231, 226, 216, 0.10)';
      offCtx.fill();

      offCtx.fillStyle = 'rgba(231, 226, 216, 0.05)';
      for (var y = 4; y < h; y += 6) {
        offCtx.fillRect(0, y, w, 1);
      }
    }

    hosts.forEach(function (host) {
      var canvas = document.createElement('canvas');
      canvas.className = 'hero-glyph-canvas';
      canvas.setAttribute('aria-hidden', 'true');
      host.prepend(canvas);
      var ctx = canvas.getContext('2d');
      if (!ctx) return;

      var off = document.createElement('canvas');
      var offCtx = off.getContext('2d', { willReadFrequently: true });

      var glyphs = [' ', '·', ':', '-', '=', '+', '*', '#'];
      var asciiRamp = [' ', '.', ':', '-', '=', '+', '*', 'λ', '#', '%'];
      var cell = 16;
      var radius = 128;

      var w = 0, h = 0, dpr = 1, raf = 0;
      var lumaGrid = null;
      var cols = 0, rows = 0;
      var state = { x: -999, y: -999, active: 0, target: 0 };

      function rebuildArtwork() {
        if (!w || !h || !offCtx) return;
        off.width = w;
        off.height = h;
        paintArtwork(offCtx, w, h);
        var img = offCtx.getImageData(0, 0, w, h).data;
        cols = Math.ceil(w / cell);
        rows = Math.ceil(h / cell);
        lumaGrid = new Float32Array(cols * rows);
        for (var r = 0; r < rows; r++) {
          var py = Math.min(h - 1, Math.floor(r * cell + cell / 2));
          for (var c = 0; c < cols; c++) {
            var px = Math.min(w - 1, Math.floor(c * cell + cell / 2));
            var idx = (py * w + px) * 4;
            lumaGrid[r * cols + c] = (0.299 * img[idx] + 0.587 * img[idx + 1] + 0.114 * img[idx + 2]) / 255;
          }
        }
      }

      function draw(t) {
        ctx.clearRect(0, 0, w, h);
        if (!w || !h) {
          raf = 0;
          return;
        }

        state.active += (state.target - state.active) * 0.14;
        if (mode === 'ascii') {
          ctx.drawImage(off, 0, 0, w, h);
        }

        ctx.font = '500 12px Menlo, Monaco, Consolas, monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';

        for (var r = 0; r < rows; r++) {
          var y = r * cell + cell / 2;
          for (var c = 0; c < cols; c++) {
            var x = c * cell + cell / 2;
            var dist = Math.hypot(x - state.x, y - state.y);
            var falloff = Math.max(0, 1 - dist / radius) * state.active;

            if (mode === 'glyph') {
              var baseAlpha = 0.05;
              if (falloff < 0.02) {
                ctx.fillStyle = 'rgba(231, 226, 216, ' + baseAlpha + ')';
                ctx.fillText('·', x, y);
                continue;
              }
              var wave = 0.85 + 0.15 * Math.sin(x * 0.08 + y * 0.08 - t * 0.004);
              var intensity = Math.min(1, falloff * wave);
              var gIdx = Math.min(glyphs.length - 1, Math.floor(intensity * glyphs.length));
              ctx.fillStyle = intensity > 0.45
                ? 'rgba(201, 162, 39, ' + (0.24 + intensity * 0.56) + ')'
                : 'rgba(231, 226, 216, ' + (baseAlpha + intensity * 0.28) + ')';
              ctx.fillText(glyphs[gIdx], x, y);
            } else if (mode === 'ascii' && falloff > 0.05) {
              var luma = lumaGrid ? lumaGrid[r * cols + c] : 0.2;
              ctx.fillStyle = 'rgba(28, 31, 36, ' + Math.min(0.92, falloff * 1.15) + ')';
              ctx.fillRect(x - cell / 2, y - cell / 2, cell, cell);
              var boosted = Math.min(1, luma * 2.4 + falloff * 0.35);
              var aIdx = Math.min(asciiRamp.length - 1, Math.floor(boosted * asciiRamp.length));
              var ch = asciiRamp[aIdx];
              ctx.fillStyle = ch === 'λ' || boosted > 0.72
                ? 'rgba(201, 162, 39, ' + (0.45 + falloff * 0.5) + ')'
                : 'rgba(231, 226, 216, ' + (0.3 + falloff * 0.55) + ')';
              ctx.fillText(ch, x, y);
            }
          }
        }

        if (state.target > 0 || state.active > 0.01) {
          raf = requestAnimationFrame(draw);
        } else {
          raf = 0;
        }
      }

      function resize() {
        dpr = Math.min(window.devicePixelRatio || 1, 2);
        w = host.clientWidth;
        h = host.clientHeight;
        if (!w || !h) return;
        canvas.width = w * dpr;
        canvas.height = h * dpr;
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        rebuildArtwork();
        draw(0);
      }

      function kick() {
        if (!raf) {
          raf = requestAnimationFrame(draw);
        }
      }

      host.addEventListener('pointermove', function (e) {
        var rect = host.getBoundingClientRect();
        state.x = e.clientX - rect.left;
        state.y = e.clientY - rect.top;
        state.target = 1;
        kick();
      });

      host.addEventListener('pointerleave', function () {
        state.target = 0;
        kick();
      });

      if (window.ResizeObserver) {
        new ResizeObserver(resize).observe(host);
      } else {
        window.addEventListener('resize', resize, { passive: true });
      }

      instances.push({
        redraw: function () { draw(0); }
      });
      resize();
    });

    toggleBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        mode = mode === 'ascii' ? 'glyph' : 'ascii';
        try {
          window.localStorage.setItem(STORAGE_KEY, mode);
        } catch (_) {
          // 忽略存储限制
        }
        syncButtons();
        instances.forEach(function (inst) { inst.redraw(); });
      });
    });

    syncButtons();
  }

  // 执行初始化
  initToc();
  initCallouts();
  autoEnhanceAsciiTables();
  initCodeBlocks();
  initReadTime();
  initHeroInteractive();
})();
