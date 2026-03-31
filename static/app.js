/* ═══════════════════════════════════════════════════════════════════
   AdSim Dashboard — Frontend JavaScript
   ═══════════════════════════════════════════════════════════════════ */

'use strict';

const SVG_NS = 'http://www.w3.org/2000/svg';

// ─── Attack Graph Renderer ────────────────────────────────────────────────────

/**
 * Render a directed attack-execution graph into an SVG element.
 * Nodes are laid out left-to-right; edges drawn as curved arrows.
 *
 * @param {string}  svgId   – id of the target <svg> element
 * @param {Array}   nodes   – [{module, status, metadata: {duration_ms, mitre_tactic, mitre_technique}}]
 * @param {Array}   edges   – [{source, target, successful}]
 */
function renderAttackGraph(svgId, nodes, edges) {
  const svg = document.getElementById(svgId);
  if (!svg || !Array.isArray(nodes) || nodes.length === 0) return;

  const NODE_R   = 26;
  const SPACING  = 150;
  const START_X  = 60;
  const CY       = 90;
  const H        = 190;
  const W        = Math.max(nodes.length * SPACING + START_X + 60, 500);

  svg.setAttribute('width',   W);
  svg.setAttribute('height',  H);
  svg.setAttribute('viewBox', `0 0 ${W} ${H}`);

  const COLOR = {
    success: { fill: 'rgba(63,185,80,.18)',  stroke: '#3fb950', text: '#3fb950', icon: '✔' },
    fail:    { fill: 'rgba(248,81,73,.18)',  stroke: '#f85149', text: '#f85149', icon: '✘' },
    skipped: { fill: 'rgba(125,133,144,.1)', stroke: '#7d8590', text: '#7d8590', icon: '~' },
  };

  // Compute node positions
  const pos = {};
  nodes.forEach((n, i) => {
    pos[n.module] = { x: START_X + i * SPACING, y: CY };
  });

  // ── Defs: arrow markers ──────────────────────────────────────────────
  const defs = svgEl('defs');
  [['green', '#3fb950'], ['red', '#f85149'], ['grey', '#7d8590']].forEach(([id, color]) => {
    const marker = svgEl('marker', {
      id: `arrow-${id}`,
      markerWidth: '8', markerHeight: '8',
      refX: '5', refY: '3',
      orient: 'auto',
    });
    const poly = svgEl('polygon', { points: '0 0, 6 3, 0 6', fill: color });
    marker.appendChild(poly);
    defs.appendChild(marker);
  });
  svg.appendChild(defs);

  // ── Draw edges ───────────────────────────────────────────────────────
  edges.forEach(edge => {
    const src = pos[edge.source];
    const tgt = pos[edge.target];
    if (!src || !tgt) return;

    const x1  = src.x + NODE_R;
    const x2  = tgt.x - NODE_R;
    const midX = (x1 + x2) / 2;
    const markerId = edge.successful ? 'arrow-green' : 'arrow-red';
    const strokeColor = edge.successful ? '#3fb950' : '#f85149';

    const path = svgEl('path', {
      d:           `M ${x1} ${CY} C ${midX} ${CY}, ${midX} ${CY}, ${x2} ${CY}`,
      stroke:      strokeColor,
      'stroke-width': '1.5',
      fill:        'none',
      'marker-end': `url(#${markerId})`,
      opacity:     '0.7',
    });
    svg.appendChild(path);
  });

  // ── Draw nodes ───────────────────────────────────────────────────────
  nodes.forEach(node => {
    const p   = pos[node.module];
    const col = COLOR[node.status] || COLOR.skipped;
    const g   = svgEl('g', { class: 'graph-node', style: 'cursor:default' });

    // Duration label above node
    const dur = node.metadata && node.metadata.duration_ms;
    if (dur != null) {
      const durTxt = svgEl('text', {
        x: p.x, y: p.y - NODE_R - 6,
        'text-anchor': 'middle',
        fill: '#5a6472', 'font-size': '10',
        'font-family': 'Inter, system-ui, sans-serif',
      });
      durTxt.textContent = `${Math.round(dur)}ms`;
      g.appendChild(durTxt);
    }

    // Circle
    const circle = svgEl('circle', {
      cx: p.x, cy: p.y, r: NODE_R,
      fill: col.fill,
      stroke: col.stroke,
      'stroke-width': '2',
    });
    g.appendChild(circle);

    // Status icon
    const icon = svgEl('text', {
      x: p.x, y: p.y + 5,
      'text-anchor': 'middle',
      fill: col.text,
      'font-size': '14',
      'font-weight': '700',
      'font-family': 'Inter, system-ui, sans-serif',
    });
    icon.textContent = col.icon;
    g.appendChild(icon);

    // Module name label — handle underscores as two lines
    const parts = node.module.split('_');
    const labelY = p.y + NODE_R + 14;
    const labelTxt = svgEl('text', {
      x: p.x,
      y: labelY,
      'text-anchor': 'middle',
      fill: '#7d8590',
      'font-size': '11',
      'font-family': 'Inter, system-ui, sans-serif',
    });
    if (parts.length === 1) {
      labelTxt.textContent = parts[0];
    } else {
      parts.forEach((part, i) => {
        const span = svgEl('tspan', {
          x: p.x,
          dy: i === 0 ? '0' : '1.3em',
        });
        span.textContent = part;
        labelTxt.appendChild(span);
      });
    }
    g.appendChild(labelTxt);

    // Tooltip
    const title = svgEl('title');
    const tactic = (node.metadata && node.metadata.mitre_tactic) || '';
    const tech   = (node.metadata && node.metadata.mitre_technique) || '';
    title.textContent = `${node.module} [${node.status}]\n${tactic}\n${tech}`;
    g.appendChild(title);

    svg.appendChild(g);
  });
}

/** Helper: create an SVG element with attributes. */
function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, v);
  }
  return el;
}


// ─── Compare Page ─────────────────────────────────────────────────────────────

function initCompare() {
  const cards      = document.querySelectorAll('.run-card[data-id]');
  const submitBtn  = document.getElementById('compareSubmitBtn');
  const countEl    = document.getElementById('selectCount');

  if (!cards.length) return;

  // Pre-populate from URL params passed via window._selectedIds
  const selectedIds = new Set(Array.isArray(window._selectedIds) ? window._selectedIds : []);

  function updateUI() {
    cards.forEach(card => {
      card.classList.toggle('selected', selectedIds.has(card.dataset.id));
    });
    const n = selectedIds.size;
    if (countEl)   countEl.textContent = `${n} selected`;
    if (submitBtn) {
      submitBtn.disabled    = n < 2;
      submitBtn.textContent = `Compare ${n} Run${n !== 1 ? 's' : ''}`;
    }
  }

  cards.forEach(card => {
    card.addEventListener('click', () => {
      const id = card.dataset.id;
      if (selectedIds.has(id)) {
        selectedIds.delete(id);
      } else if (selectedIds.size < 3) {
        selectedIds.add(id);
      } else {
        // Drop the oldest, add the new one
        const oldest = selectedIds.values().next().value;
        selectedIds.delete(oldest);
        selectedIds.add(id);
      }
      updateUI();
    });
  });

  if (submitBtn) {
    submitBtn.addEventListener('click', () => {
      const params = [...selectedIds].map(id => `id=${encodeURIComponent(id)}`).join('&');
      window.location.href = `/compare?${params}`;
    });
  }

  updateUI();
}


// ─── Index Page: compare bar ──────────────────────────────────────────────────

function initCompareBar() {
  const checkboxes = document.querySelectorAll('.compare-cb');
  const bar        = document.getElementById('compareBar');
  const countEl    = document.getElementById('compareCount');
  const compareBtn = document.getElementById('compareBtn');
  const clearBtn   = document.getElementById('compareClearBtn');

  if (!checkboxes.length) return;

  function getChecked() {
    return [...checkboxes].filter(cb => cb.checked);
  }

  function update() {
    const checked = getChecked();
    if (bar)     bar.classList.toggle('hidden', checked.length < 2);
    if (countEl) countEl.textContent = `${checked.length} selected`;
  }

  checkboxes.forEach(cb => {
    cb.addEventListener('change', () => {
      const checked = getChecked();
      // Enforce max 3
      if (checked.length > 3) cb.checked = false;
      update();
    });
  });

  if (compareBtn) {
    compareBtn.addEventListener('click', () => {
      const ids    = getChecked().map(cb => cb.value);
      const params = ids.map(id => `id=${encodeURIComponent(id)}`).join('&');
      window.location.href = `/compare?${params}`;
    });
  }

  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      checkboxes.forEach(cb => { cb.checked = false; });
      update();
    });
  }

  update();
}


// ─── Index Page: New Run modal ────────────────────────────────────────────────

function initRunModal() {
  const triggerBtn = document.getElementById('triggerRunBtn');
  const modal      = document.getElementById('runModal');
  const closeBtn   = document.getElementById('runModalClose');
  const submitBtn  = document.getElementById('runModalSubmit');
  const statusEl   = document.getElementById('runStatus');

  if (!triggerBtn || !modal) return;

  function openModal()  { modal.classList.remove('hidden'); }
  function closeModal() { modal.classList.add('hidden'); }

  triggerBtn.addEventListener('click', openModal);
  closeBtn.addEventListener('click', closeModal);
  modal.addEventListener('click', e => { if (e.target === modal) closeModal(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });

  submitBtn.addEventListener('click', async () => {
    const target = (document.getElementById('runTarget').value || '').trim();
    const dryRun = document.getElementById('runDryRun').checked;

    if (!target) {
      showStatus('error', 'Please enter a target.');
      return;
    }

    submitBtn.disabled = true;
    showStatus('loading', 'Launching simulation… this may take up to 30 seconds.');

    try {
      const res = await fetch('/run', {
        method:  'POST',
        headers: { 'Content-Type': 'application/json' },
        body:    JSON.stringify({ target, dry_run: dryRun }),
      });
      const data = await res.json();

      if (data.ok) {
        showStatus('success', `Simulation complete! Run ID: ${data.run_id}`);
        setTimeout(() => {
          if (data.run_id) window.location.href = `/run/${data.run_id}`;
          else window.location.reload();
        }, 1500);
      } else {
        showStatus('error', `Error: ${data.error || 'Unknown error'}`);
        submitBtn.disabled = false;
      }
    } catch (err) {
      showStatus('error', `Network error: ${err.message}`);
      submitBtn.disabled = false;
    }
  });

  function showStatus(type, msg) {
    statusEl.className = `run-status ${type}`;
    statusEl.textContent = msg;
    statusEl.classList.remove('hidden');
  }
}


// ─── Entry point ──────────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
  // Shared across all pages
  initCompareBar();
  initRunModal();
  initCompare();

  // Run detail page: render the attack graph
  if (window._graphData && window._graphData.nodes) {
    renderAttackGraph(
      'attackGraph',
      window._graphData.nodes,
      window._graphData.edges || [],
    );
  }
});
