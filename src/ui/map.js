// Pure createElementNS SVG renderers for the AgentTrap SOC Situation Deck.
// Zero unsafe HTML sinks; strictly declarative DOM construction.

const SVG_NS = 'http://www.w3.org/2000/svg';

function el(tag, attrs = {}, text = null) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  if (text !== null) node.textContent = String(text);
  return node;
}

function riskColor(score, blocked = false) {
  if (blocked) return '#a78bfa';
  if (score >= 70) return '#f43f5e';
  if (score >= 40) return '#f59e0b';
  return '#22d3ee';
}

export function renderPostureDonut(svgEl, ratioPct, labelText) {
  svgEl.replaceChildren();
  const pct = Math.max(0, Math.min(100, Number(ratioPct) || 0));
  const r = 52;
  const cx = 70;
  const cy = 70;
  const circ = 2 * Math.PI * r;
  const dash = (pct / 100) * circ;
  const color = pct >= 60 ? '#f43f5e' : pct >= 25 ? '#f59e0b' : '#22d3ee';

  const defs = el('defs');
  const glow = el('filter', { id: 'donutGlow', x: '-20%', y: '-20%', width: '140%', height: '140%' });
  glow.appendChild(el('feGaussianBlur', { stdDeviation: '2.5', result: 'blur' }));
  const merge = el('feMerge');
  merge.appendChild(el('feMergeNode', { in: 'blur' }));
  merge.appendChild(el('feMergeNode', { in: 'SourceGraphic' }));
  glow.appendChild(merge);
  defs.appendChild(glow);
  svgEl.appendChild(defs);

  svgEl.appendChild(el('circle', {
    cx, cy, r: r + 8, fill: 'none', stroke: 'rgba(56,189,248,0.18)', 'stroke-width': 1, 'stroke-dasharray': '3 4',
  }));
  svgEl.appendChild(el('circle', {
    cx, cy, r, fill: 'none', stroke: 'rgba(148,163,184,0.15)', 'stroke-width': 10,
  }));
  svgEl.appendChild(el('circle', {
    cx, cy, r,
    fill: 'none',
    stroke: color,
    'stroke-width': 10,
    'stroke-linecap': 'round',
    'stroke-dasharray': `${dash.toFixed(2)} ${circ.toFixed(2)}`,
    transform: `rotate(-90 ${cx} ${cy})`,
    filter: 'url(#donutGlow)',
  }));
  svgEl.appendChild(el('text', {
    x: cx, y: cy - 3, 'text-anchor': 'middle', fill: '#f8fafc',
    'font-size': 21, 'font-weight': 700, 'font-family': 'ui-monospace, monospace',
  }, `${pct.toFixed(1)}%`));
  svgEl.appendChild(el('text', {
    x: cx, y: cy + 16, 'text-anchor': 'middle', fill: '#8ea0ba', 'font-size': 9.5,
  }, String(labelText || 'HIGH RISK')));
}

export function renderTrendChart(svgEl, buckets) {
  svgEl.replaceChildren();
  const w = 320;
  const h = 150;
  const padL = 28;
  const padR = 10;
  const padT = 14;
  const padB = 26;
  const pw = w - padL - padR;
  const ph = h - padT - padB;

  const list = Array.isArray(buckets) ? buckets.slice(-18) : [];
  if (list.length === 0) {
    svgEl.appendChild(el('text', {
      x: w / 2, y: h / 2, 'text-anchor': 'middle', fill: '#8ea0ba', 'font-size': 12,
    }, 'No timeline data yet'));
    return;
  }

  const defs = el('defs');
  const grad = el('linearGradient', { id: 'trendAreaGrad', x1: '0', y1: '0', x2: '0', y2: '1' });
  grad.appendChild(el('stop', { offset: '0%', 'stop-color': '#22d3ee', 'stop-opacity': '0.32' }));
  grad.appendChild(el('stop', { offset: '100%', 'stop-color': '#22d3ee', 'stop-opacity': '0.02' }));
  defs.appendChild(grad);
  svgEl.appendChild(defs);

  const maxVal = Math.max(4, ...list.map((b) => Number(b.requests) || 0));

  for (let i = 0; i <= 3; i += 1) {
    const gy = padT + (ph * i) / 3;
    const tick = Math.round(maxVal * (1 - i / 3));
    svgEl.appendChild(el('line', {
      x1: padL, y1: gy, x2: w - padR, y2: gy,
      stroke: 'rgba(56,189,248,0.12)', 'stroke-width': 1,
    }));
    svgEl.appendChild(el('text', {
      x: padL - 5, y: gy + 3, 'text-anchor': 'end', fill: '#64748b',
      'font-size': 9, 'font-family': 'ui-monospace, monospace',
    }, String(tick)));
  }

  const stepX = list.length === 1 ? 0 : pw / (list.length - 1);
  const toX = (i) => (list.length === 1 ? padL + pw / 2 : padL + i * stepX);
  const toY = (v) => padT + ph - (Math.max(0, Number(v) || 0) / maxVal) * ph;

  const reqPts = list.map((b, i) => `${toX(i).toFixed(1)},${toY(b.requests).toFixed(1)}`);
  const riskPts = list.map((b, i) => `${toX(i).toFixed(1)},${toY(b.high_risk).toFixed(1)}`);

  if (list.length >= 2) {
    const areaD = `M${toX(0).toFixed(1)},${(padT + ph).toFixed(1)} L${reqPts.join(' L')} L${toX(list.length - 1).toFixed(1)},${(padT + ph).toFixed(1)} Z`;
    svgEl.appendChild(el('path', { d: areaD, fill: 'url(#trendAreaGrad)' }));
    svgEl.appendChild(el('polyline', {
      points: reqPts.join(' '), fill: 'none', stroke: '#22d3ee', 'stroke-width': 2.2, 'stroke-linejoin': 'round',
    }));
    svgEl.appendChild(el('polyline', {
      points: riskPts.join(' '), fill: 'none', stroke: '#f43f5e', 'stroke-width': 1.8, 'stroke-linejoin': 'round',
    }));
  }

  list.forEach((b, i) => {
    const d = new Date(Number(b.ts) || 0);
    const hm = `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
    const tip = `${hm} | Req: ${b.requests || 0} | High Risk: ${b.high_risk || 0} | IPs: ${b.unique_ips || 0}`;

    const dot = el('circle', {
      cx: toX(i).toFixed(1), cy: toY(b.requests).toFixed(1), r: 3, fill: '#22d3ee', stroke: '#071122', 'stroke-width': 1,
    });
    dot.appendChild(el('title', {}, tip));
    svgEl.appendChild(dot);

    if ((b.high_risk || 0) > 0) {
      const rDot = el('circle', {
        cx: toX(i).toFixed(1), cy: toY(b.high_risk).toFixed(1), r: 2.6, fill: '#f43f5e',
      });
      rDot.appendChild(el('title', {}, tip));
      svgEl.appendChild(rDot);
    }

    const labelEvery = Math.max(1, Math.ceil(list.length / 5));
    if (i % labelEvery === 0 || i === list.length - 1) {
      svgEl.appendChild(el('text', {
        x: toX(i).toFixed(1), y: h - 8, 'text-anchor': 'middle', fill: '#64748b',
        'font-size': 8.5, 'font-family': 'ui-monospace, monospace',
      }, hm));
    }
  });
}

export function renderGlobalTopology(svgEl, topology, { onSelectIp = null } = {}) {
  svgEl.replaceChildren();
  const w = 800;
  const h = 360;
  const cx = 400;
  const cy = 180;

  const sources = Array.isArray(topology?.sources) ? topology.sources.slice(0, 8) : [];
  const hosts = Array.isArray(topology?.hosts) ? topology.hosts.slice(0, 10) : [];
  const edges = Array.isArray(topology?.edges) ? topology.edges : [];

  const defs = el('defs');
  const sweepGrad = el('linearGradient', { id: 'radarSweepGrad', x1: '0', y1: '0', x2: '1', y2: '1' });
  sweepGrad.appendChild(el('stop', { offset: '0%', 'stop-color': '#22d3ee', 'stop-opacity': '0.24' }));
  sweepGrad.appendChild(el('stop', { offset: '100%', 'stop-color': '#22d3ee', 'stop-opacity': '0' }));
  defs.appendChild(sweepGrad);
  svgEl.appendChild(defs);

  // Concentric radar rings
  for (const r of [64, 118, 168]) {
    svgEl.appendChild(el('circle', {
      cx, cy, r, fill: 'none', stroke: 'rgba(56,189,248,0.14)', 'stroke-width': 1,
      'stroke-dasharray': r === 118 ? '4 6' : 'none',
    }));
  }
  svgEl.appendChild(el('line', { x1: 40, y1: cy, x2: w - 40, y2: cy, stroke: 'rgba(56,189,248,0.06)' }));
  svgEl.appendChild(el('line', { x1: cx, y1: 24, x2: cx, y2: h - 24, stroke: 'rgba(56,189,248,0.06)' }));

  // Animated Radar Sweep Sector
  const sweepG = el('g', { class: 'radar-sweep' });
  sweepG.appendChild(el('path', {
    d: `M${cx},${cy} L${cx},${cy - 166} A166,166 0 0,1 ${cx + 117},${cy - 117} Z`,
    fill: 'url(#radarSweepGrad)',
  }));
  svgEl.appendChild(sweepG);

  // Column labels
  svgEl.appendChild(el('text', { x: 106, y: 22, 'text-anchor': 'middle', fill: '#64748b', 'font-size': 10, 'font-family': 'ui-monospace, monospace' }, 'SOURCE IPs'));
  svgEl.appendChild(el('text', { x: cx, y: 22, 'text-anchor': 'middle', fill: '#64748b', 'font-size': 10, 'font-family': 'ui-monospace, monospace' }, 'EDGE GATEWAY'));
  svgEl.appendChild(el('text', { x: 696, y: 22, 'text-anchor': 'middle', fill: '#64748b', 'font-size': 10, 'font-family': 'ui-monospace, monospace' }, 'VIRTUAL HOSTS'));

  // Center Hub with beacon pulse
  svgEl.appendChild(el('circle', {
    cx, cy, r: 34, fill: 'none', stroke: '#22d3ee', 'stroke-width': 1.2, class: 'hub-pulse',
  }));
  svgEl.appendChild(el('circle', { cx, cy, r: 34, fill: 'rgba(34,211,238,0.14)', stroke: '#22d3ee', 'stroke-width': 1.8 }));
  svgEl.appendChild(el('circle', { cx, cy, r: 22, fill: '#0b182e', stroke: 'rgba(34,211,238,0.68)', 'stroke-width': 1.2 }));
  svgEl.appendChild(el('text', { x: cx, y: cy - 2, 'text-anchor': 'middle', fill: '#67e8f9', 'font-size': 9.5, 'font-weight': 700, 'font-family': 'ui-monospace, monospace' }, 'TRAP'));
  svgEl.appendChild(el('text', { x: cx, y: cy + 10, 'text-anchor': 'middle', fill: '#8ea0ba', 'font-size': 8.5, 'font-family': 'ui-monospace, monospace' }, 'EDGE'));

  if (sources.length === 0 && hosts.length === 0) {
    svgEl.appendChild(el('text', {
      x: cx, y: cy + 62, 'text-anchor': 'middle', fill: '#8ea0ba', 'font-size': 12,
    }, 'Waiting for traffic...'));
    return;
  }

  const srcPos = new Map();
  const sSpan = Math.max(1, sources.length);
  sources.forEach((s, idx) => {
    const y = Math.round(58 + ((idx + 0.5) / sSpan) * (h - 90));
    srcPos.set(s.ip, { x: 196, y, risk: s.max_risk || 0, requests: s.requests || 0 });
  });

  const hostPos = new Map();
  const hSpan = Math.max(1, hosts.length);
  hosts.forEach((ho, idx) => {
    const y = Math.round(52 + ((idx + 0.5) / hSpan) * (h - 82));
    hostPos.set(ho.host, { x: 626, y, hits: ho.hits || 0 });
  });

  const maxEdge = Math.max(1, ...edges.map((e) => Number(e.count) || 1));

  // Curves: Source -> Hub (base glow + animated traffic pulse)
  sources.forEach((s) => {
    const p = srcPos.get(s.ip);
    const col = riskColor(p.risk);
    const sw = 1.2 + Math.min(2.6, (p.requests / Math.max(1, sources[0]?.requests || 1)) * 2.4);
    const d = `M${p.x},${p.y} Q${Math.round((p.x + cx) / 2)},${p.y} ${cx - 34},${cy}`;
    svgEl.appendChild(el('path', { d, fill: 'none', stroke: col, 'stroke-opacity': 0.25, 'stroke-width': (sw + 1).toFixed(1) }));
    svgEl.appendChild(el('path', { d, fill: 'none', stroke: col, 'stroke-opacity': 0.72, 'stroke-width': sw.toFixed(1), class: 'topo-flow' }));
  });

  // Curves: Hub -> Host
  const hostAgg = new Map();
  for (const e of edges) {
    if (!hostPos.has(e.host)) continue;
    const prev = hostAgg.get(e.host) || { count: 0, risk: 0 };
    prev.count += e.count || 0;
    if ((e.max_risk || 0) > prev.risk) prev.risk = e.max_risk || 0;
    hostAgg.set(e.host, prev);
  }
  hosts.forEach((ho) => {
    const hp = hostPos.get(ho.host);
    const meta = hostAgg.get(ho.host) || { count: ho.hits || 1, risk: 0 };
    const col = riskColor(meta.risk);
    const sw = 1 + Math.min(2.4, (meta.count / maxEdge) * 2.2);
    const d = `M${cx + 34},${cy} Q${Math.round((cx + hp.x) / 2)},${hp.y} ${hp.x},${hp.y}`;
    svgEl.appendChild(el('path', { d, fill: 'none', stroke: col, 'stroke-opacity': 0.24, 'stroke-width': (sw + 0.8).toFixed(1) }));
    svgEl.appendChild(el('path', { d, fill: 'none', stroke: col, 'stroke-opacity': 0.62, 'stroke-width': sw.toFixed(1), class: 'topo-flow' }));
  });

  // Draw Source Nodes (clickable, with GeoIP flag & tooltip)
  sources.forEach((s) => {
    const p = srcPos.get(s.ip);
    const col = riskColor(p.risk);
    const g = el('g', { class: onSelectIp ? 'topo-node-clickable' : 'topo-node' });
    const flag = s.geo?.flag ? `${s.geo.flag} ` : '';
    const geoLabel = s.geo?.label || s.geo?.label_en || '';
    const tip = `${s.ip}${geoLabel ? ` (${geoLabel})` : ''} · ${s.requests || 0} req · Risk ${p.risk}`;
    g.appendChild(el('title', {}, tip));

    g.appendChild(el('rect', {
      x: 16, y: p.y - 13, width: 180, height: 26, rx: 5,
      fill: '#0b172d', stroke: col, 'stroke-opacity': 0.78, 'stroke-width': 1.15,
    }));
    g.appendChild(el('circle', { cx: p.x, cy: p.y, r: 4.5, fill: col }));
    g.appendChild(el('text', {
      x: 24, y: p.y + 3.5, fill: '#f1f5f9', 'font-size': 10.2, 'font-family': 'ui-monospace, monospace',
    }, `${flag}${String(s.ip).slice(0, 15)}`));
    g.appendChild(el('text', {
      x: 186, y: p.y + 3.5, 'text-anchor': 'end', fill: col, 'font-size': 9.5, 'font-weight': 700, 'font-family': 'ui-monospace, monospace',
    }, String(s.requests)));
    if (typeof onSelectIp === 'function') {
      g.addEventListener('click', () => onSelectIp(s.ip));
    }
    svgEl.appendChild(g);
  });

  // Draw Host Nodes
  hosts.forEach((ho) => {
    const hp = hostPos.get(ho.host);
    const g = el('g', { class: 'topo-node' });
    g.appendChild(el('title', {}, `${ho.host} · ${ho.hits || 0} hits`));
    g.appendChild(el('rect', {
      x: hp.x, y: hp.y - 11, width: 154, height: 22, rx: 4,
      fill: '#0b1629', stroke: 'rgba(56,189,248,0.45)', 'stroke-width': 1,
    }));
    g.appendChild(el('circle', { cx: hp.x, cy: hp.y, r: 3.5, fill: '#22d3ee' }));
    g.appendChild(el('text', {
      x: hp.x + 10, y: hp.y + 3, fill: '#cbd5e1', 'font-size': 10, 'font-family': 'ui-monospace, monospace',
    }, String(ho.host).slice(0, 17)));
    g.appendChild(el('text', {
      x: hp.x + 146, y: hp.y + 3, 'text-anchor': 'end', fill: '#67e8f9', 'font-size': 9, 'font-family': 'ui-monospace, monospace',
    }, String(ho.hits)));
    svgEl.appendChild(g);
  });
}

export function renderHostMap(svgEl, mapData) {
  svgEl.replaceChildren();
  const rawNodes = Array.isArray(mapData) ? mapData : (Array.isArray(mapData?.nodes) ? mapData.nodes : []);
  const rawEdges = Array.isArray(mapData) ? [] : (Array.isArray(mapData?.edges) ? mapData.edges : []);
  const w = 800;
  const h = 360;
  const cx = 400;
  const cy = 180;

  if (rawNodes.length === 0) {
    svgEl.appendChild(el('text', {
      x: cx, y: cy, 'text-anchor': 'middle', fill: '#8ea0ba', 'font-size': 12,
    }, 'No nodes'));
    return;
  }

  // Sort nodes by depth, visited status, then earliest discovery, capping at 24 for legibility
  const list = [...rawNodes]
    .sort((a, b) => (a.depth ?? 0) - (b.depth ?? 0) || (b.visited ? 1 : 0) - (a.visited ? 1 : 0) || (a.first_ts || 0) - (b.first_ts || 0))
    .slice(0, 24);
  const visibleSet = new Set(list.map((n) => n.host));

  // Group into hop layers (depth 0, 1, 2, ...)
  const layersMap = new Map();
  for (const node of list) {
    const d = Number.isFinite(node.depth) && node.depth >= 0 ? Math.trunc(node.depth) : 0;
    if (!layersMap.has(d)) layersMap.set(d, []);
    layersMap.get(d).push(node);
  }
  const depthKeys = [...layersMap.keys()].sort((a, b) => a - b);
  const numLayers = depthKeys.length;

  // Arrowhead markers for directed edges
  const defs = el('defs');
  const addMarker = (id, color) => {
    const m = el('marker', {
      id, viewBox: '0 0 10 10', refX: 8, refY: 5,
      markerWidth: 6, markerHeight: 6, orient: 'auto-start-reverse',
    });
    m.appendChild(el('path', { d: 'M0,1 L10,5 L0,9 Z', fill: color }));
    defs.appendChild(m);
  };
  addMarker('arrowReveal', '#22d3ee');
  addMarker('arrowNav', '#f59e0b');
  svgEl.appendChild(defs);

  // Subtle radial backdrop for depth feel
  svgEl.appendChild(el('circle', {
    cx, cy, r: 150, fill: 'none', stroke: 'rgba(56,189,248,0.06)', 'stroke-dasharray': '4 6',
  }));

  const nodeW = numLayers >= 5 ? 116 : numLayers >= 4 ? 132 : 148;
  const nodeH = 30;
  const padX = numLayers === 1 ? cx : 96;
  const pos = new Map();

  depthKeys.forEach((depth, colIdx) => {
    const colNodes = layersMap.get(depth);
    const x = numLayers === 1
      ? cx
      : Math.round(padX + (colIdx / Math.max(1, numLayers - 1)) * (w - padX * 2));

    // Vertical guide & hop header
    svgEl.appendChild(el('line', {
      x1: x, y1: 30, x2: x, y2: h - 18,
      stroke: 'rgba(56,189,248,0.10)', 'stroke-dasharray': '3 5',
    }));
    const hopLabel = depth === 0 ? 'HOP 0 · ENTRY' : `HOP ${depth}`;
    svgEl.appendChild(el('text', {
      x, y: 20, 'text-anchor': 'middle', fill: depth === 0 ? '#67e8f9' : '#64748b',
      'font-size': 9.5, 'font-weight': 700, 'font-family': 'ui-monospace, monospace',
    }, hopLabel));

    const count = colNodes.length;
    const availH = h - 76;
    colNodes.forEach((node, rowIdx) => {
      const y = count === 1
        ? cy
        : Math.round(48 + ((rowIdx + 0.5) / count) * availH);
      pos.set(node.host, { x, y, depth, node });
    });
  });

  // Draw directed edges (BFS reveal edges solid cyan, direct navigation dashed amber)
  const visibleEdges = rawEdges.filter((e) => visibleSet.has(e.from) && visibleSet.has(e.to));
  visibleEdges.forEach((edge) => {
    const a = pos.get(edge.from);
    const b = pos.get(edge.to);
    if (!a || !b) return;
    const isReveal = edge.type === 'reveal';
    const color = isReveal ? '#22d3ee' : '#f59e0b';
    const marker = isReveal ? 'url(#arrowReveal)' : 'url(#arrowNav)';

    let d;
    if (a.x < b.x) {
      const x1 = a.x + nodeW / 2;
      const x2 = b.x - nodeW / 2 - 4;
      const midX = Math.round((x1 + x2) / 2);
      d = `M${x1},${a.y} C${midX},${a.y} ${midX},${b.y} ${x2},${b.y}`;
    } else if (a.x > b.x) {
      // Back-edge curves smoothly above/below
      const x1 = a.x - nodeW / 2;
      const x2 = b.x + nodeW / 2 + 4;
      const lift = Math.min(a.y, b.y) - 28;
      d = `M${x1},${a.y} Q${Math.round((x1 + x2) / 2)},${Math.max(28, lift)} ${x2},${b.y}`;
    } else {
      // Same-layer vertical jump curves slightly to the right
      const x1 = a.x + nodeW / 2;
      const x2 = b.x + nodeW / 2 + 2;
      const curveX = Math.min(w - 10, x1 + 30);
      d = `M${x1},${a.y} C${curveX},${a.y} ${curveX},${b.y} ${x2},${b.y}`;
    }

    const pathAttrs = {
      d,
      fill: 'none',
      stroke: color,
      'stroke-opacity': isReveal ? 0.72 : 0.58,
      'stroke-width': isReveal ? 1.7 : 1.3,
      'marker-end': marker,
    };
    if (!isReveal) pathAttrs['stroke-dasharray'] = '4 4';
    const pEl = el('path', pathAttrs);
    pEl.appendChild(el('title', {}, `${edge.from} → ${edge.to} (${edge.type || 'reveal'} · ${edge.count || 1}×)`));
    svgEl.appendChild(pEl);
  });

  // Draw host node cards
  list.forEach((node) => {
    const p = pos.get(node.host);
    if (!p) return;
    const x0 = Math.round(p.x - nodeW / 2);
    const y0 = Math.round(p.y - nodeH / 2);
    const g = el('g', { class: 'topo-node' });
    const statusText = node.visited ? `${node.count || 0} hits` : 'unvisited (revealed)';
    g.appendChild(el('title', {}, `${node.host} · Hop ${p.depth} · ${statusText}`));

    const rectAttrs = {
      x: x0, y: y0, width: nodeW, height: nodeH, rx: 6,
      fill: node.visited ? 'rgba(11, 28, 52, 0.94)' : 'rgba(15, 23, 42, 0.78)',
      stroke: node.visited ? (p.depth === 0 ? '#67e8f9' : '#22d3ee') : '#64748b',
      'stroke-width': node.visited ? 1.6 : 1.1,
    };
    if (!node.visited) rectAttrs['stroke-dasharray'] = '3 3';
    g.appendChild(el('rect', rectAttrs));

    const maxLabelChars = numLayers >= 5 ? 11 : numLayers >= 4 ? 13 : 15;
    g.appendChild(el('text', {
      x: x0 + 9, y: p.y + 3.5,
      fill: node.visited ? '#f1f5f9' : '#94a3b8',
      'font-size': 9.8, 'font-family': 'ui-monospace, monospace',
    }, String(node.host || '').slice(0, maxLabelChars)));

    const badgeText = node.visited ? String(node.count || 0) : '—';
    g.appendChild(el('text', {
      x: x0 + nodeW - 9, y: p.y + 3.5, 'text-anchor': 'end',
      fill: node.visited ? '#67e8f9' : '#64748b',
      'font-size': 9.2, 'font-weight': 700, 'font-family': 'ui-monospace, monospace',
    }, badgeText));

    svgEl.appendChild(g);
  });

  // Compact inline legend at bottom-right
  const ly = h - 10;
  svgEl.appendChild(el('text', {
    x: w - 16, y: ly, 'text-anchor': 'end', fill: '#64748b',
    'font-size': 8.8, 'font-family': 'ui-monospace, monospace',
  }, `──▶ reveal   ┄┄▶ nav   ·   ${numLayers} hop layer${numLayers === 1 ? '' : 's'}   ·   ${list.length} host${list.length === 1 ? '' : 's'}`));
}
