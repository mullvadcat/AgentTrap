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
  const padR = 18;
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
    const isLast = i === list.length - 1;
    const isFirst = i === 0;
    const farFromLast = list.length - 1 - i >= Math.ceil(labelEvery * 0.5);
    if (isLast || (list.length > 1 && isFirst) || (i % labelEvery === 0 && !isLast && farFromLast)) {
      const anchor = list.length > 1 && isLast ? 'end' : list.length > 1 && isFirst ? 'start' : 'middle';
      svgEl.appendChild(el('text', {
        x: toX(i).toFixed(1), y: h - 8, 'text-anchor': anchor, fill: '#64748b',
        'font-size': 8.5, 'font-family': 'ui-monospace, monospace',
      }, hm));
    }
  });
}

export function renderGlobalTopology(svgEl, topology, { onSelectIp = null } = {}) {
  svgEl.replaceChildren();
  const w = 800;
  const h = 420;
  const cx = 400;
  const cy = 210;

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
  for (const r of [72, 134, 192]) {
    svgEl.appendChild(el('circle', {
      cx, cy, r, fill: 'none', stroke: 'rgba(56,189,248,0.14)', 'stroke-width': 1,
      'stroke-dasharray': r === 134 ? '4 6' : 'none',
    }));
  }
  svgEl.appendChild(el('line', { x1: 40, y1: cy, x2: w - 40, y2: cy, stroke: 'rgba(56,189,248,0.06)' }));
  svgEl.appendChild(el('line', { x1: cx, y1: 24, x2: cx, y2: h - 24, stroke: 'rgba(56,189,248,0.06)' }));

  // Animated Radar Sweep Sector
  const sweepG = el('g', { class: 'radar-sweep' });
  sweepG.appendChild(el('path', {
    d: `M${cx},${cy} L${cx},${cy - 190} A190,190 0 0,1 ${cx + 134},${cy - 134} Z`,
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
    const meta = hostAgg.get(ho.host) || { count: ho.hits || 1, risk: ho.max_risk || 0 };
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
    const hostsNote = (s.visited_hosts || 0) > 1 ? ` · ${s.visited_hosts} hosts` : '';
    const tip = `${s.ip}${geoLabel ? ` (${geoLabel})` : ''} · ${s.requests || 0} req${hostsNote} · Risk ${p.risk}`;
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

function hashStr(str) {
  let h = 2166136261;
  const s = String(str || '');
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) / 0xffffffff;
}

function hostRole(host) {
  const m = String(host || '').match(/^([a-z]+)-/);
  return m ? m[1] : String(host || 'node');
}

export function renderHostMap(svgEl, mapData, { lang = 'en' } = {}) {
  svgEl.replaceChildren();
  const rawNodes = Array.isArray(mapData) ? mapData : (Array.isArray(mapData?.nodes) ? mapData.nodes : []);
  const rawEdges = Array.isArray(mapData) ? [] : (Array.isArray(mapData?.edges) ? mapData.edges : []);
  const deepestPath = Array.isArray(mapData?.deepest_path) ? mapData.deepest_path : [];
  const isZh = String(lang).startsWith('zh');

  const w = 800;
  const h = 420;
  const cx = 400;
  const cy = 200;

  if (rawNodes.length === 0) {
    svgEl.appendChild(el('text', {
      x: cx, y: cy, 'text-anchor': 'middle', fill: '#8ea0ba', 'font-size': 12,
    }, isZh ? '暂无探索节点' : 'No nodes yet'));
    return;
  }

  // Deepest-path lookup sets for glowing orange-red highlight
  const deepestNodeSet = new Set(deepestPath);
  const deepestEdgeSet = new Set();
  for (let i = 0; i < deepestPath.length - 1; i += 1) {
    deepestEdgeSet.add(`${deepestPath[i]}->${deepestPath[i + 1]}`);
  }

  // Build parent map for clustering unvisited sibling leaves (+N badges)
  const parentOf = new Map();
  const hasChild = new Set();
  for (const e of rawEdges) {
    if (!parentOf.has(e.to)) parentOf.set(e.to, e.from);
    hasChild.add(e.from);
  }

  const totalVisited = rawNodes.filter((n) => n.visited).length;
  const maxDepth = Number.isFinite(mapData?.max_depth)
    ? mapData.max_depth
    : rawNodes.reduce((m, n) => Math.max(m, Number(n.depth) || 0), 0);
  const totalReqs = Number.isFinite(mapData?.requests)
    ? mapData.requests
    : rawNodes.reduce((sum, n) => sum + (n.visited ? (Number(n.count) || 0) : 0), 0);

  // Cluster excess unvisited leaf nodes sharing (parent, role) when graph grows dense (> 28 nodes)
  const extraCountByHost = new Map();
  let workingNodes = [...rawNodes];
  if (rawNodes.length > 28) {
    const groups = new Map();
    const keep = [];
    for (const n of rawNodes) {
      const canCollapse = !n.visited && !hasChild.has(n.host) && !deepestNodeSet.has(n.host);
      if (!canCollapse) {
        keep.push(n);
        continue;
      }
      const key = `${parentOf.get(n.host) || '__root__'}::${hostRole(n.host)}`;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(n);
    }
    for (const grp of groups.values()) {
      keep.push(grp[0]);
      if (grp.length > 1) {
        extraCountByHost.set(grp[0].host, grp.length - 1);
      }
    }
    workingNodes = keep;
  }

  // Cap visible constellation nodes to 48 (always keeping root, deepest path, and highest-hit visited nodes)
  workingNodes.sort((a, b) => {
    const pa = deepestNodeSet.has(a.host) ? 2 : a.visited ? 1 : 0;
    const pb = deepestNodeSet.has(b.host) ? 2 : b.visited ? 1 : 0;
    if (pa !== pb) return pb - pa;
    if ((b.count || 0) !== (a.count || 0)) return (b.count || 0) - (a.count || 0);
    return (a.depth || 0) - (b.depth || 0);
  });
  const list = workingNodes.slice(0, 48);
  const visibleSet = new Set(list.map((n) => n.host));
  const visibleEdges = rawEdges.filter((e) => visibleSet.has(e.from) && visibleSet.has(e.to));

  // Initial radial-constellation placement grouped by BFS depth rings
  const rootHost = mapData?.root || list.find((n) => (n.depth || 0) === 0)?.host || list[0].host;
  const layersMap = new Map();
  for (const n of list) {
    const d = Number.isFinite(n.depth) && n.depth >= 0 ? Math.trunc(n.depth) : 0;
    if (!layersMap.has(d)) layersMap.set(d, []);
    layersMap.get(d).push(n);
  }
  const depthKeys = [...layersMap.keys()].sort((a, b) => a - b);
  const maxLayer = Math.max(1, depthKeys[depthKeys.length - 1] || 1);

  const coords = list.map((n) => {
    if (list.length === 1) {
      return { host: n.host, node: n, x: cx, y: cy - 12, fx: 0, fy: 0, fixed: true };
    }
    if (n.host === rootHost) {
      return { host: n.host, node: n, x: cx, y: cy - 14, fx: 0, fy: 0, fixed: true };
    }
    const d = Number.isFinite(n.depth) ? n.depth : 1;
    const layer = layersMap.get(d) || [n];
    const idx = layer.indexOf(n);
    const angle = (idx / Math.max(1, layer.length)) * Math.PI * 2 + (d * 0.65) + (hashStr(n.host) - 0.5) * 0.3;
    const frac = d / maxLayer;
    const rx = 105 + frac * 225;
    const ry = 66 + frac * 98;
    return {
      host: n.host,
      node: n,
      x: cx + Math.cos(angle) * rx,
      y: (cy - 14) + Math.sin(angle) * ry,
      fx: 0,
      fy: 0,
      fixed: false,
    };
  });

  const posByHost = new Map(coords.map((c) => [c.host, c]));

  // Lightweight deterministic force relaxation (28 iterations) for clean Trapman-style spacing
  if (coords.length > 2) {
    const padX = 76;
    const padTop = 36;
    const padBottom = 84;
    for (let iter = 0; iter < 28; iter += 1) {
      for (const c of coords) { c.fx = 0; c.fy = 0; }
      for (let i = 0; i < coords.length; i += 1) {
        for (let j = i + 1; j < coords.length; j += 1) {
          const a = coords[i];
          const b = coords[j];
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const dist2 = dx * dx + dy * dy + 1;
          const dist = Math.sqrt(dist2);
          const minDist = 66;
          if (dist < minDist * 2.2) {
            const rep = 1450 / dist2;
            const ux = dx / dist;
            const uy = dy / dist;
            if (!a.fixed) { a.fx -= ux * rep; a.fy -= uy * rep; }
            if (!b.fixed) { b.fx += ux * rep; b.fy += uy * rep; }
          }
        }
      }
      for (const e of visibleEdges) {
        const a = posByHost.get(e.from);
        const b = posByHost.get(e.to);
        if (!a || !b) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.sqrt(dx * dx + dy * dy) || 1;
        const target = deepestEdgeSet.has(`${e.from}->${e.to}`) ? 88 : 96;
        const pull = (dist - target) * 0.045;
        const ux = dx / dist;
        const uy = dy / dist;
        if (!a.fixed) { a.fx += ux * pull; a.fy += uy * pull; }
        if (!b.fixed) { b.fx -= ux * pull; b.fy -= uy * pull; }
      }
      for (const c of coords) {
        if (c.fixed) continue;
        c.x = Math.max(padX, Math.min(w - padX, c.x + Math.max(-18, Math.min(18, c.fx))));
        c.y = Math.max(padTop, Math.min(h - padBottom, c.y + Math.max(-14, Math.min(14, c.fy))));
      }
    }
  }

  // Subtle concentric depth rings in background
  const ringStep = Math.max(1, Math.min(4, maxLayer));
  for (let i = 1; i <= ringStep; i += 1) {
    svgEl.appendChild(el('circle', {
      cx, cy: cy - 14, r: 62 + i * 38,
      fill: 'none', stroke: 'rgba(56,189,248,0.065)', 'stroke-dasharray': i % 2 === 0 ? '3 6' : 'none',
    }));
  }

  // Layer 1: normal edges
  for (const e of visibleEdges) {
    const key = `${e.from}->${e.to}`;
    if (deepestEdgeSet.has(key)) continue;
    const a = posByHost.get(e.from);
    const b = posByHost.get(e.to);
    if (!a || !b) continue;
    const isNav = e.type === 'nav';
    const attrs = {
      x1: a.x.toFixed(1), y1: a.y.toFixed(1),
      x2: b.x.toFixed(1), y2: b.y.toFixed(1),
      stroke: isNav ? 'rgba(245,158,11,0.48)' : 'rgba(148,163,184,0.34)',
      'stroke-width': isNav ? 1.15 : 1.05,
    };
    if (isNav) attrs['stroke-dasharray'] = '3 4';
    const line = el('line', attrs);
    line.appendChild(el('title', {}, `${e.from} → ${e.to} (${e.type || 'reveal'} · ${e.count || 1}×)`));
    svgEl.appendChild(line);
  }

  // Layer 2: glowing orange-red deepest-path edges (Trapman signature highlight)
  for (const e of visibleEdges) {
    const key = `${e.from}->${e.to}`;
    if (!deepestEdgeSet.has(key)) continue;
    const a = posByHost.get(e.from);
    const b = posByHost.get(e.to);
    if (!a || !b) continue;
    svgEl.appendChild(el('line', {
      x1: a.x.toFixed(1), y1: a.y.toFixed(1),
      x2: b.x.toFixed(1), y2: b.y.toFixed(1),
      stroke: 'rgba(249,115,22,0.28)', 'stroke-width': 6.5, 'stroke-linecap': 'round',
    }));
    const line = el('line', {
      x1: a.x.toFixed(1), y1: a.y.toFixed(1),
      x2: b.x.toFixed(1), y2: b.y.toFixed(1),
      stroke: '#f97316', 'stroke-width': 2.2, 'stroke-linecap': 'round',
    });
    line.appendChild(el('title', {}, `${e.from} → ${e.to} (deepest path · ${e.count || 1}×)`));
    svgEl.appendChild(line);
  }

  // Layer 3: constellation nodes & crisp monospace labels
  for (const c of coords) {
    const n = c.node;
    const isRoot = n.host === rootHost;
    const onDeepest = deepestNodeSet.has(n.host);
    const extra = extraCountByHost.get(n.host) || 0;
    const g = el('g', { class: 'topo-node' });
    const statusText = n.visited
      ? `${n.count || 0} ${isZh ? '次命中' : 'hits'}`
      : (isZh ? '已揭露未访' : 'revealed (unvisited)');
    g.appendChild(el('title', {}, `${n.host}${extra > 0 ? ` (+${extra})` : ''} · Hop ${n.depth ?? 0} · ${statusText}`));

    const baseR = isRoot ? 8.5 : n.visited ? Math.min(10, 5.2 + Math.log2((n.count || 1) + 1) * 1.15) : 4.2;

    if (onDeepest) {
      g.appendChild(el('circle', {
        cx: c.x.toFixed(1), cy: c.y.toFixed(1), r: (baseR + 4).toFixed(1),
        fill: 'none', stroke: 'rgba(249,115,22,0.55)', 'stroke-width': 1.2,
      }));
    }

    const circleAttrs = {
      cx: c.x.toFixed(1),
      cy: c.y.toFixed(1),
      r: baseR.toFixed(1),
      fill: isRoot ? '#22d3ee' : n.visited ? '#38bdf8' : '#0b1629',
      stroke: isRoot ? '#cffafe' : onDeepest ? '#fb923c' : n.visited ? '#0ea5e9' : '#64748b',
      'stroke-width': isRoot ? 2 : n.visited ? 1.4 : 1.15,
    };
    if (!n.visited && !isRoot) circleAttrs['stroke-dasharray'] = '2.5 2';
    g.appendChild(el('circle', circleAttrs));

    const labelStr = `${String(n.host).slice(0, 16)}${extra > 0 ? ` +${extra}` : ''}`;
    g.appendChild(el('text', {
      x: c.x.toFixed(1),
      y: (c.y + baseR + 12).toFixed(1),
      'text-anchor': 'middle',
      fill: onDeepest ? '#fed7aa' : n.visited ? '#e2e8f0' : '#94a3b8',
      'font-size': isRoot ? 10.2 : 9,
      'font-weight': isRoot || onDeepest ? 700 : 500,
      'font-family': 'ui-monospace, monospace',
    }, labelStr));

    svgEl.appendChild(g);
  }

  // Trapman-style bottom-left 3-metric HUD inside SVG
  const hudY = h - 34;
  const hudItems = [
    { x: 24, val: totalVisited.toLocaleString(), lbl: isZh ? '进入主机' : 'hosts entered' },
    { x: 146, val: String(maxDepth), lbl: isZh ? '穿透深度' : 'levels deep' },
    { x: 256, val: totalReqs.toLocaleString(), lbl: isZh ? '请求总数' : 'requests' },
  ];
  svgEl.appendChild(el('rect', {
    x: 12, y: hudY - 22, width: 356, height: 48, rx: 6,
    fill: 'rgba(6, 12, 24, 0.78)', stroke: 'rgba(56,189,248,0.16)', 'stroke-width': 1,
  }));
  for (const item of hudItems) {
    svgEl.appendChild(el('text', {
      x: item.x, y: hudY - 2, fill: '#f8fafc',
      'font-size': 18, 'font-weight': 700, 'font-family': 'ui-monospace, monospace',
    }, item.val));
    svgEl.appendChild(el('text', {
      x: item.x, y: hudY + 14, fill: '#8ea0ba',
      'font-size': 9.2, 'font-family': 'ui-monospace, monospace',
    }, item.lbl));
  }

  // Subtle summary note bottom-right
  svgEl.appendChild(el('text', {
    x: w - 16, y: h - 14, 'text-anchor': 'end', fill: '#64748b',
    'font-size': 8.8, 'font-family': 'ui-monospace, monospace',
  }, isZh
    ? `共 ${rawNodes.length} 节点 · 橙线为最深穿透路径`
    : `${rawNodes.length} nodes · orange = deepest path`));
}
