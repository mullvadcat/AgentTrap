// Pure createElementNS SVG renderer for session host exploration maps.

const SVG_NS = 'http://www.w3.org/2000/svg';

export function renderHostMap(svgEl, nodes) {
  svgEl.replaceChildren();
  const list = Array.isArray(nodes) ? nodes.slice(0, 16) : [];
  if (list.length === 0) {
    const empty = document.createElementNS(SVG_NS, 'text');
    empty.setAttribute('x', '400');
    empty.setAttribute('y', '120');
    empty.setAttribute('text-anchor', 'middle');
    empty.setAttribute('fill', 'currentColor');
    empty.textContent = 'No nodes';
    svgEl.appendChild(empty);
    return;
  }

  const cx = 400;
  const cy = 120;
  const rx = 280;
  const ry = 82;

  list.forEach((node, idx) => {
    const angle = (idx / Math.max(1, list.length)) * Math.PI * 2 - Math.PI / 2;
    const x = list.length === 1 ? cx : Math.round(cx + Math.cos(angle) * rx);
    const y = list.length === 1 ? cy : Math.round(cy + Math.sin(angle) * ry);

    if (idx > 0) {
      const edge = document.createElementNS(SVG_NS, 'line');
      edge.setAttribute('x1', String(cx));
      edge.setAttribute('y1', String(cy));
      edge.setAttribute('x2', String(x));
      edge.setAttribute('y2', String(y));
      edge.setAttribute('stroke', 'currentColor');
      edge.setAttribute('stroke-opacity', '0.25');
      svgEl.appendChild(edge);
    }

    const circle = document.createElementNS(SVG_NS, 'circle');
    circle.setAttribute('cx', String(x));
    circle.setAttribute('cy', String(y));
    circle.setAttribute('r', node.visited ? '10' : '7');
    circle.setAttribute('fill', node.visited ? '#0969da' : '#8b949e');
    svgEl.appendChild(circle);

    const label = document.createElementNS(SVG_NS, 'text');
    label.setAttribute('x', String(x));
    label.setAttribute('y', String(y + 22));
    label.setAttribute('text-anchor', 'middle');
    label.setAttribute('font-size', '11');
    label.setAttribute('fill', 'currentColor');
    label.textContent = String(node.host || '').slice(0, 24);
    svgEl.appendChild(label);
  });
}
