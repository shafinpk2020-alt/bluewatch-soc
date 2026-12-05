function prepareCanvas(canvasId) {
  const canvas = document.getElementById(canvasId);
  if (!canvas) return null;
  const wrap = canvas.parentElement;
  const ctx = canvas.getContext?.('2d');
  if (!ctx || !wrap) return null;
  const box = wrap.getBoundingClientRect();
  const width = Math.max(220, Math.floor(box.width));
  const height = Math.max(150, Math.floor(box.height));
  const ratio = window.devicePixelRatio || 1;
  canvas.width = Math.floor(width * ratio);
  canvas.height = Math.floor(height * ratio);
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  return { canvas, wrap, ctx, width, height };
}

function attachTooltip(wrap, canvas, hitBoxes) {
  wrap.querySelectorAll('.chart-tooltip').forEach((el) => el.remove());
  if (!hitBoxes || !hitBoxes.length) return;
  const tip = document.createElement('div');
  tip.className = 'chart-tooltip';
  tip.hidden = true;
  wrap.appendChild(tip);

  canvas.onmousemove = (event) => {
    const rect = canvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    const hit = hitBoxes.find((b) => x >= b.x1 && x <= b.x2 && y >= b.y1 && y <= b.y2);
    if (!hit) {
      tip.hidden = true;
      return;
    }
    tip.textContent = hit.text;
    tip.hidden = false;
    const left = Math.min(rect.width - tip.offsetWidth - 8, Math.max(6, x + 10));
    const top = Math.max(6, y - tip.offsetHeight - 8);
    tip.style.left = `${left}px`;
    tip.style.top = `${top}px`;
  };
  canvas.onmouseleave = () => { tip.hidden = true; };
}

export function drawAreaLineChart(canvasId, { labels, series }) {
  const prep = prepareCanvas(canvasId);
  if (!prep) return;
  const { canvas, wrap, ctx, width, height } = prep;
  const left = 36;
  const right = 14;
  const top = 14;
  const bottom = 26;
  const plotW = Math.max(40, width - left - right);
  const plotH = Math.max(40, height - top - bottom);

  const allVals = series.flatMap((s) => s.values);
  const maxVal = Math.max(4, ...allVals);

  ctx.font = '10px "JetBrains Mono", Consolas, monospace';
  ctx.textBaseline = 'middle';
  ctx.textAlign = 'right';

  for (let i = 0; i <= 4; i += 1) {
    const y = top + (plotH * i) / 4;
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.12)';
    ctx.beginPath();
    ctx.moveTo(left, y);
    ctx.lineTo(width - right, y);
    ctx.stroke();
    ctx.fillStyle = '#64748b';
    ctx.fillText(String(Math.round((maxVal * (4 - i)) / 4)), left - 6, y);
  }

  const count = Math.max(1, labels.length);
  const stepX = count > 1 ? plotW / (count - 1) : plotW;
  const labelStep = Math.max(1, Math.ceil(count / 8));

  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';
  labels.forEach((lbl, idx) => {
    if (idx % labelStep === 0 || idx === count - 1) {
      const x = count > 1 ? left + idx * stepX : left + plotW / 2;
      ctx.fillStyle = '#64748b';
      ctx.fillText(lbl, x, height - bottom + 7);
    }
  });

  series.forEach((s) => {
    if (!s.values.length) return;
    const pts = s.values.map((val, idx) => ({
      x: count > 1 ? left + idx * stepX : left + plotW / 2,
      y: top + plotH - (val / maxVal) * plotH,
      val
    }));

    if (s.fill) {
      const grad = ctx.createLinearGradient(0, top, 0, top + plotH);
      grad.addColorStop(0, s.fill);
      grad.addColorStop(1, 'rgba(15, 23, 42, 0)');
      ctx.beginPath();
      ctx.moveTo(pts[0].x, top + plotH);
      pts.forEach((p) => ctx.lineTo(p.x, p.y));
      ctx.lineTo(pts[pts.length - 1].x, top + plotH);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();
    }

    ctx.beginPath();
    pts.forEach((p, idx) => {
      if (idx === 0) ctx.moveTo(p.x, p.y);
      else ctx.lineTo(p.x, p.y);
    });
    ctx.strokeStyle = s.color;
    ctx.lineWidth = 2;
    ctx.stroke();

    pts.forEach((p) => {
      if (p.val > 0 || pts.length <= 10) {
        ctx.beginPath();
        ctx.arc(p.x, p.y, 2.5, 0, Math.PI * 2);
        ctx.fillStyle = s.color;
        ctx.fill();
      }
    });
  });

  const hitBoxes = labels.map((lbl, idx) => {
    const cx = count > 1 ? left + idx * stepX : left + plotW / 2;
    const half = Math.max(8, stepX / 2);
    const summary = series.map((s) => `${s.label}: ${s.values[idx] ?? 0}`).join(' · ');
    return {
      x1: cx - half,
      x2: cx + half,
      y1: top,
      y2: top + plotH,
      text: `${lbl} — ${summary}`
    };
  });
  attachTooltip(wrap, canvas, hitBoxes);
}

export function drawGroupedBars(canvasId, { labels, groups }) {
  const prep = prepareCanvas(canvasId);
  if (!prep) return;
  const { canvas, wrap, ctx, width, height } = prep;
  const left = 36;
  const right = 12;
  const top = 14;
  const bottom = 26;
  const plotW = Math.max(40, width - left - right);
  const plotH = Math.max(40, height - top - bottom);

  const allVals = groups.flatMap((g) => g.values);
  const maxVal = Math.max(4, ...allVals);

  ctx.font = '10px "JetBrains Mono", Consolas, monospace';
  ctx.textBaseline = 'middle';
  ctx.textAlign = 'right';

  for (let i = 0; i <= 4; i += 1) {
    const y = top + (plotH * i) / 4;
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.12)';
    ctx.beginPath();
    ctx.moveTo(left, y);
    ctx.lineTo(width - right, y);
    ctx.stroke();
    ctx.fillStyle = '#64748b';
    ctx.fillText(String(Math.round((maxVal * (4 - i)) / 4)), left - 6, y);
  }

  const slotW = plotW / Math.max(1, labels.length);
  const gCount = groups.length;
  const barW = Math.min(18, Math.max(5, (slotW * 0.62) / Math.max(1, gCount)));
  const totalBarsW = barW * gCount + Math.max(0, gCount - 1) * 3;
  const hitBoxes = [];

  labels.forEach((lbl, idx) => {
    const slotX = left + idx * slotW;
    const startX = slotX + (slotW - totalBarsW) / 2;
    groups.forEach((g, gi) => {
      const val = Number(g.values[idx] || 0);
      const barH = val > 0 ? Math.max(3, (val / maxVal) * plotH) : 2;
      const x = startX + gi * (barW + 3);
      const y = top + plotH - barH;
      ctx.fillStyle = val > 0 ? g.color : 'rgba(148, 163, 184, 0.16)';
      ctx.fillRect(x, y, barW, barH);
    });
    ctx.textAlign = 'center';
    ctx.textBaseline = 'top';
    ctx.fillStyle = '#64748b';
    ctx.fillText(lbl, slotX + slotW / 2, height - bottom + 7);

    const summary = groups.map((g) => `${g.label}: ${g.values[idx] ?? 0}`).join(' · ');
    hitBoxes.push({ x1: slotX, x2: slotX + slotW, y1: top, y2: top + plotH, text: `${lbl} — ${summary}` });
  });

  attachTooltip(wrap, canvas, hitBoxes);
}

export function drawDonutChart(canvasId, { segments, centerLabel }) {
  const prep = prepareCanvas(canvasId);
  if (!prep) return;
  const { canvas, wrap, ctx, width, height } = prep;
  const total = segments.reduce((acc, s) => acc + Number(s.value || 0), 0);
  const cx = Math.min(width * 0.34, 105);
  const cy = height / 2;
  const outerR = Math.min(cx - 14, cy - 14, 74);
  const innerR = outerR * 0.62;

  if (total === 0) {
    ctx.beginPath();
    ctx.arc(cx, cy, outerR, 0, Math.PI * 2);
    ctx.arc(cx, cy, innerR, 0, Math.PI * 2, true);
    ctx.fillStyle = 'rgba(148, 163, 184, 0.16)';
    ctx.fill();
  } else {
    let angle = -Math.PI / 2;
    segments.forEach((seg) => {
      const val = Number(seg.value || 0);
      if (val <= 0) return;
      const slice = (val / total) * Math.PI * 2;
      ctx.beginPath();
      ctx.arc(cx, cy, outerR, angle, angle + slice);
      ctx.arc(cx, cy, innerR, angle + slice, angle, true);
      ctx.closePath();
      ctx.fillStyle = seg.color;
      ctx.fill();
      angle += slice;
    });
  }

  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillStyle = '#f8fafc';
  ctx.font = '700 20px "JetBrains Mono", Consolas, monospace';
  ctx.fillText(String(total), cx, cy - 6);
  ctx.fillStyle = '#94a3b8';
  ctx.font = '10px "Inter", "Segoe UI", sans-serif';
  ctx.fillText(centerLabel || 'TOTAL', cx, cy + 12);

  const legendX = cx + outerR + 24;
  const startY = Math.max(24, cy - (segments.length * 24) / 2);
  ctx.textAlign = 'left';
  segments.forEach((seg, idx) => {
    const y = startY + idx * 24;
    ctx.fillStyle = seg.color;
    ctx.fillRect(legendX, y - 5, 10, 10);
    ctx.fillStyle = '#cbd5e1';
    ctx.font = '11.5px "Inter", "Segoe UI", sans-serif';
    ctx.fillText(seg.label, legendX + 16, y);
    ctx.fillStyle = '#94a3b8';
    ctx.font = '600 11.5px "JetBrains Mono", Consolas, monospace';
    ctx.textAlign = 'right';
    ctx.fillText(String(seg.value), width - 12, y);
    ctx.textAlign = 'left';
  });

  attachTooltip(wrap, canvas, [{
    x1: cx - outerR,
    x2: cx + outerR,
    y1: cy - outerR,
    y2: cy + outerR,
    text: segments.map((s) => `${s.label}: ${s.value}`).join(' · ')
  }]);
}

export function drawHorizontalBars(canvasId, { items, emptyText = 'No recorded activity in this window.' }) {
  const prep = prepareCanvas(canvasId);
  if (!prep) return;
  const { canvas, wrap, ctx, width, height } = prep;
  if (!items || !items.length) {
    ctx.fillStyle = '#64748b';
    ctx.font = '12px "Inter", "Segoe UI", sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(emptyText, width / 2, height / 2);
    attachTooltip(wrap, canvas, []);
    return;
  }

  const shown = items.slice(0, 6);
  const maxVal = Math.max(1, ...shown.map((i) => Number(i.value || 0)));
  const rowH = Math.min(34, (height - 16) / shown.length);
  const labelW = Math.min(145, width * 0.4);
  const barMaxW = Math.max(40, width - labelW - 58);
  const startY = 10;
  const hitBoxes = [];

  shown.forEach((item, idx) => {
    const y = startY + idx * rowH;
    const barY = y + rowH * 0.28;
    const barH = Math.max(8, rowH * 0.42);
    const val = Number(item.value || 0);
    const fillW = val > 0 ? Math.max(4, (val / maxVal) * barMaxW) : 2;

    ctx.textAlign = 'left';
    ctx.textBaseline = 'middle';
    ctx.fillStyle = '#cbd5e1';
    ctx.font = '11px "JetBrains Mono", Consolas, monospace';
    const labelText = String(item.label).length > 18 ? `${String(item.label).slice(0, 17)}…` : String(item.label);
    ctx.fillText(labelText, 6, barY + barH / 2);

    ctx.fillStyle = 'rgba(148, 163, 184, 0.12)';
    ctx.fillRect(labelW, barY, barMaxW, barH);

    ctx.fillStyle = item.color || '#22d3ee';
    ctx.fillRect(labelW, barY, fillW, barH);

    ctx.textAlign = 'right';
    ctx.fillStyle = '#f8fafc';
    ctx.fillText(String(val), width - 8, barY + barH / 2);

    hitBoxes.push({
      x1: 0,
      x2: width,
      y1: y,
      y2: y + rowH,
      text: `${item.label}: ${val}${item.detail ? ` (${item.detail})` : ''}`
    });
  });

  attachTooltip(wrap, canvas, hitBoxes);
}
