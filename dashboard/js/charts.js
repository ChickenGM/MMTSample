/** Zero-dependency internal SVG bar chart renderer (no external CDN). */

export function renderDailyBarChart(container, series) {
  if (!series || !series.length) {
    container.innerHTML = "<p>Chưa có dữ liệu.</p>";
    return;
  }
  const w = 520;
  const h = 190;
  const pad = 28;
  const maxVal = Math.max(30, ...series.map((d) => Math.max(d.granted_min, d.used_min)));
  const bw = (w - pad * 2) / series.length;

  let bars = "";
  series.forEach((d, idx) => {
    const x = pad + idx * bw + 6;
    const barW = Math.max(12, bw - 14);
    const usedH = ((d.used_min || 0) / maxVal) * (h - 46);
    const grantH = ((d.granted_min || 0) / maxVal) * (h - 46);
    const yUsed = h - 24 - usedH;
    const yGrant = h - 24 - grantH;
    bars += `<rect x="${x}" y="${yGrant}" width="${barW}" height="${grantH}" fill="#e2e8f0" rx="3"/>`;
    bars += `<rect x="${x}" y="${yUsed}" width="${barW}" height="${usedH}" fill="#2563eb" rx="3"/>`;
    bars += `<text x="${x + barW / 2}" y="${h - 8}" font-size="10" text-anchor="middle" fill="#475569">${d.date.slice(5)}</text>`;
    bars += `<text x="${x + barW / 2}" y="${Math.max(12, yUsed - 3)}" font-size="10" text-anchor="middle" fill="#12355b">${d.used_min}p</text>`;
  });

  container.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:auto">
      <line x1="${pad}" y1="${h - 24}" x2="${w - 10}" y2="${h - 24}" stroke="#cbd5e1"/>
      ${bars}
    </svg>
    <div style="font-size:11px;color:#64748b">Xanh: đã dùng · Xám: hạn mức được cấp</div>
  `;
}
