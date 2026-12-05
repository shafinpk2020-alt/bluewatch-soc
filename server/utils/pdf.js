'use strict';

function pdfEscape(value) {
  return String(value).replace(/[^\x20-\x7E]/g, '?').replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)');
}

function buildPdf(lines) {
  const source = lines.length ? lines : ['No data.'];
  const perPage = 44;
  const chunks = [];
  for (let index = 0; index < source.length; index += perPage) chunks.push(source.slice(index, index + perPage));
  const fontId = 3;
  const objects = new Map();
  objects.set(3, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
  const kids = [];
  chunks.forEach((chunk, pageIndex) => {
    const pageId = 4 + pageIndex * 2;
    const contentId = pageId + 1;
    kids.push(`${pageId} 0 R`);
    const commands = ['BT', '/F1 10 Tf', '48 752 Td', '14 TL'];
    chunk.forEach((line, lineIndex) => {
      commands.push(`(${pdfEscape(line)}) Tj`);
      if (lineIndex !== chunk.length - 1) commands.push('T*');
    });
    commands.push('ET');
    const stream = commands.join('\n');
    objects.set(pageId, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents ${contentId} 0 R /Resources << /Font << /F1 ${fontId} 0 R >> >> >>`);
    objects.set(contentId, `<< /Length ${Buffer.byteLength(stream)} >>\nstream\n${stream}\nendstream`);
  });
  objects.set(1, '<< /Type /Catalog /Pages 2 0 R >>');
  objects.set(2, `<< /Type /Pages /Count ${chunks.length} /Kids [${kids.join(' ')}] >>`);
  const ids = [...objects.keys()].sort((left, right) => left - right);
  let pdf = '%PDF-1.4\n';
  const offsets = {};
  for (const id of ids) {
    offsets[id] = Buffer.byteLength(pdf);
    pdf += `${id} 0 obj\n${objects.get(id)}\nendobj\n`;
  }
  const xref = Buffer.byteLength(pdf);
  const size = Math.max(...ids) + 1;
  pdf += `xref\n0 ${size}\n`;
  pdf += '0000000000 65535 f \n';
  for (let id = 1; id < size; id += 1) pdf += `${String(offsets[id] || 0).padStart(10, '0')} 00000 n \n`;
  pdf += `trailer\n<< /Size ${size} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF`;
  return Buffer.from(pdf, 'utf8');
}

module.exports = { buildPdf };
