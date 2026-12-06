/**
 * Pure-JS minimal spec-compliant PDF 1.4 fixture generator for deterministic offline tests.
 * Supports multi-page documents, custom (x, y) positioning, standard fonts
 * (F1 = Helvetica, F2 = Helvetica-Bold), font sizes, and PDF Info metadata.
 */

function escapePdfString(str) {
    return String(str)
        .replace(/\\/g, '\\\\')
        .replace(/\(/g, '\\(')
        .replace(/\)/g, '\\)');
}

/**
 * Build a minimal valid PDF 1.4 Uint8Array.
 *
 * @param {object} options
 * @param {Array<Array<{x: number, y: number, size?: number, font?: 'F1'|'F2', text: string}>>} options.pages
 * @param {number} [options.width=612]
 * @param {number} [options.height=792]
 * @param {string} [options.title]
 * @param {string} [options.author]
 * @param {string} [options.creationDate]
 * @returns {Uint8Array}
 */
export function buildPdfFixture({
    pages = [[]],
    width = 612,
    height = 792,
    title = null,
    author = null,
    creationDate = null,
} = {}) {
    // Object numbering:
    // 1: Catalog
    // 2: Pages
    // 3: Font F1 (Helvetica)
    // 4: Font F2 (Helvetica-Bold)
    // 5: Info dictionary
    // 6 + 2*i: Page i
    // 7 + 2*i: Content stream for Page i
    const objects = [];

    const pageObjIds = pages.map((_, idx) => 6 + idx * 2);

    objects.push({
        id: 1,
        body: '<< /Type /Catalog /Pages 2 0 R >>',
    });

    objects.push({
        id: 2,
        body: `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pages.length} >>`,
    });

    objects.push({
        id: 3,
        body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    });

    objects.push({
        id: 4,
        body: '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>',
    });

    const infoParts = [];
    if (title) infoParts.push(`/Title (${escapePdfString(title)})`);
    if (author) infoParts.push(`/Author (${escapePdfString(author)})`);
    if (creationDate) infoParts.push(`/CreationDate (${escapePdfString(creationDate)})`);
    objects.push({
        id: 5,
        body: `<< ${infoParts.join(' ')} >>`,
    });

    pages.forEach((items, idx) => {
        const pageId = 6 + idx * 2;
        const contentId = 7 + idx * 2;

        const streamCommands = [];
        for (const item of items) {
            const font = item.font || 'F1';
            const size = item.size || 10;
            const x = Number(item.x || 50).toFixed(2);
            const y = Number(item.y || 700).toFixed(2);
            streamCommands.push(`BT /${font} ${size} Tf 1 0 0 1 ${x} ${y} Tm (${escapePdfString(item.text)}) Tj ET`);
        }
        const streamBody = streamCommands.join('\n');
        const streamBytes = Buffer.byteLength(streamBody, 'latin1');

        objects.push({
            id: pageId,
            body: `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${width} ${height}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentId} 0 R >>`,
        });

        objects.push({
            id: contentId,
            body: `<< /Length ${streamBytes} >>\nstream\n${streamBody}\nendstream`,
        });
    });

    // Assemble PDF with exact byte offsets for xref table
    const chunks = ['%PDF-1.4\n'];
    let byteOffset = Buffer.byteLength(chunks[0], 'latin1');
    const offsets = [0]; // Object 0 is free head

    for (const obj of objects) {
        offsets[obj.id] = byteOffset;
        const str = `${obj.id} 0 obj\n${obj.body}\nendobj\n`;
        chunks.push(str);
        byteOffset += Buffer.byteLength(str, 'latin1');
    }

    const xrefOffset = byteOffset;
    const totalObjects = objects.length + 1;
    const xrefLines = [`xref\n0 ${totalObjects}\n`, '0000000000 65535 f \n'];
    for (let id = 1; id < totalObjects; id += 1) {
        xrefLines.push(`${String(offsets[id]).padStart(10, '0')} 00000 n \n`);
    }
    chunks.push(xrefLines.join(''));

    const trailer = `trailer\n<< /Size ${totalObjects} /Root 1 0 R /Info 5 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
    chunks.push(trailer);

    const buf = Buffer.from(chunks.join(''), 'latin1');
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}
