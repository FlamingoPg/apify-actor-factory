/**
 * Coordinate-aware PDF layout reconstruction, heading clustering,
 * multi-column reading order, running header/footer stripping,
 * hyphenated line-wrap cleanup, and (x, y) tabular grid extraction.
 */

function round2(n) {
    return Math.round((Number(n) || 0) * 100) / 100;
}

function median(values) {
    if (!values || values.length === 0) return 0;
    const sorted = [...values].sort((a, b) => a - b);
    const mid = Math.floor(sorted.length / 2);
    return sorted.length % 2 === 1
        ? sorted[mid]
        : (sorted[mid - 1] + sorted[mid]) / 2;
}

/**
 * Parse PDF Info Date strings like `D:20240512143022+02'00'` or `D:20170612175734Z`
 * into ISO 8601 format.
 */
export function parsePdfDate(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const trimmed = raw.trim();
    if (!trimmed) return null;

    const match = trimmed.match(
        /^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:([Zz])|([+-])(\d{2})'?(\d{2})'?)?/
    );
    if (!match) return trimmed;

    const year = match[1];
    const month = match[2] || '01';
    const day = match[3] || '01';
    const hour = match[4] || '00';
    const minute = match[5] || '00';
    const second = match[6] || '00';
    let tz = 'Z';
    if (match[8]) {
        tz = `${match[8]}${match[9] || '00'}:${match[10] || '00'}`;
    }

    const isoCandidate = `${year}-${month}-${day}T${hour}:${minute}:${second}${tz}`;
    const parsed = new Date(isoCandidate);
    if (!Number.isNaN(parsed.getTime())) {
        return parsed.toISOString();
    }
    return trimmed;
}

/**
 * Convert raw pdfjs-dist `getTextContent()` items into normalized coordinate items.
 */
export function normalizePageTextItems(textContent, pageWidth, pageHeight) {
    const styles = textContent?.styles || {};
    const rawItems = textContent?.items || [];
    const items = [];

    for (const item of rawItems) {
        if (!item || typeof item.str !== 'string') continue;
        // Skip empty / whitespace-only fragments; spacing is reconstructed via x-coordinates
        if (item.str.replace(/\s+/g, '') === '') continue;

        const tr = Array.isArray(item.transform) && item.transform.length >= 6
            ? item.transform
            : [1, 0, 0, 1, 0, 0];
        // Skip vertically rotated (~90 deg) margin stamps (e.g. arXiv vertical sidebar watermarks)
        const isVerticallyRotated = Math.abs(tr[1]) > Math.abs(tr[0]) * 2 && Math.abs(tr[2]) > Math.abs(tr[3]) * 2;
        if (isVerticallyRotated) continue;

        const scaleX = Math.hypot(tr[0], tr[1]);
        const scaleY = Math.hypot(tr[2], tr[3]);
        const fontSize = round2(Math.max(scaleY, scaleX, item.height || 0) || 10);
        const height = round2(item.height > 0 ? item.height : fontSize);
        const rawText = item.str.replace(/\u00a0/g, ' ');
        const trimmed = rawText.trim();
        if (!trimmed) continue;

        // Estimate leading/trailing space width shift if str had leading spaces
        const leadingSpaces = rawText.length - rawText.trimStart().length;
        const estimatedCharWidth = rawText.length > 0 && item.width > 0
            ? item.width / rawText.length
            : fontSize * 0.5;
        const x = round2(tr[4] + leadingSpaces * estimatedCharWidth);
        const y = round2(tr[5]);
        const top = round2(pageHeight - y);
        const width = round2(
            item.width > 0
                ? Math.max(1, item.width - (rawText.length - trimmed.length) * estimatedCharWidth)
                : Math.max(1, trimmed.length * fontSize * 0.5)
        );

        const fontName = item.fontName || '';
        const fontFamily = styles[fontName]?.fontFamily || '';
        const isBold = /(bold|black|heavy|semibold|demi|medi|bx\d+)/i.test(`${fontName} ${fontFamily}`);

        items.push({
            str: trimmed,
            x,
            y,
            top,
            width,
            x1: round2(x + width),
            height,
            fontSize,
            fontName,
            isBold,
        });
    }

    return {
        pageWidth: round2(pageWidth || 612),
        pageHeight: round2(pageHeight || 792),
        items,
    };
}

/**
 * Join sorted items on the same visual line with coordinate-aware spacing.
 */
function joinLineItemsText(lineItems) {
    if (!lineItems || lineItems.length === 0) return '';
    let out = lineItems[0].str;
    for (let i = 1; i < lineItems.length; i += 1) {
        const prev = lineItems[i - 1];
        const curr = lineItems[i];
        const gap = curr.x - prev.x1;
        const minFont = Math.min(prev.fontSize, curr.fontSize);
        const spaceThreshold = Math.max(1.0, minFont * 0.16);
        if (gap > spaceThreshold && !out.endsWith(' ') && !curr.str.startsWith(' ')) {
            out += ' ' + curr.str;
        } else {
            out += curr.str;
        }
    }
    return out.replace(/\s+/g, ' ').trim();
}

/**
 * Group coordinate items into horizontal lines sorted top-to-bottom.
 */
export function groupItemsIntoLines(items) {
    if (!items || items.length === 0) return [];
    const sorted = [...items].sort((a, b) => (a.top - b.top) || (a.x - b.x));
    const rawLines = [];

    for (const item of sorted) {
        let matchedLine = null;
        // Check recent lines (usually the last 1-3) for baseline alignment
        for (let i = rawLines.length - 1; i >= Math.max(0, rawLines.length - 4); i -= 1) {
            const candidate = rawLines[i];
            const tol = Math.max(2.5, Math.min(item.fontSize, candidate.anchorFontSize) * 0.45);
            if (Math.abs(item.top - candidate.anchorTop) <= tol) {
                matchedLine = candidate;
                break;
            }
        }
        if (matchedLine) {
            matchedLine.items.push(item);
            // Update weighted anchor top
            const n = matchedLine.items.length;
            matchedLine.anchorTop = ((matchedLine.anchorTop * (n - 1)) + item.top) / n;
            matchedLine.anchorFontSize = Math.max(matchedLine.anchorFontSize, item.fontSize);
        } else {
            rawLines.push({
                anchorTop: item.top,
                anchorFontSize: item.fontSize,
                items: [item],
            });
        }
    }

    const lines = rawLines.map((group) => {
        group.items.sort((a, b) => a.x - b.x);
        const text = joinLineItemsText(group.items);
        let totalChars = 0;
        let weightedFontSize = 0;
        let boldChars = 0;
        let minX = Infinity;
        let maxX = -Infinity;
        let maxHeight = 0;

        for (const it of group.items) {
            const len = it.str.length;
            totalChars += len;
            weightedFontSize += it.fontSize * len;
            if (it.isBold) boldChars += len;
            if (it.x < minX) minX = it.x;
            if (it.x1 > maxX) maxX = it.x1;
            if (it.height > maxHeight) maxHeight = it.height;
        }

        const fontSize = totalChars > 0 ? round2(weightedFontSize / totalChars) : round2(group.anchorFontSize);
        return {
            top: round2(group.anchorTop),
            y: group.items[0].y,
            x0: round2(minX),
            x1: round2(maxX),
            width: round2(maxX - minX),
            height: round2(maxHeight || fontSize),
            fontSize,
            isBold: totalChars > 0 && (boldChars / totalChars) >= 0.6,
            text,
            items: group.items,
        };
    }).filter((line) => line.text.length > 0);

    lines.sort((a, b) => (a.top - b.top) || (a.x0 - b.x0));
    return lines;
}

/**
 * Normalize a line template for cross-page running header/footer detection.
 */
function normalizeHeaderFooterTemplate(text) {
    return String(text || '')
        .toLowerCase()
        .replace(/\b\d+\b/g, '#')
        .replace(/\s+/g, ' ')
        .trim();
}

function isStandalonePageNumber(normalized) {
    return /^(?:#+|page\s*#(?:\s*(?:of|\/)\s*#)?|[-–—]\s*#\s*[-–—])$/i.test(normalized);
}

/**
 * Strip repeated running headers and footers across multi-page documents.
 */
export function stripRunningHeadersAndFooters(pageModels) {
    const pageCount = pageModels.length;
    if (pageCount < 2) return pageModels;

    const headerCounts = new Map();
    const footerCounts = new Map();

    const perPageCandidates = pageModels.map((page) => {
        const lines = groupItemsIntoLines(page.items);
        const topBandLimit = page.pageHeight * 0.12;
        const bottomBandLimit = page.pageHeight * 0.88;

        const topLines = lines.slice(0, 2).filter((l) => l.top <= topBandLimit && l.text.length <= 120);
        const bottomLines = lines.slice(-2).filter((l) => l.top >= bottomBandLimit && l.text.length <= 120);

        const seenHeaderOnPage = new Set();
        for (const l of topLines) {
            const tpl = normalizeHeaderFooterTemplate(l.text);
            if (tpl && !seenHeaderOnPage.has(tpl)) {
                seenHeaderOnPage.add(tpl);
                headerCounts.set(tpl, (headerCounts.get(tpl) || 0) + 1);
            }
        }

        const seenFooterOnPage = new Set();
        for (const l of bottomLines) {
            const tpl = normalizeHeaderFooterTemplate(l.text);
            if (tpl && !seenFooterOnPage.has(tpl)) {
                seenFooterOnPage.add(tpl);
                footerCounts.set(tpl, (footerCounts.get(tpl) || 0) + 1);
            }
        }

        return { lines, topLines, bottomLines };
    });

    const minRepeat = pageCount === 2 ? 2 : Math.max(2, Math.ceil(pageCount * 0.5));
    const repeatedHeaders = new Set();
    for (const [tpl, count] of headerCounts.entries()) {
        if (count >= minRepeat || (isStandalonePageNumber(tpl) && count >= 2)) {
            repeatedHeaders.add(tpl);
        }
    }
    const repeatedFooters = new Set();
    for (const [tpl, count] of footerCounts.entries()) {
        if (count >= minRepeat || (isStandalonePageNumber(tpl) && count >= 2)) {
            repeatedFooters.add(tpl);
        }
    }

    return pageModels.map((page, idx) => {
        const { topLines, bottomLines } = perPageCandidates[idx];
        const removedItems = new Set();

        for (const l of topLines) {
            const tpl = normalizeHeaderFooterTemplate(l.text);
            if (repeatedHeaders.has(tpl) || isStandalonePageNumber(tpl)) {
                for (const it of l.items) removedItems.add(it);
            }
        }
        for (const l of bottomLines) {
            const tpl = normalizeHeaderFooterTemplate(l.text);
            if (repeatedFooters.has(tpl) || isStandalonePageNumber(tpl)) {
                for (const it of l.items) removedItems.add(it);
            }
        }

        if (removedItems.size === 0) return page;
        return {
            ...page,
            items: page.items.filter((it) => !removedItems.has(it)),
        };
    });
}

/**
 * Compute document-wide body font size and heading size-to-level map (`#`, `##`, `###`).
 */
export function buildTypographyProfile(pageModels) {
    const sizeCharCounts = new Map();
    const allLines = [];

    for (const page of pageModels) {
        const lines = groupItemsIntoLines(page.items);
        for (const line of lines) {
            allLines.push(line);
            const bucket = Math.round(line.fontSize * 2) / 2;
            sizeCharCounts.set(bucket, (sizeCharCounts.get(bucket) || 0) + line.text.length);
        }
    }

    let bodyFontSize = 10;
    let maxChars = -1;
    for (const [size, count] of sizeCharCounts.entries()) {
        if (count > maxChars) {
            maxChars = count;
            bodyFontSize = size;
        }
    }

    // Collect distinct heading font sizes strictly larger than bodyFontSize
    const headingCandidateSizes = new Set();
    for (const line of allLines) {
        const bucket = Math.round(line.fontSize * 2) / 2;
        if (bucket >= bodyFontSize * 1.15 && line.text.length <= 180) {
            headingCandidateSizes.add(bucket);
        }
    }

    // Cluster sizes descending (within 1.0pt merged into same level)
    const sortedSizes = [...headingCandidateSizes].sort((a, b) => b - a);
    const clusters = [];
    for (const size of sortedSizes) {
        const existing = clusters.find((c) => Math.abs(c.anchor - size) <= 1.0);
        if (existing) {
            existing.sizes.push(size);
        } else {
            clusters.push({ anchor: size, sizes: [size] });
        }
    }

    const sizeToHeadingLevel = new Map();
    clusters.forEach((cluster, idx) => {
        const level = Math.min(3, idx + 1);
        for (const size of cluster.sizes) {
            sizeToHeadingLevel.set(size, level);
        }
    });

    return {
        bodyFontSize,
        sizeToHeadingLevel,
    };
}

function classifyHeadingLevel(line, typography, prevLineGap, medianLineGap) {
    const text = line.text.trim();
    if (!text || text.length > 140) return 0;
    if (/^(?:table|figure|fig\.?|source|note)\s+\d+/i.test(text)) return 0;
    if (/^\d+(?:\.\d+)?%?$/.test(text)) return 0; // Pure number
    // Reject sentence-like fragments starting with lowercase or ending with period when > 6 words
    const wordCount = text.split(/\s+/).length;
    if (/^[a-z]/.test(text)) return 0;
    if (wordCount > 14) return 0;
    if (/[.;]$/.test(text) && wordCount > 5) return 0;

    const bucket = Math.round(line.fontSize * 2) / 2;
    const mappedLevel = typography.sizeToHeadingLevel.get(bucket);
    if (mappedLevel) {
        if (wordCount <= 14 && !/[;,]$/.test(text)) {
            return mappedLevel;
        }
    }

    // Numbered bold heading heuristic (e.g. "1 Introduction", "2.1 Scaled Attention")
    if (line.isBold && line.fontSize >= typography.bodyFontSize * 0.96 && text.length <= 100) {
        const numberedMatch = text.match(/^(\d+(?:\.\d+)*)\.?\s+[A-Za-z]/);
        if (numberedMatch && !/[.,;]$/.test(text)) {
            const depth = numberedMatch[1].split('.').length;
            return Math.min(3, Math.max(2, depth + 1));
        }

        // Standalone bold short subheading separated vertically from prior text
        const isVisuallySeparated = prevLineGap === null || prevLineGap >= Math.max(line.fontSize * 1.4, medianLineGap * 1.3);
        if (
            isVisuallySeparated
            && wordCount >= 1
            && wordCount <= 8
            && /[A-Za-z]{2,}/.test(text)
            && !/[.,;:!?]$/.test(text)
        ) {
            return 3;
        }
    }

    return 0;
}

/**
 * Segment a line's text items into horizontal cells whenever gap > column gap threshold.
 */
function segmentLineIntoCells(line) {
    const items = line.items;
    if (!items || items.length === 0) return [];

    const gapThreshold = Math.max(line.fontSize * 1.15, 9.5);
    const cells = [];
    let currentItems = [items[0]];

    for (let i = 1; i < items.length; i += 1) {
        const prev = items[i - 1];
        const curr = items[i];
        const gap = curr.x - prev.x1;
        if (gap > gapThreshold) {
            cells.push(buildCell(currentItems));
            currentItems = [curr];
        } else {
            currentItems.push(curr);
        }
    }
    cells.push(buildCell(currentItems));
    return cells;
}

function buildCell(items) {
    const x0 = round2(items[0].x);
    const x1 = round2(items[items.length - 1].x1);
    const text = joinLineItemsText(items);
    const boldChars = items.reduce((acc, it) => acc + (it.isBold ? it.str.length : 0), 0);
    const totalChars = items.reduce((acc, it) => acc + it.str.length, 0);
    return {
        x0,
        x1,
        cx: round2((x0 + x1) / 2),
        width: round2(x1 - x0),
        text,
        isBold: totalChars > 0 && (boldChars / totalChars) >= 0.6,
    };
}

function escapeGfmCell(value) {
    return String(value ?? '')
        .replace(/\r?\n/g, ' ')
        .replace(/\|/g, '\\|')
        .replace(/\s+/g, ' ')
        .trim();
}

export function renderMarkdownTable(headers, rows) {
    const safeHeaders = headers.map((h, i) => escapeGfmCell(h) || `Column ${i + 1}`);
    const colCount = safeHeaders.length;
    const headerRow = `| ${safeHeaders.join(' | ')} |`;
    const dividerRow = `| ${safeHeaders.map(() => '---').join(' | ')} |`;
    const bodyRows = rows.map((row) => {
        const padded = [];
        for (let c = 0; c < colCount; c += 1) {
            padded.push(escapeGfmCell(row[c] ?? ''));
        }
        return `| ${padded.join(' | ')} |`;
    });
    return [headerRow, dividerRow, ...bodyRows].join('\n');
}

/**
 * Given a contiguous block of candidate table lines, cluster cell x-coordinates
 * into vertical columns and validate whether it forms a genuine tabular grid.
 */
function buildValidatedTable(candidateLines, pageNumber, pageWidth) {
    if (candidateLines.length < 2) return null;

    const multiCellLines = candidateLines.filter((cl) => cl.cells.length >= 2);
    if (multiCellLines.length < 2) return null;

    // Step 1: Build column bands by merging overlapping cell x-intervals across rows,
    // ensuring two cells from the same row are never forced into the same band unless necessary.
    const allCells = [];
    for (let r = 0; r < candidateLines.length; r += 1) {
        for (const cell of candidateLines[r].cells) {
            allCells.push({ ...cell, rowIndex: r });
        }
    }

    // Sort all cells by x0 ascending
    allCells.sort((a, b) => a.x0 - b.x0);

    const bands = [];
    for (const cell of allCells) {
        // Find an existing band whose x-range overlaps this cell (with small tolerance)
        // AND does not already contain a cell from the same row.
        let bestBand = null;
        let bestOverlapScore = -Infinity;

        for (const band of bands) {
            if (band.rowsUsed.has(cell.rowIndex)) continue;
            const overlap = Math.min(band.x1, cell.x1) - Math.max(band.x0, cell.x0);
            const dist = Math.max(0, Math.max(band.x0 - cell.x1, cell.x0 - band.x1));
            // Allow matching if overlapping OR within 6pt AND left/center/right aligns within 12pt
            const edgeAligned = Math.abs(band.anchorX0 - cell.x0) <= 12
                || Math.abs(band.anchorX1 - cell.x1) <= 12
                || Math.abs(band.anchorCx - cell.cx) <= 12;

            if (overlap >= -2 || (dist <= 6 && edgeAligned)) {
                const score = overlap >= 0 ? overlap : -dist;
                if (score > bestOverlapScore) {
                    bestOverlapScore = score;
                    bestBand = band;
                }
            }
        }

        if (bestBand) {
            bestBand.x0 = Math.min(bestBand.x0, cell.x0);
            bestBand.x1 = Math.max(bestBand.x1, cell.x1);
            bestBand.cells.push(cell);
            bestBand.rowsUsed.add(cell.rowIndex);
            // Recompute median anchors
            bestBand.anchorX0 = median(bestBand.cells.map((c) => c.x0));
            bestBand.anchorX1 = median(bestBand.cells.map((c) => c.x1));
            bestBand.anchorCx = median(bestBand.cells.map((c) => c.cx));
        } else {
            bands.push({
                x0: cell.x0,
                x1: cell.x1,
                anchorX0: cell.x0,
                anchorX1: cell.x1,
                anchorCx: cell.cx,
                cells: [cell],
                rowsUsed: new Set([cell.rowIndex]),
            });
        }
    }

    bands.sort((a, b) => a.anchorX0 - b.anchorX0);

    // Filter out ultra-sparse spurious bands (only 1 cell when table has >= 4 rows)
    let activeBands = bands;
    if (candidateLines.length >= 4) {
        const filtered = bands.filter((b) => b.cells.length >= 2);
        if (filtered.length >= 2) {
            activeBands = filtered;
        }
    }

    if (activeBands.length < 2) return null;

    // Assign every cell in every row to the closest active band
    const grid = candidateLines.map((cl) => {
        const rowVals = new Array(activeBands.length).fill('');
        for (const cell of cl.cells) {
            let bestIdx = 0;
            let bestScore = -Infinity;
            for (let b = 0; b < activeBands.length; b += 1) {
                const band = activeBands[b];
                const overlap = Math.min(band.x1, cell.x1) - Math.max(band.x0, cell.x0);
                const centerDist = Math.abs(band.anchorCx - cell.cx);
                const score = overlap >= 0 ? (1000 + overlap - centerDist * 0.1) : -centerDist;
                if (score > bestScore) {
                    bestScore = score;
                    bestIdx = b;
                }
            }
            rowVals[bestIdx] = rowVals[bestIdx]
                ? `${rowVals[bestIdx]} ${cell.text}`.trim()
                : cell.text;
        }
        return rowVals;
    });

    // Drop completely empty columns
    const nonEmptyColIndices = [];
    for (let c = 0; c < activeBands.length; c += 1) {
        if (grid.some((row) => row[c].length > 0)) {
            nonEmptyColIndices.push(c);
        }
    }
    if (nonEmptyColIndices.length < 2) return null;

    const cleanGrid = grid.map((row) => nonEmptyColIndices.map((c) => row[c]));
    const colCount = nonEmptyColIndices.length;

    // Validate alignment density & anti-2-column-prose guard
    const populatedCells = cleanGrid.flat().filter((v) => v.length > 0);
    const fillRatio = populatedCells.length / (cleanGrid.length * colCount);
    if (fillRatio < 0.45) return null;

    if (colCount === 2) {
        const avgCellLen = populatedCells.reduce((s, v) => s + v.length, 0) / populatedCells.length;
        const avgWordsPerCell = populatedCells.reduce((s, v) => s + v.split(/\s+/).length, 0) / populatedCells.length;
        const numericCells = populatedCells.filter((v) => /[\d$%€£¥]/.test(v)).length;
        const numericRatio = numericCells / populatedCells.length;
        // Reject dense 2-column prose paragraphs
        if (cleanGrid.length >= 4 && avgCellLen > 32 && avgWordsPerCell >= 5.5 && numericRatio < 0.35) {
            return null;
        }
        // Reject tiny 2-row non-tabular fragments like author names side by side when rows have huge wide text
        const col0MaxW = activeBands[nonEmptyColIndices[0]].x1 - activeBands[nonEmptyColIndices[0]].x0;
        const col1MaxW = activeBands[nonEmptyColIndices[1]].x1 - activeBands[nonEmptyColIndices[1]].x0;
        if (cleanGrid.length >= 5 && col0MaxW > pageWidth * 0.33 && col1MaxW > pageWidth * 0.33 && numericRatio < 0.25) {
            return null;
        }
    }

    // Check column alignment consistency: at least 2 columns must have multiple rows
    const colsWithMultiRows = nonEmptyColIndices.filter((c) => {
        const count = grid.reduce((acc, row) => acc + (row[c] ? 1 : 0), 0);
        return count >= 2;
    }).length;
    if (colsWithMultiRows < 2) return null;

    // Extract headers (first row) and data rows
    const rawHeaders = cleanGrid[0];
    const headers = rawHeaders.map((h, i) => h.trim() || `Column ${i + 1}`);
    const rows = cleanGrid.slice(1).filter((r) => r.some((v) => v.length > 0));
    if (rows.length === 0) return null;

    // Build structured key-value records using unique header keys
    const headerKeys = [];
    const seenKeys = new Map();
    for (const h of headers) {
        const count = seenKeys.get(h) || 0;
        seenKeys.set(h, count + 1);
        headerKeys.push(count === 0 ? h : `${h}_${count + 1}`);
    }
    const records = rows.map((row) => {
        const obj = {};
        for (let c = 0; c < headerKeys.length; c += 1) {
            obj[headerKeys[c]] = row[c] ?? '';
        }
        return obj;
    });

    const markdown = renderMarkdownTable(headers, rows);

    return {
        page: pageNumber,
        headers,
        rows,
        records,
        markdown,
    };
}

/**
 * Detect aligned tabular regions within an ordered list of lines on a page.
 * Returns a list of blocks: either `{ type: 'table', table }` or `{ type: 'line', line }`.
 */
function detectTablesInLines(lines, pageNumber, pageWidth, extractTables) {
    if (!extractTables || lines.length < 2) {
        return lines.map((line) => ({ type: 'line', line }));
    }

    const lineHeights = lines.map((l) => l.fontSize);
    const medianFont = median(lineHeights) || 10;
    const maxRowGap = Math.max(26, medianFont * 2.8);

    const enriched = lines.map((line) => ({
        line,
        cells: segmentLineIntoCells(line),
    }));

    const blocks = [];
    let i = 0;

    while (i < enriched.length) {
        if (enriched[i].cells.length < 2) {
            blocks.push({ type: 'line', line: enriched[i].line });
            i += 1;
            continue;
        }

        // Grow a contiguous candidate table run
        const run = [enriched[i]];
        let j = i + 1;
        while (j < enriched.length) {
            const prevLine = run[run.length - 1].line;
            const curr = enriched[j];
            const vGap = curr.line.top - prevLine.top;
            if (vGap > maxRowGap) break;

            if (curr.cells.length >= 2) {
                run.push(curr);
                j += 1;
            } else if (
                // Bridge at most 1 single-cell line if next line is multi-cell and gap is tight
                j + 1 < enriched.length
                && enriched[j + 1].cells.length >= 2
                && (enriched[j + 1].line.top - curr.line.top) <= maxRowGap
                && curr.line.width < pageWidth * 0.65
            ) {
                run.push(curr);
                j += 1;
            } else {
                break;
            }
        }

        const table = buildValidatedTable(run, pageNumber, pageWidth);
        if (table) {
            blocks.push({ type: 'table', table });
            i = j;
        } else {
            blocks.push({ type: 'line', line: enriched[i].line });
            i += 1;
        }
    }

    return blocks;
}

/**
 * Detect whether a page contains a clear 2-column prose layout and split into
 * ordered vertical regions (full-width bands + 2-column prose bands where left
 * column is read completely before right column).
 */
function splitPageIntoReadingOrderRegions(items, pageWidth) {
    if (!items || items.length < 8) {
        return [{ items, isColumnRegion: false }];
    }

    const minGutterX = pageWidth * 0.38;
    const maxGutterX = pageWidth * 0.62;
    const step = 4;

    // Find best candidate vertical gutter with fewest crossing items
    let bestGutterX = null;
    let bestScore = -Infinity;

    for (let gx = minGutterX; gx <= maxGutterX; gx += step) {
        let leftCount = 0;
        let rightCount = 0;
        let crossCount = 0;
        for (const it of items) {
            if (it.x1 <= gx - 3) leftCount += 1;
            else if (it.x >= gx + 3) rightCount += 1;
            else crossCount += 1;
        }
        if (leftCount >= 4 && rightCount >= 4) {
            const balance = Math.min(leftCount, rightCount) / Math.max(leftCount, rightCount);
            const score = (leftCount + rightCount) * balance - crossCount * 3;
            if (score > bestScore) {
                bestScore = score;
                bestGutterX = gx;
            }
        }
    }

    if (bestGutterX === null) {
        return [{ items, isColumnRegion: false }];
    }

    // Group items into full-page lines first to classify full-width vs split lines
    const fullLines = groupItemsIntoLines(items);
    const regions = [];
    let currentSplitItems = [];

    const flushSplitBand = () => {
        if (currentSplitItems.length === 0) return;
        const leftItems = currentSplitItems.filter((it) => it.x1 <= bestGutterX + 2);
        const rightItems = currentSplitItems.filter((it) => it.x >= bestGutterX - 2 && !leftItems.includes(it));

        const leftLines = groupItemsIntoLines(leftItems);
        const rightLines = groupItemsIntoLines(rightItems);

        // Check prose-column criteria: both sides must have >= 4 lines and substantial prose width/words
        const leftMedW = median(leftLines.map((l) => l.width));
        const rightMedW = median(rightLines.map((l) => l.width));
        const leftAvgWords = leftLines.length
            ? leftLines.reduce((s, l) => s + l.text.split(/\s+/).length, 0) / leftLines.length
            : 0;
        const rightAvgWords = rightLines.length
            ? rightLines.reduce((s, l) => s + l.text.split(/\s+/).length, 0) / rightLines.length
            : 0;

        const isTwoColProse = leftLines.length >= 4
            && rightLines.length >= 4
            && leftMedW >= pageWidth * 0.24
            && rightMedW >= pageWidth * 0.24
            && leftAvgWords >= 4
            && rightAvgWords >= 4;

        if (isTwoColProse) {
            regions.push({ items: leftItems, isColumnRegion: true });
            regions.push({ items: rightItems, isColumnRegion: true });
        } else {
            regions.push({ items: currentSplitItems, isColumnRegion: false });
        }
        currentSplitItems = [];
    };

    for (const line of fullLines) {
        // Does any single item on this line cross the gutter?
        const hasCrossingItem = line.items.some((it) => it.x < bestGutterX - 4 && it.x1 > bestGutterX + 4);
        // Or is the line a continuous sentence spanning across the gutter (no big gap at gutter)?
        const leftPart = line.items.filter((it) => it.x1 <= bestGutterX + 3);
        const rightPart = line.items.filter((it) => it.x >= bestGutterX - 3);
        const gutterGap = (leftPart.length > 0 && rightPart.length > 0)
            ? (rightPart[0].x - leftPart[leftPart.length - 1].x1)
            : Infinity;
        const bridgesGutter = hasCrossingItem || (leftPart.length > 0 && rightPart.length > 0 && gutterGap < Math.max(10, line.fontSize * 1.1));

        if (bridgesGutter) {
            flushSplitBand();
            regions.push({ items: line.items, isColumnRegion: false });
        } else {
            currentSplitItems.push(...line.items);
        }
    }
    flushSplitBand();

    // Merge consecutive non-column regions so tables & paragraphs across full-width lines stay together
    const merged = [];
    for (const reg of regions) {
        if (!reg.isColumnRegion && merged.length > 0 && !merged[merged.length - 1].isColumnRegion) {
            merged[merged.length - 1].items.push(...reg.items);
        } else {
            merged.push({ ...reg, items: [...reg.items] });
        }
    }

    return merged;
}

/**
 * Join wrapped prose lines cleanly, removing soft hyphenation at line breaks.
 */
export function joinWrappedLines(linesText) {
    if (!linesText || linesText.length === 0) return '';
    let result = linesText[0].trim();
    for (let i = 1; i < linesText.length; i += 1) {
        const next = linesText[i].trim();
        if (!next) continue;
        // Soft hyphenation wrap: word-part ending with hyphen + lowercase continuation
        if (/([A-Za-z]{2,})[-\u2010\u2011]$/.test(result) && /^[a-z]/.test(next)) {
            result = result.replace(/[-\u2010\u2011]$/, '') + next;
        } else {
            result = `${result} ${next}`;
        }
    }
    return result.replace(/\s+/g, ' ').trim();
}

function parseListPrefix(text) {
    const bulletMatch = text.match(/^(?:[•●▪◦‣–—*]|\-(?=\s))\s+(.*)$/);
    if (bulletMatch) {
        return { kind: 'ul', marker: '-', content: bulletMatch[1].trim() };
    }
    const orderedMatch = text.match(/^(\d{1,3})[.)]\s+(.*)$/);
    if (orderedMatch) {
        return { kind: 'ol', marker: `${orderedMatch[1]}.`, content: orderedMatch[2].trim() };
    }
    return null;
}

/**
 * Convert a single region's lines + detected tables into Markdown & plain text blocks.
 */
function renderRegionBlocks(blocks, typography) {
    const lineObjs = blocks.filter((b) => b.type === 'line').map((b) => b.line);
    const verticalGaps = [];
    for (let i = 1; i < lineObjs.length; i += 1) {
        const gap = lineObjs[i].top - lineObjs[i - 1].top;
        if (gap > 0 && gap < 60) verticalGaps.push(gap);
    }
    const medianLineGap = median(verticalGaps) || (typography.bodyFontSize * 1.25);

    const mdBlocks = [];
    const plainBlocks = [];
    const tables = [];

    let paraLines = [];
    let currentList = null; // { marker, lines: [] }
    let prevLine = null;

    const flushParagraph = () => {
        if (paraLines.length === 0) return;
        const text = joinWrappedLines(paraLines);
        if (text) {
            mdBlocks.push(text);
            plainBlocks.push(text);
        }
        paraLines = [];
    };

    const flushList = () => {
        if (!currentList) return;
        const text = joinWrappedLines(currentList.lines);
        if (text) {
            mdBlocks.push(`${currentList.marker} ${text}`);
            plainBlocks.push(`${currentList.marker} ${text}`);
        }
        currentList = null;
    };

    let idx = 0;
    while (idx < blocks.length) {
        const block = blocks[idx];

        if (block.type === 'table') {
            flushParagraph();
            flushList();
            tables.push(block.table);
            mdBlocks.push(block.table.markdown);
            const plainTable = [
                block.table.headers.join('\t'),
                ...block.table.rows.map((r) => r.join('\t')),
            ].join('\n');
            plainBlocks.push(plainTable);
            prevLine = null;
            idx += 1;
            continue;
        }

        const line = block.line;
        const vGap = prevLine ? (line.top - prevLine.top) : null;
        const headingLevel = classifyHeadingLevel(line, typography, vGap, medianLineGap);

        if (headingLevel > 0) {
            flushParagraph();
            flushList();

            // Merge consecutive wrapped heading lines of the same level
            const headingParts = [line.text];
            let nextIdx = idx + 1;
            while (nextIdx < blocks.length && blocks[nextIdx].type === 'line') {
                const nextLine = blocks[nextIdx].line;
                const nextGap = nextLine.top - blocks[nextIdx - 1].line.top;
                const nextLevel = classifyHeadingLevel(nextLine, typography, 0, medianLineGap);
                if (
                    nextLevel === headingLevel
                    && Math.abs(nextLine.fontSize - line.fontSize) <= 0.8
                    && nextGap <= line.fontSize * 1.6
                    && headingParts.join(' ').length < 140
                ) {
                    headingParts.push(nextLine.text);
                    nextIdx += 1;
                } else {
                    break;
                }
            }

            const headingText = joinWrappedLines(headingParts);
            const hashes = '#'.repeat(headingLevel);
            mdBlocks.push(`${hashes} ${headingText}`);
            plainBlocks.push(headingText);
            prevLine = blocks[nextIdx - 1].line;
            idx = nextIdx;
            continue;
        }

        const listMatch = parseListPrefix(line.text);
        if (listMatch) {
            flushParagraph();
            flushList();
            currentList = { marker: listMatch.marker, lines: [listMatch.content] };
            prevLine = line;
            idx += 1;
            continue;
        }

        // Check if this line continues an active list item
        if (currentList) {
            const isCloseVertically = vGap !== null && vGap <= Math.max(medianLineGap * 1.45, line.fontSize * 1.6);
            if (isCloseVertically) {
                currentList.lines.push(line.text);
                prevLine = line;
                idx += 1;
                continue;
            }
            flushList();
        }

        // Decide whether to start a new paragraph
        const startsNewParagraph = prevLine !== null && (
            (vGap !== null && vGap > Math.max(medianLineGap * 1.45, line.fontSize * 1.65))
            || (
                /[.?!:]$/.test(prevLine.text)
                && (line.x0 - prevLine.x0) > line.fontSize * 1.1
            )
        );

        if (startsNewParagraph) {
            flushParagraph();
        }

        paraLines.push(line.text);
        prevLine = line;
        idx += 1;
    }

    flushParagraph();
    flushList();

    return {
        markdown: mdBlocks.join('\n\n'),
        plainText: plainBlocks.join('\n\n'),
        tables,
    };
}

/**
 * Reconstruct clean Markdown, plain text, per-page breakdown, and structured tables
 * from normalized page text models.
 */
export function reconstructDocumentLayout(rawPageModels, { extractTables = true } = {}) {
    const cleanedPages = stripRunningHeadersAndFooters(rawPageModels);
    const typography = buildTypographyProfile(cleanedPages);

    const allTables = [];
    const pageOutputs = [];

    for (let i = 0; i < cleanedPages.length; i += 1) {
        const page = cleanedPages[i];
        const pageNumber = page.pageNumber || (i + 1);
        const regions = splitPageIntoReadingOrderRegions(page.items, page.pageWidth);

        const regionMarkdowns = [];
        const regionPlainTexts = [];
        const pageTables = [];

        for (const region of regions) {
            const lines = groupItemsIntoLines(region.items);
            const blocks = detectTablesInLines(lines, pageNumber, page.pageWidth, extractTables);
            const rendered = renderRegionBlocks(blocks, typography);
            if (rendered.markdown) regionMarkdowns.push(rendered.markdown);
            if (rendered.plainText) regionPlainTexts.push(rendered.plainText);
            for (const tbl of rendered.tables) {
                pageTables.push(tbl);
                allTables.push(tbl);
            }
        }

        const pageMarkdown = regionMarkdowns.join('\n\n').trim();
        const pagePlainText = regionPlainTexts.join('\n\n').trim();
        const wordCount = pagePlainText ? pagePlainText.split(/\s+/).filter(Boolean).length : 0;
        const estimatedTokens = Math.ceil(pageMarkdown.length / 4);

        pageOutputs.push({
            pageNumber,
            markdown: pageMarkdown,
            plainText: pagePlainText,
            tables: pageTables,
            wordCount,
            estimatedTokens,
        });
    }

    const fullMarkdown = pageOutputs
        .map((p) => p.markdown)
        .filter(Boolean)
        .join('\n\n')
        .trim();

    const fullPlainText = pageOutputs
        .map((p) => p.plainText)
        .filter(Boolean)
        .join('\n\n')
        .trim();

    // Infer title from first H1/H2 heading on page 1 (fallback to first H1 anywhere)
    const page1Md = pageOutputs[0]?.markdown || '';
    const page1H1 = page1Md.match(/^#\s+(.+)$/m);
    const page1H2 = page1Md.match(/^##\s+(.+)$/m);
    const anyH1 = fullMarkdown.match(/^#\s+(.+)$/m);
    const inferredTitle = (page1H1?.[1] || page1H2?.[1] || anyH1?.[1] || null)?.trim() || null;

    return {
        markdown: fullMarkdown,
        plainText: fullPlainText,
        tables: allTables,
        pages: pageOutputs,
        inferredTitle,
        typography: {
            bodyFontSize: typography.bodyFontSize,
        },
    };
}
