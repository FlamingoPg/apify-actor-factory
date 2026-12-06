/**
 * Overlap-aware RAG chunker with accurate pageStart / pageEnd tracking
 * and boundary-preserving splitting (paragraphs, tables, sentences, words).
 */

export function estimateTokens(text) {
    if (!text) return 0;
    return Math.ceil(text.length / 4);
}

/**
 * Split an oversized text segment into pieces <= maxChars, preferring sentence or word boundaries.
 */
function splitOversizedSegment(text, maxChars) {
    const pieces = [];
    let remaining = text.trim();

    while (remaining.length > maxChars) {
        let splitAt = -1;
        const windowStr = remaining.slice(0, maxChars + 1);

        // 1. Prefer newline boundary in the second half of the window
        const lastNewline = windowStr.lastIndexOf('\n');
        if (lastNewline >= Math.floor(maxChars * 0.45)) {
            splitAt = lastNewline;
        }

        // 2. Prefer sentence boundary (. ! ?) followed by space
        if (splitAt === -1) {
            const sentenceMatches = [...windowStr.matchAll(/[.!?]\s+/g)];
            if (sentenceMatches.length > 0) {
                const lastMatch = sentenceMatches[sentenceMatches.length - 1];
                if (lastMatch.index >= Math.floor(maxChars * 0.4)) {
                    splitAt = lastMatch.index + 1;
                }
            }
        }

        // 3. Prefer whitespace word boundary
        if (splitAt === -1) {
            const lastSpace = windowStr.lastIndexOf(' ');
            if (lastSpace >= Math.floor(maxChars * 0.35)) {
                splitAt = lastSpace;
            }
        }

        // 4. Hard character cut as fallback
        if (splitAt === -1) {
            splitAt = maxChars;
        }

        const chunk = remaining.slice(0, splitAt).trim();
        if (chunk) pieces.push(chunk);
        remaining = remaining.slice(splitAt).trim();
    }

    if (remaining) pieces.push(remaining);
    return pieces;
}

/**
 * Extract trailing overlap text (~overlapChars) from a chunk, preferring word/sentence start.
 */
function extractOverlapTail(text, overlapChars) {
    if (!overlapChars || overlapChars <= 0 || !text) return '';
    if (text.length <= overlapChars) return text;

    const rawTail = text.slice(-overlapChars);
    // Avoid starting overlap mid-word unless no space exists in first half of tail
    const firstSpace = rawTail.indexOf(' ');
    if (firstSpace > 0 && firstSpace < Math.floor(rawTail.length * 0.4)) {
        return rawTail.slice(firstSpace + 1).trim();
    }
    return rawTail.trim();
}

/**
 * Build overlap-aware RAG chunks from per-page Markdown outputs.
 *
 * Each chunk: `{ chunkIndex, pageStart, pageEnd, text, estimatedTokens }`
 */
export function buildRagChunks(
    pageOutputs,
    { chunkSizeChars = 1500, chunkOverlapChars = 150 } = {}
) {
    const safeChunkSize = Math.max(100, Math.floor(Number(chunkSizeChars) || 1500));
    const safeOverlap = Math.max(
        0,
        Math.min(Math.floor(Number(chunkOverlapChars) || 0), Math.floor(safeChunkSize * 0.5))
    );

    // Flatten pages into atomic paragraph/table units with exact pageNumber attribution
    const units = [];
    for (const page of pageOutputs || []) {
        const md = (page.markdown || '').trim();
        if (!md) continue;
        const pageNumber = page.pageNumber || 1;
        const blocks = md.split(/\n{2,}/).map((b) => b.trim()).filter(Boolean);
        for (const block of blocks) {
            if (block.length <= safeChunkSize) {
                units.push({ pageNumber, text: block });
            } else {
                const subPieces = splitOversizedSegment(block, safeChunkSize);
                for (const piece of subPieces) {
                    units.push({ pageNumber, text: piece });
                }
            }
        }
    }

    if (units.length === 0) return [];

    const chunks = [];
    let currentParts = []; // [{ pageNumber, text }]
    let currentLen = 0;

    const emitCurrentChunk = () => {
        if (currentParts.length === 0) return null;
        const text = currentParts.map((p) => p.text).join('\n\n').trim();
        if (!text) return null;
        const pageStart = currentParts[0].pageNumber;
        const pageEnd = currentParts[currentParts.length - 1].pageNumber;
        const chunk = {
            chunkIndex: chunks.length,
            pageStart,
            pageEnd,
            text,
            estimatedTokens: estimateTokens(text),
        };
        chunks.push(chunk);
        return chunk;
    };

    for (const unit of units) {
        const sepLen = currentParts.length > 0 ? 2 : 0;
        if (currentParts.length > 0 && (currentLen + sepLen + unit.text.length) > safeChunkSize) {
            const emitted = emitCurrentChunk();
            const lastPageNum = currentParts[currentParts.length - 1].pageNumber;

            // Carry overlap from emitted chunk if room permits alongside the incoming unit
            currentParts = [];
            currentLen = 0;
            if (emitted && safeOverlap > 0) {
                const tail = extractOverlapTail(emitted.text, safeOverlap);
                if (tail && (tail.length + 2 + unit.text.length) <= safeChunkSize) {
                    currentParts.push({ pageNumber: lastPageNum, text: tail });
                    currentLen = tail.length;
                }
            }
        }

        const nextSep = currentParts.length > 0 ? 2 : 0;
        currentParts.push(unit);
        currentLen += nextSep + unit.text.length;
    }

    emitCurrentChunk();
    return chunks;
}
