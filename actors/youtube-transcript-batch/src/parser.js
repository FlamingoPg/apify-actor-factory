/**
 * Pure parsers & formatters for YouTube transcripts:
 *   - Timedtext JSON3 (`fmt=json3`) and XML (`<text>` + `<p>/<s>` format 3)
 *   - HTML entity decoding (including YouTube's double-encoded entities)
 *   - Description timestamp chapter parsing & transcript-to-chapter alignment
 *   - Clean paragraph joining, SRT formatting, word/token estimation, and
 *     YAML-frontmatter RAG/LLM/n8n-ready Markdown generation.
 */

const NAMED_HTML_ENTITIES = {
    amp: '&',
    lt: '<',
    gt: '>',
    quot: '"',
    apos: "'",
    nbsp: ' ',
    ndash: '\u2013',
    mdash: '\u2014',
    lsquo: '\u2018',
    rsquo: '\u2019',
    ldquo: '\u201C',
    rdquo: '\u201D',
    hellip: '\u2026',
    copy: '\u00A9',
    reg: '\u00AE',
};

function round3(value) {
    return Math.round((Number(value) || 0) * 1000) / 1000;
}

function decodeHtmlEntitiesOnce(input) {
    return input.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (match, body) => {
        if (body.startsWith('#x') || body.startsWith('#X')) {
            const codePoint = Number.parseInt(body.slice(2), 16);
            if (Number.isFinite(codePoint) && codePoint > 0 && codePoint <= 0x10FFFF) {
                try {
                    return String.fromCodePoint(codePoint);
                } catch {
                    return match;
                }
            }
            return match;
        }
        if (body.startsWith('#')) {
            const codePoint = Number.parseInt(body.slice(1), 10);
            if (Number.isFinite(codePoint) && codePoint > 0 && codePoint <= 0x10FFFF) {
                try {
                    return String.fromCodePoint(codePoint);
                } catch {
                    return match;
                }
            }
            return match;
        }
        const named = NAMED_HTML_ENTITIES[body.toLowerCase()];
        return named !== undefined ? named : match;
    });
}

/**
 * Decodes HTML/XML entities. Runs up to 2 passes to cleanly fix YouTube's
 * double-encoded timedtext entities such as `&amp;#39;` -> `'` and `&amp;quot;` -> `"`.
 */
export function decodeHtmlEntities(input) {
    if (typeof input !== 'string' || !input) return '';
    const first = decodeHtmlEntitiesOnce(input);
    if (first === input || !first.includes('&')) return first;
    // Second pass only decodes newly exposed entity sequences from &amp;...
    return decodeHtmlEntitiesOnce(first);
}

export function normalizeSegmentText(raw) {
    if (typeof raw !== 'string') return '';
    return decodeHtmlEntities(raw)
        .replace(/\u200B|\uFEFF/g, '')
        .replace(/[\r\n\t]+/g, ' ')
        .replace(/\s{2,}/g, ' ')
        .trim();
}

function fillMissingDurations(segments) {
    for (let i = 0; i < segments.length; i += 1) {
        if (!Number.isFinite(segments[i].duration) || segments[i].duration <= 0) {
            const next = segments[i + 1];
            if (next && next.start > segments[i].start) {
                segments[i].duration = round3(Math.min(next.start - segments[i].start, 6));
            } else {
                segments[i].duration = 2;
            }
        }
    }
    return segments;
}

/**
 * Parses YouTube `fmt=json3` timedtext JSON into `{ start, duration, text }[]`.
 */
export function parseTimedtextJson3(rawInput) {
    const payload = typeof rawInput === 'string' ? JSON.parse(rawInput) : rawInput;
    const events = Array.isArray(payload?.events) ? payload.events : [];
    const segments = [];

    for (const ev of events) {
        if (!Array.isArray(ev?.segs) || ev.segs.length === 0) continue;
        const rawText = ev.segs.map((s) => (typeof s?.utf8 === 'string' ? s.utf8 : '')).join('');
        const text = normalizeSegmentText(rawText);
        if (!text) continue;

        const start = round3((Number(ev.tStartMs) || 0) / 1000);
        const duration = ev.dDurationMs !== undefined ? round3((Number(ev.dDurationMs) || 0) / 1000) : 0;
        segments.push({ start, duration, text });
    }

    return fillMissingDurations(segments);
}

function parseXmlAttributes(attrString) {
    const attrs = {};
    const re = /([a-zA-Z_][a-zA-Z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
    let m;
    while ((m = re.exec(attrString)) !== null) {
        attrs[m[1]] = m[2] !== undefined ? m[2] : m[3];
    }
    return attrs;
}

/**
 * Parses YouTube timedtext XML in both:
 *   1. Legacy `<transcript><text start="1.36" dur="1.68">...</text></transcript>`
 *   2. Format 3 `<timedtext format="3"><body><p t="1360" d="1680"><s>...</s></p></body></timedtext>`
 */
export function parseTimedtextXml(xmlText) {
    if (typeof xmlText !== 'string' || !xmlText.trim()) return [];
    const segments = [];

    // Format 3: <p t="..." d="...">...</p> (with optional nested <s>...</s> spans)
    if (/<p\b[^>]*\bt=/.test(xmlText)) {
        const pRe = /<p\b([^>]*)>([\s\S]*?)<\/p>/gi;
        let match;
        while ((match = pRe.exec(xmlText)) !== null) {
            const attrs = parseXmlAttributes(match[1]);
            const inner = match[2];
            const rawText = inner.replace(/<[^>]+>/g, '');

            const text = normalizeSegmentText(rawText);
            if (!text) continue;

            const startMs = Number(attrs.t);
            const durMs = attrs.d !== undefined ? Number(attrs.d) : 0;
            segments.push({
                start: round3((Number.isFinite(startMs) ? startMs : 0) / 1000),
                duration: round3((Number.isFinite(durMs) ? durMs : 0) / 1000),
                text,
            });
        }
        if (segments.length > 0) {
            return fillMissingDurations(segments);
        }
    }

    // Legacy XML: <text start="..." dur="...">...</text>
    const textRe = /<text\b([^>]*)>([\s\S]*?)<\/text>/gi;
    let match;
    while ((match = textRe.exec(xmlText)) !== null) {
        const attrs = parseXmlAttributes(match[1]);
        const rawText = match[2].replace(/<[^>]+>/g, '');
        const text = normalizeSegmentText(rawText);
        if (!text) continue;

        const start = Number(attrs.start);
        const dur = attrs.dur !== undefined ? Number(attrs.dur) : 0;
        segments.push({
            start: round3(Number.isFinite(start) ? start : 0),
            duration: round3(Number.isFinite(dur) ? dur : 0),
            text,
        });
    }

    return fillMissingDurations(segments);
}

/**
 * Auto-detects JSON3 vs XML timedtext response and returns normalized segments.
 */
export function parseTimedtext(rawText) {
    if (typeof rawText !== 'string') return [];
    const trimmed = rawText.trim();
    if (!trimmed) return [];
    if (trimmed.startsWith('{')) {
        return parseTimedtextJson3(trimmed);
    }
    if (trimmed.startsWith('<')) {
        return parseTimedtextXml(trimmed);
    }
    return [];
}

/**
 * Parses `MM:SS` or `HH:MM:SS` timestamp strings into integer seconds.
 */
export function parseTimestampToSeconds(ts) {
    if (typeof ts !== 'string') return null;
    const parts = ts.trim().split(':').map((p) => Number(p));
    if (parts.some((n) => !Number.isInteger(n) || n < 0)) return null;

    if (parts.length === 2) {
        const [mins, secs] = parts;
        if (secs >= 60) return null;
        return mins * 60 + secs;
    }
    if (parts.length === 3) {
        const [hours, mins, secs] = parts;
        if (mins >= 60 || secs >= 60) return null;
        return hours * 3600 + mins * 60 + secs;
    }
    return null;
}

/**
 * Formats seconds as `M:SS` or `H:MM:SS` for human-readable chapter headings.
 */
export function formatSecondsAsTimestamp(totalSeconds) {
    const sec = Math.max(0, Math.floor(Number(totalSeconds) || 0));
    const hours = Math.floor(sec / 3600);
    const minutes = Math.floor((sec % 3600) / 60);
    const seconds = sec % 60;
    const pad2 = (n) => String(n).padStart(2, '0');
    if (hours > 0) {
        return `${hours}:${pad2(minutes)}:${pad2(seconds)}`;
    }
    return `${minutes}:${pad2(seconds)}`;
}

function cleanChapterTitle(rawTitle) {
    return rawTitle
        .replace(/^(?:\d{1,2}:\d{2}(?::\d{2})?\s*(?:[-–—:|]\s*)?)/, '')
        .replace(/^[\s\-–—:|•·>)\]]+/, '')
        .replace(/[\s\-–—:|•·(\[]+$/, '')
        .replace(/\s{2,}/g, ' ')
        .trim();
}

/**
 * Extracts timestamped video chapters from a YouTube video description.
 * Supports patterns like:
 *   - `0:00 Intro`
 *   - `02:15 - Architecture Overview`
 *   - `[1:05:30] Final Q&A`
 *   - `(00:45) Setup & Install`
 *   - `Architecture Overview - 02:15`
 */
export function parseChaptersFromDescription(description, durationSeconds = null) {
    if (typeof description !== 'string' || !description.trim()) return [];

    const maxSeconds = Number.isFinite(Number(durationSeconds)) && Number(durationSeconds) > 0
        ? Number(durationSeconds)
        : null;

    const leadingRe = /^(?:[-•*>]|\d+[.)])?\s*[\[(]?(\d{1,2}:\d{2}(?::\d{2})?)[\])]?\s*(?:[-–—:|]\s*)?(.+)$/;
    const trailingRe = /^(.+?)\s*(?:[-–—:|]\s*)?[\[(]?(\d{1,2}:\d{2}(?::\d{2})?)[\])]?\s*$/;

    const candidates = [];
    const lines = description.split(/\r?\n/);

    for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || line.length > 240) continue;

        let tsStr = null;
        let titleRaw = null;

        const leadMatch = line.match(leadingRe);
        if (leadMatch) {
            tsStr = leadMatch[1];
            titleRaw = leadMatch[2];
        } else {
            const trailMatch = line.match(trailingRe);
            if (trailMatch && !/^https?:\/\//i.test(trailMatch[1])) {
                titleRaw = trailMatch[1];
                tsStr = trailMatch[2];
            }
        }

        if (!tsStr || !titleRaw) continue;

        const startSeconds = parseTimestampToSeconds(tsStr);
        if (startSeconds === null) continue;
        if (maxSeconds !== null && startSeconds >= maxSeconds) continue;

        const title = cleanChapterTitle(titleRaw);
        if (!title || /^https?:\/\//i.test(title)) continue;

        candidates.push({ startSeconds, title });
    }

    if (candidates.length < 2) return [];

    // Keep strictly ascending chapters (deduplicating identical timestamps)
    const chapters = [];
    let lastStart = -1;
    for (const item of candidates) {
        if (item.startSeconds > lastStart) {
            chapters.push({ title: item.title, startSeconds: item.startSeconds });
            lastStart = item.startSeconds;
        }
    }

    return chapters.length >= 2 ? chapters : [];
}

/**
 * Joins caption segments into clean, readable paragraph-formatted text.
 * Starts a new paragraph after noticeable pauses or every ~6 sentences.
 */
export function joinSegmentsToText(segments) {
    if (!Array.isArray(segments) || segments.length === 0) return '';

    const paragraphs = [];
    let currentParts = [];
    let sentenceBreaks = 0;

    for (let i = 0; i < segments.length; i += 1) {
        const seg = segments[i];
        const text = typeof seg?.text === 'string' ? seg.text.trim() : '';
        if (!text) continue;

        if (currentParts.length > 0 && i > 0) {
            const prev = segments[i - 1];
            const prevEnd = (Number(prev.start) || 0) + (Number(prev.duration) || 0);
            const gap = (Number(seg.start) || 0) - prevEnd;

            const prevEndsSentence = /[.!?。！？]$/.test(currentParts[currentParts.length - 1]);
            if (gap >= 2.5 || (prevEndsSentence && sentenceBreaks >= 5)) {
                paragraphs.push(currentParts.join(' ').replace(/\s{2,}/g, ' ').trim());
                currentParts = [];
                sentenceBreaks = 0;
            }
        }

        currentParts.push(text);
        if (/[.!?。！？]$/.test(text)) {
            sentenceBreaks += 1;
        }
    }

    if (currentParts.length > 0) {
        paragraphs.push(currentParts.join(' ').replace(/\s{2,}/g, ' ').trim());
    }

    return paragraphs.filter(Boolean).join('\n\n');
}

/**
 * Aligns timestamped transcript segments under each chapter heading.
 * Returns `Array<{ title, startSeconds, text }>`.
 */
export function alignTranscriptToChapters(segments, rawChapters) {
    if (!Array.isArray(rawChapters) || rawChapters.length === 0) {
        return [];
    }

    const sortedChapters = [...rawChapters]
        .filter((c) => c && typeof c.title === 'string' && Number.isFinite(Number(c.startSeconds)))
        .sort((a, b) => a.startSeconds - b.startSeconds);

    if (sortedChapters.length === 0) return [];

    const orderedSegments = Array.isArray(segments) ? segments : [];

    // Preserve any opening transcript spoken before the first chapter timestamp
    if (
        sortedChapters[0].startSeconds > 0 &&
        orderedSegments.some((s) => Number(s.start) < sortedChapters[0].startSeconds)
    ) {
        sortedChapters.unshift({ title: 'Intro', startSeconds: 0 });
    }

    const buckets = sortedChapters.map(() => []);

    for (const seg of orderedSegments) {
        const start = Number(seg.start) || 0;
        let chapterIdx = 0;
        for (let i = 0; i < sortedChapters.length; i += 1) {
            if (start >= sortedChapters[i].startSeconds) {
                chapterIdx = i;
            } else {
                break;
            }
        }
        buckets[chapterIdx].push(seg);
    }

    return sortedChapters.map((chapter, idx) => ({
        title: chapter.title,
        startSeconds: chapter.startSeconds,
        text: joinSegmentsToText(buckets[idx]),
    }));
}

/**
 * Formats seconds into SubRip SRT timestamp `HH:MM:SS,mmm`.
 */
export function formatSrtTimestamp(seconds) {
    const safeMs = Math.max(0, Math.round((Number(seconds) || 0) * 1000));
    const hours = Math.floor(safeMs / 3600000);
    const minutes = Math.floor((safeMs % 3600000) / 60000);
    const secs = Math.floor((safeMs % 60000) / 1000);
    const ms = safeMs % 1000;
    const pad2 = (n) => String(n).padStart(2, '0');
    const pad3 = (n) => String(n).padStart(3, '0');
    return `${pad2(hours)}:${pad2(minutes)}:${pad2(secs)},${pad3(ms)}`;
}

/**
 * Formats timestamped segments as a valid SubRip (`.srt`) subtitle string.
 */
export function formatSrt(segments) {
    if (!Array.isArray(segments) || segments.length === 0) return '';
    const blocks = [];

    for (let i = 0; i < segments.length; i += 1) {
        const seg = segments[i];
        const text = typeof seg?.text === 'string' ? seg.text.trim() : '';
        if (!text) continue;

        const start = Math.max(0, Number(seg.start) || 0);
        const rawDur = Number(seg.duration);
        const duration = Number.isFinite(rawDur) && rawDur > 0 ? rawDur : 2;
        const end = start + Math.max(duration, 0.1);

        blocks.push(`${blocks.length + 1}\n${formatSrtTimestamp(start)} --> ${formatSrtTimestamp(end)}\n${text}`);
    }

    return blocks.join('\n\n');
}

/**
 * Computes accurate wordCount and LLM estimatedTokens for both Latin & CJK text.
 */
export function countWordsAndTokens(text) {
    if (typeof text !== 'string' || !text.trim()) {
        return { wordCount: 0, estimatedTokens: 0 };
    }

    // Match CJK ideographs / Kana / Hangul characters individually
    const cjkMatches = text.match(/[\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF]/g);
    const cjkCount = cjkMatches ? cjkMatches.length : 0;

    // Strip CJK characters and count remaining whitespace-delimited words
    const nonCjk = text
        .replace(/[\u3040-\u30FF\u3400-\u4DBF\u4E00-\u9FFF\uAC00-\uD7AF]/g, ' ')
        .trim();
    const latinWords = nonCjk ? nonCjk.split(/\s+/).filter(Boolean).length : 0;

    const wordCount = latinWords + cjkCount;
    const estimatedTokens = Math.ceil(latinWords * 1.33 + cjkCount * 1.5);

    return { wordCount, estimatedTokens };
}

function yamlQuote(value) {
    if (value === null || value === undefined) return '""';
    const str = String(value)
        .replace(/\\/g, '\\\\')
        .replace(/"/g, '\\"')
        .replace(/\r?\n/g, ' ');
    return `"${str}"`;
}

/**
 * Renders an LLM / RAG / n8n-ready Markdown document with YAML frontmatter,
 * video metadata summary, and chapter-aligned transcript headings.
 */
export function buildCleanMarkdown({
    videoId,
    url,
    title,
    channelName,
    channelId,
    durationSeconds,
    publishDate,
    viewCount,
    selectedLanguage,
    isAutoGenerated,
    wordCount,
    estimatedTokens,
    chapters = [],
    fullText = '',
}) {
    const lines = [
        '---',
        `videoId: ${yamlQuote(videoId || '')}`,
        `title: ${yamlQuote(title || '')}`,
        `channelName: ${yamlQuote(channelName || '')}`,
        `channelId: ${yamlQuote(channelId || '')}`,
        `url: ${yamlQuote(url || '')}`,
        `publishDate: ${yamlQuote(publishDate || '')}`,
        `durationSeconds: ${Number.isFinite(Number(durationSeconds)) ? Number(durationSeconds) : 0}`,
        `viewCount: ${Number.isFinite(Number(viewCount)) ? Number(viewCount) : 0}`,
        `selectedLanguage: ${yamlQuote(selectedLanguage || '')}`,
        `isAutoGenerated: ${Boolean(isAutoGenerated)}`,
        `wordCount: ${Number(wordCount) || 0}`,
        `estimatedTokens: ${Number(estimatedTokens) || 0}`,
        '---',
        '',
        `# ${title || videoId || 'YouTube Transcript'}`,
        '',
        `- **Channel:** ${channelName || 'Unknown'}`,
        `- **URL:** ${url || `https://www.youtube.com/watch?v=${videoId}`}`,
    ];

    if (publishDate) {
        lines.push(`- **Published:** ${publishDate}`);
    }
    if (Number.isFinite(Number(durationSeconds)) && Number(durationSeconds) > 0) {
        lines.push(`- **Duration:** ${formatSecondsAsTimestamp(durationSeconds)} (${durationSeconds}s)`);
    }
    if (selectedLanguage) {
        lines.push(`- **Language:** ${selectedLanguage} (${isAutoGenerated ? 'Auto-Generated' : 'Manual'})`);
    }

    lines.push('');

    if (Array.isArray(chapters) && chapters.length > 0) {
        for (const ch of chapters) {
            const ts = formatSecondsAsTimestamp(ch.startSeconds);
            lines.push(`## ${ts} ${ch.title}`);
            lines.push('');
            if (ch.text) {
                lines.push(ch.text);
                lines.push('');
            }
        }
    } else {
        lines.push('## Transcript');
        lines.push('');
        if (fullText) {
            lines.push(fullText);
            lines.push('');
        }
    }

    return lines.join('\n').trimEnd() + '\n';
}
