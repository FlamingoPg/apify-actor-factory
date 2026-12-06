/**
 * SSRF-hardened YouTube URL / Video ID / Playlist / Channel resolver.
 *
 * Strictly allowlists official YouTube hostnames and HTTPS endpoints so
 * untrusted inputs or crafted redirect/caption URLs can never reach internal
 * networks, localhost, cloud metadata endpoints, or arbitrary external hosts.
 */

export const ALLOWED_YOUTUBE_HOSTS = new Set([
    'youtube.com',
    'www.youtube.com',
    'm.youtube.com',
    'music.youtube.com',
    'youtu.be',
    'www.youtu.be',
    'youtube-nocookie.com',
    'www.youtube-nocookie.com',
]);

export const ALLOWED_CAPTION_HOSTS = new Set([
    'youtube.com',
    'www.youtube.com',
    'm.youtube.com',
    'music.youtube.com',
    'video.google.com',
]);

export const VIDEO_ID_RE = /^[a-zA-Z0-9_-]{11}$/;
export const PLAYLIST_ID_RE = /^[a-zA-Z0-9_-]{10,64}$/;
export const CHANNEL_ID_RE = /^UC[a-zA-Z0-9_-]{22}$/;
export const HANDLE_RE = /^@[a-zA-Z0-9._-]{3,30}$/;

const WEB_HEADERS = {
    'User-Agent':
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    'Accept-Language': 'en-US,en;q=0.9',
    Cookie: 'CONSENT=PENDING+987; SOCS=CAI',
};

export class SSRFError extends Error {
    constructor(message) {
        super(message);
        this.name = 'SSRFError';
        this.code = 'SSRF_BLOCKED';
    }
}

export class InputValidationError extends Error {
    constructor(message) {
        super(message);
        this.name = 'InputValidationError';
        this.code = 'INVALID_INPUT';
    }
}

function isIpLiteral(hostname) {
    const clean = hostname.replace(/^\[|\]$/g, '');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return true;
    if (/^[0-9a-fA-F:]+$/.test(clean) && clean.includes(':')) return true;
    if (/^\d+$/.test(clean) || /^0x[0-9a-fA-F]+$/i.test(clean)) return true;
    return false;
}

/**
 * Validates that a URL is strictly an allowlisted YouTube URL with no
 * embedded credentials, custom ports, IP literals, or unsafe schemes.
 */
export function assertSafeYouTubeUrl(rawUrl, { allowCaptionHosts = false } = {}) {
    if (typeof rawUrl !== 'string') {
        throw new SSRFError('URL must be a string');
    }
    const trimmed = rawUrl.trim();
    if (!trimmed || trimmed.length > 2048 || /[\s\u0000-\u001F\u007F]/.test(trimmed)) {
        throw new SSRFError('URL is empty, too long, or contains illegal characters');
    }

    let parsed;
    try {
        parsed = new URL(trimmed);
    } catch {
        throw new SSRFError(`Malformed URL rejected: "${trimmed.slice(0, 100)}"`);
    }

    const allowedProtocols = allowCaptionHosts ? ['https:'] : ['https:', 'http:'];
    if (!allowedProtocols.includes(parsed.protocol)) {
        throw new SSRFError(`Blocked disallowed URL scheme "${parsed.protocol}"`);
    }

    if (parsed.username || parsed.password) {
        throw new SSRFError('Blocked URL containing embedded credentials');
    }

    if (parsed.port) {
        throw new SSRFError(`Blocked URL with explicit port ":${parsed.port}"`);
    }

    const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
    if (!host || host === 'localhost' || host.endsWith('.local') || isIpLiteral(host)) {
        throw new SSRFError(`Blocked non-public or IP hostname "${host}"`);
    }

    const allowlist = allowCaptionHosts ? ALLOWED_CAPTION_HOSTS : ALLOWED_YOUTUBE_HOSTS;
    if (!allowlist.has(host)) {
        throw new SSRFError(`Blocked non-YouTube hostname "${host}"`);
    }

    // Always normalize to HTTPS
    parsed.protocol = 'https:';
    return parsed;
}

/**
 * Parses a single user input item into a normalized YouTube target descriptor:
 *   - { type: 'video', videoId, sourceUrl }
 *   - { type: 'playlist', playlistId, sourceUrl }
 *   - { type: 'channel_id', channelId, sourceUrl }
 *   - { type: 'channel_handle', handle, sourceUrl }
 *   - { type: 'channel_page', channelPath, sourceUrl }
 */
export function parseYouTubeInput(rawInput) {
    if (typeof rawInput !== 'string') {
        throw new InputValidationError('Input entry must be a non-empty string');
    }
    const trimmed = rawInput.trim();
    if (!trimmed) {
        throw new InputValidationError('Input entry cannot be empty');
    }

    // 1. Raw 11-char video ID (no slashes, colons, dots, or spaces)
    if (VIDEO_ID_RE.test(trimmed)) {
        return {
            type: 'video',
            videoId: trimmed,
            sourceUrl: `https://www.youtube.com/watch?v=${trimmed}`,
        };
    }

    // 2. Raw @handle
    if (HANDLE_RE.test(trimmed)) {
        return {
            type: 'channel_handle',
            handle: trimmed,
            sourceUrl: `https://www.youtube.com/${trimmed}`,
        };
    }

    // 3. Raw channel ID (UC...)
    if (CHANNEL_ID_RE.test(trimmed)) {
        return {
            type: 'channel_id',
            channelId: trimmed,
            sourceUrl: `https://www.youtube.com/channel/${trimmed}`,
        };
    }

    // 4. Normalize scheme-less YouTube URLs ONLY if they begin with an allowlisted YouTube host
    let candidate = trimmed;
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
        const firstSlash = candidate.indexOf('/');
        const possibleHost = (firstSlash === -1 ? candidate : candidate.slice(0, firstSlash)).toLowerCase();
        if (ALLOWED_YOUTUBE_HOSTS.has(possibleHost)) {
            candidate = `https://${candidate}`;
        } else {
            throw new SSRFError(`Unrecognized or non-YouTube input rejected: "${trimmed.slice(0, 100)}"`);
        }
    }

    const url = assertSafeYouTubeUrl(candidate);
    const host = url.hostname.toLowerCase();
    const pathParts = url.pathname.split('/').filter(Boolean);

    // youtu.be/<videoId>
    if (host === 'youtu.be' || host === 'www.youtu.be') {
        const videoId = pathParts[0];
        if (!videoId || !VIDEO_ID_RE.test(videoId)) {
            throw new InputValidationError(`Invalid youtu.be video ID in "${trimmed}"`);
        }
        return {
            type: 'video',
            videoId,
            sourceUrl: `https://www.youtube.com/watch?v=${videoId}`,
        };
    }

    // /watch?v=<videoId>
    if (pathParts[0] === 'watch') {
        const videoId = url.searchParams.get('v');
        if (videoId && VIDEO_ID_RE.test(videoId)) {
            return {
                type: 'video',
                videoId,
                sourceUrl: `https://www.youtube.com/watch?v=${videoId}`,
            };
        }
        const listId = url.searchParams.get('list');
        if (listId && PLAYLIST_ID_RE.test(listId)) {
            return {
                type: 'playlist',
                playlistId: listId,
                sourceUrl: `https://www.youtube.com/playlist?list=${listId}`,
            };
        }
        throw new InputValidationError(`Missing or invalid video ID in watch URL "${trimmed}"`);
    }

    // /shorts/<id>, /embed/<id>, /live/<id>, /v/<id>
    if (['shorts', 'embed', 'live', 'v'].includes(pathParts[0])) {
        const videoId = pathParts[1];
        if (!videoId || !VIDEO_ID_RE.test(videoId)) {
            throw new InputValidationError(`Invalid video ID in /${pathParts[0]}/ URL "${trimmed}"`);
        }
        return {
            type: 'video',
            videoId,
            sourceUrl: `https://www.youtube.com/watch?v=${videoId}`,
        };
    }

    // /playlist?list=<playlistId>
    if (pathParts[0] === 'playlist') {
        const playlistId = url.searchParams.get('list');
        if (!playlistId || !PLAYLIST_ID_RE.test(playlistId)) {
            throw new InputValidationError(`Missing or invalid playlist ID in "${trimmed}"`);
        }
        return {
            type: 'playlist',
            playlistId,
            sourceUrl: `https://www.youtube.com/playlist?list=${playlistId}`,
        };
    }

    // /channel/UC...
    if (pathParts[0] === 'channel') {
        const channelId = pathParts[1];
        if (!channelId || !CHANNEL_ID_RE.test(channelId)) {
            throw new InputValidationError(`Invalid channel ID in "${trimmed}"`);
        }
        return {
            type: 'channel_id',
            channelId,
            sourceUrl: `https://www.youtube.com/channel/${channelId}`,
        };
    }

    // /@handle (with optional /videos, /shorts, /streams, /featured)
    if (pathParts[0] && pathParts[0].startsWith('@')) {
        const handle = pathParts[0];
        if (!HANDLE_RE.test(handle)) {
            throw new InputValidationError(`Invalid channel handle "${handle}" in "${trimmed}"`);
        }
        return {
            type: 'channel_handle',
            handle,
            sourceUrl: `https://www.youtube.com/${handle}`,
        };
    }

    // /c/<name> or /user/<name>
    if ((pathParts[0] === 'c' || pathParts[0] === 'user') && pathParts[1]) {
        const safeSlug = encodeURIComponent(decodeURIComponent(pathParts[1]));
        return {
            type: 'channel_page',
            channelPath: `/${pathParts[0]}/${safeSlug}`,
            sourceUrl: `https://www.youtube.com/${pathParts[0]}/${safeSlug}`,
        };
    }

    throw new InputValidationError(`Unsupported YouTube URL format: "${trimmed}"`);
}

/**
 * Extracts a balanced JSON object literal starting after a marker substring.
 */
export function extractBalancedJson(text, marker) {
    if (typeof text !== 'string' || !text) return null;
    const idx = text.indexOf(marker);
    if (idx === -1) return null;

    let start = idx + marker.length;
    while (start < text.length && text[start] !== '{') {
        if (!/[\s=]/.test(text[start])) return null;
        start += 1;
    }
    if (start >= text.length || text[start] !== '{') return null;

    let depth = 0;
    let inString = false;
    let escaped = false;

    for (let i = start; i < text.length; i += 1) {
        const ch = text[i];
        if (inString) {
            if (escaped) {
                escaped = false;
            } else if (ch === '\\') {
                escaped = true;
            } else if (ch === '"') {
                inString = false;
            }
        } else if (ch === '"') {
            inString = true;
        } else if (ch === '{') {
            depth += 1;
        } else if (ch === '}') {
            depth -= 1;
            if (depth === 0) {
                try {
                    return JSON.parse(text.slice(start, i + 1));
                } catch {
                    return null;
                }
            }
        }
    }
    return null;
}

/**
 * Parses video IDs from YouTube's official Atom RSS XML feeds
 * (`feeds/videos.xml?channel_id=...` or `?playlist_id=...`).
 */
export function extractVideoIdsFromRssXml(xmlText) {
    if (typeof xmlText !== 'string' || !xmlText) return [];
    const ids = [];
    const seen = new Set();
    const regex = /<yt:videoId>\s*([a-zA-Z0-9_-]{11})\s*<\/yt:videoId>/g;
    let match;
    while ((match = regex.exec(xmlText)) !== null) {
        const id = match[1];
        if (!seen.has(id) && VIDEO_ID_RE.test(id)) {
            seen.add(id);
            ids.push(id);
        }
    }
    return ids;
}

/**
 * Walks YouTube's `ytInitialData` object to collect ordered unique video IDs
 * from playlist or channel pages.
 */
export function extractVideoIdsFromYtInitialData(data, { playlistId = null } = {}) {
    const ids = [];
    const seen = new Set();

    function addId(id) {
        if (typeof id === 'string' && VIDEO_ID_RE.test(id) && !seen.has(id)) {
            seen.add(id);
            ids.push(id);
        }
    }

    function walk(node) {
        if (!node || typeof node !== 'object') return;
        if (Array.isArray(node)) {
            for (const item of node) walk(item);
            return;
        }

        if (node.playlistVideoRenderer?.videoId) {
            addId(node.playlistVideoRenderer.videoId);
        }
        if (node.videoRenderer?.videoId) {
            addId(node.videoRenderer.videoId);
        }
        if (node.gridVideoRenderer?.videoId) {
            addId(node.gridVideoRenderer.videoId);
        }
        if (node.reelItemRenderer?.videoId) {
            addId(node.reelItemRenderer.videoId);
        }
        if (node.lockupViewModel?.contentId && node.lockupViewModel?.contentType === 'LOCKUP_CONTENT_TYPE_VIDEO') {
            addId(node.lockupViewModel.contentId);
        }
        if (playlistId && node.watchEndpoint?.playlistId === playlistId && node.watchEndpoint?.videoId) {
            addId(node.watchEndpoint.videoId);
        }

        for (const value of Object.values(node)) {
            if (value && typeof value === 'object') {
                walk(value);
            }
        }
    }

    walk(data);
    return ids;
}

/**
 * Extracts a canonical UC... channelId from a YouTube channel HTML page.
 */
export function extractChannelIdFromHtml(html) {
    if (typeof html !== 'string' || !html) return null;
    const patterns = [
        /channel_id=(UC[a-zA-Z0-9_-]{22})/,
        /<meta[^>]+itemprop=["']identifier["'][^>]+content=["'](UC[a-zA-Z0-9_-]{22})["']/i,
        /<link[^>]+rel=["']canonical["'][^>]+href=["']https?:\/\/www\.youtube\.com\/channel\/(UC[a-zA-Z0-9_-]{22})["']/i,
        /"externalId":"(UC[a-zA-Z0-9_-]{22})"/,
        /"channelId":"(UC[a-zA-Z0-9_-]{22})"/,
        /"browseId":"(UC[a-zA-Z0-9_-]{22})"/,
    ];
    for (const re of patterns) {
        const match = html.match(re);
        if (match && CHANNEL_ID_RE.test(match[1])) {
            return match[1];
        }
    }
    return null;
}

function mergeUniqueIds(primary, secondary, maxCount) {
    const out = [];
    const seen = new Set();
    for (const list of [primary, secondary]) {
        for (const id of list || []) {
            if (VIDEO_ID_RE.test(id) && !seen.has(id)) {
                seen.add(id);
                out.push(id);
                if (out.length >= maxCount) return out;
            }
        }
    }
    return out;
}

async function safeFetchText(url, fetchImpl) {
    const safeUrl = assertSafeYouTubeUrl(url);
    const res = await fetchImpl(safeUrl.toString(), { headers: WEB_HEADERS });
    if (!res.ok) {
        throw new Error(`HTTP ${res.status} fetching ${safeUrl.toString()}`);
    }
    return res.text();
}

async function fetchPlaylistVideoIds(playlistId, maxCount, fetchImpl) {
    let rssIds = [];
    try {
        const rssXml = await safeFetchText(
            `https://www.youtube.com/feeds/videos.xml?playlist_id=${encodeURIComponent(playlistId)}`,
            fetchImpl
        );
        rssIds = extractVideoIdsFromRssXml(rssXml);
    } catch {
        // RSS can be unavailable for private/mix playlists; fall through to HTML
    }

    if (rssIds.length >= maxCount) {
        return rssIds.slice(0, maxCount);
    }

    let htmlIds = [];
    try {
        const html = await safeFetchText(
            `https://www.youtube.com/playlist?list=${encodeURIComponent(playlistId)}&hl=en`,
            fetchImpl
        );
        const ytData =
            extractBalancedJson(html, 'var ytInitialData =') ||
            extractBalancedJson(html, 'window["ytInitialData"] =') ||
            extractBalancedJson(html, 'ytInitialData =');
        if (ytData) {
            htmlIds = extractVideoIdsFromYtInitialData(ytData, { playlistId });
        }
    } catch {
        // Ignore if RSS already returned results
    }

    return mergeUniqueIds(rssIds, htmlIds, maxCount);
}

async function fetchChannelVideoIdsByChannelId(channelId, maxCount, fetchImpl) {
    let rssIds = [];
    try {
        const rssXml = await safeFetchText(
            `https://www.youtube.com/feeds/videos.xml?channel_id=${encodeURIComponent(channelId)}`,
            fetchImpl
        );
        rssIds = extractVideoIdsFromRssXml(rssXml);
    } catch {
        // Fall through to uploads playlist / HTML
    }

    if (rssIds.length >= maxCount) {
        return rssIds.slice(0, maxCount);
    }

    // YouTube channels with ID "UC..." have an automatic uploads playlist "UU..."
    let uploadIds = [];
    if (channelId.startsWith('UC') && maxCount > rssIds.length) {
        const uploadsPlaylistId = `UU${channelId.slice(2)}`;
        try {
            const html = await safeFetchText(
                `https://www.youtube.com/playlist?list=${encodeURIComponent(uploadsPlaylistId)}&hl=en`,
                fetchImpl
            );
            const ytData =
                extractBalancedJson(html, 'var ytInitialData =') ||
                extractBalancedJson(html, 'ytInitialData =');
            if (ytData) {
                uploadIds = extractVideoIdsFromYtInitialData(ytData, { playlistId: uploadsPlaylistId });
            }
        } catch {
            // Best-effort expansion beyond RSS 15-item window
        }
    }

    return mergeUniqueIds(rssIds, uploadIds, maxCount);
}

/**
 * Resolves a parsed YouTube source (video, playlist, or channel) into an
 * ordered list of deduplicated 11-character video IDs, capped by maxVideosPerSource.
 */
export async function resolveSourceToVideoIds(
    parsedInput,
    { maxVideosPerSource = 25, fetchImpl = fetch } = {}
) {
    const cap = Math.max(1, Math.min(500, Number(maxVideosPerSource) || 25));

    if (parsedInput.type === 'video') {
        return [parsedInput.videoId];
    }

    if (parsedInput.type === 'playlist') {
        return fetchPlaylistVideoIds(parsedInput.playlistId, cap, fetchImpl);
    }

    if (parsedInput.type === 'channel_id') {
        return fetchChannelVideoIdsByChannelId(parsedInput.channelId, cap, fetchImpl);
    }

    if (parsedInput.type === 'channel_handle' || parsedInput.type === 'channel_page') {
        const pageUrl = parsedInput.sourceUrl;
        const html = await safeFetchText(`${pageUrl}?hl=en`, fetchImpl);
        const channelId = extractChannelIdFromHtml(html);

        if (channelId) {
            const ids = await fetchChannelVideoIdsByChannelId(channelId, cap, fetchImpl);
            if (ids.length > 0) return ids;
        }

        // Fallback: extract video IDs directly from ytInitialData in channel HTML
        const ytData =
            extractBalancedJson(html, 'var ytInitialData =') ||
            extractBalancedJson(html, 'ytInitialData =');
        if (ytData) {
            return extractVideoIdsFromYtInitialData(ytData).slice(0, cap);
        }
        return [];
    }

    throw new InputValidationError(`Unsupported source type "${parsedInput.type}"`);
}
