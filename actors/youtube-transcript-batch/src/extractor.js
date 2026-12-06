import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import { assertSafeYouTubeUrl, extractBalancedJson } from './url_resolver.js';
import {
    alignTranscriptToChapters,
    buildCleanMarkdown,
    countWordsAndTokens,
    formatSrt,
    joinSegmentsToText,
    parseChaptersFromDescription,
    parseTimedtext,
} from './parser.js';

const WEB_USER_AGENT =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const ANDROID_USER_AGENT = 'com.google.android.youtube/20.10.38 (Linux; U; Android 14) gzip';
const IOS_USER_AGENT = 'com.google.ios.youtube/20.10.4 (iPhone16,2; U; CPU iOS 18_2 like Mac OS X)';

const DEFAULT_INNERTUBE_WEB_VERSION = '2.20261203.03.00';

/**
 * Performs an HTTPS request through an HTTP/HTTPS proxy using Node's native
 * CONNECT tunnel (supports Apify Proxy `http://user:pass@proxy.apify.com:8000`).
 * Every target URL (and redirect) is validated against the YouTube SSRF allowlist.
 */
async function requestViaHttpProxy(targetUrlStr, options, proxyUrlStr, allowCaptionHosts, redirectCount = 0) {
    if (redirectCount > 5) {
        throw new Error('Too many redirects while fetching YouTube endpoint');
    }

    const targetUrl = assertSafeYouTubeUrl(targetUrlStr, { allowCaptionHosts });
    const proxyUrl = new URL(proxyUrlStr);
    const method = (options.method || 'GET').toUpperCase();
    const headers = { ...(options.headers || {}) };
    const body = options.body !== undefined && options.body !== null ? String(options.body) : null;
    const timeoutMs = Number(options.timeoutMs) || 20000;

    if (body !== null && !headers['Content-Length'] && !headers['content-length']) {
        headers['Content-Length'] = Buffer.byteLength(body);
    }

    const proxyAuth = proxyUrl.username || proxyUrl.password
        ? `Basic ${Buffer.from(
            `${decodeURIComponent(proxyUrl.username)}:${decodeURIComponent(proxyUrl.password)}`
        ).toString('base64')}`
        : null;

    const targetPort = Number(targetUrl.port) || 443;
    const proxyPort = Number(proxyUrl.port) || (proxyUrl.protocol === 'https:' ? 443 : 80);
    const proxyMod = proxyUrl.protocol === 'https:' ? https : http;

    const response = await new Promise((resolve, reject) => {
        const connectHeaders = {
            Host: `${targetUrl.hostname}:${targetPort}`,
        };
        if (proxyAuth) {
            connectHeaders['Proxy-Authorization'] = proxyAuth;
        }

        const connectReq = proxyMod.request({
            host: proxyUrl.hostname,
            port: proxyPort,
            method: 'CONNECT',
            path: `${targetUrl.hostname}:${targetPort}`,
            headers: connectHeaders,
            timeout: timeoutMs,
        });

        connectReq.on('timeout', () => {
            connectReq.destroy(new Error(`Proxy CONNECT timed out after ${timeoutMs}ms`));
        });

        connectReq.on('error', reject);

        connectReq.on('connect', (res, socket) => {
            if (res.statusCode !== 200) {
                socket.destroy();
                reject(new Error(`Proxy CONNECT failed with HTTP ${res.statusCode}`));
                return;
            }

            const tlsSocket = tls.connect({
                socket,
                servername: targetUrl.hostname,
            });

            const req = https.request(
                {
                    hostname: targetUrl.hostname,
                    port: targetPort,
                    path: `${targetUrl.pathname}${targetUrl.search}`,
                    method,
                    headers,
                    createConnection: () => tlsSocket,
                    timeout: timeoutMs,
                },
                (resp) => {
                    const chunks = [];
                    resp.on('data', (chunk) => chunks.push(chunk));
                    resp.on('end', () => {
                        const rawBody = Buffer.concat(chunks).toString('utf8');
                        resolve({
                            status: resp.statusCode || 0,
                            statusText: resp.statusMessage || '',
                            ok: (resp.statusCode || 0) >= 200 && (resp.statusCode || 0) < 300,
                            headers: resp.headers,
                            url: targetUrl.toString(),
                            text: async () => rawBody,
                            json: async () => JSON.parse(rawBody),
                        });
                    });
                }
            );

            req.on('timeout', () => {
                req.destroy(new Error(`Proxied request timed out after ${timeoutMs}ms`));
            });
            req.on('error', reject);

            if (body !== null) {
                req.write(body);
            }
            req.end();
        });

        connectReq.end();
    });

    if ([301, 302, 303, 307, 308].includes(response.status) && response.headers.location) {
        const nextUrl = new URL(response.headers.location, targetUrl).toString();
        return requestViaHttpProxy(
            nextUrl,
            { ...options, method: response.status === 303 ? 'GET' : method },
            proxyUrlStr,
            allowCaptionHosts,
            redirectCount + 1
        );
    }

    return response;
}

/**
 * Creates a fetch-compatible function that routes through an Apify/custom proxy
 * URL provider when configured, or uses the supplied base `fetchImpl`.
 */
export function createProxyAwareFetch({
    proxyUrlProvider = null,
    fetchImpl = fetch,
    allowCaptionHosts = true,
} = {}) {
    if (!proxyUrlProvider) {
        return fetchImpl;
    }

    return async function proxyAwareFetch(url, options = {}) {
        const proxyUrl = typeof proxyUrlProvider === 'function'
            ? await proxyUrlProvider()
            : proxyUrlProvider;

        if (!proxyUrl) {
            return fetchImpl(url, options);
        }

        return requestViaHttpProxy(String(url), options, proxyUrl, allowCaptionHosts);
    };
}

/**
 * Extracts normalized caption track descriptors from a YouTube playerResponse.
 */
export function normalizeCaptionTracks(playerResponse) {
    const rawTracks = playerResponse?.captions?.playerCaptionsTracklistRenderer?.captionTracks;
    if (!Array.isArray(rawTracks)) return [];

    return rawTracks
        .filter((t) => t && typeof t.languageCode === 'string' && typeof t.baseUrl === 'string')
        .map((t) => ({
            languageCode: t.languageCode,
            name: t.name?.simpleText || t.name?.runs?.map((r) => r.text).join('') || t.languageCode,
            isAutoGenerated: t.kind === 'asr',
            baseUrl: t.baseUrl,
        }));
}

/**
 * Selects the best caption track according to the user's priority language list
 * and `includeAutoGenerated` preference.
 *
 * Matching priority per requested language:
 *   1. Exact case-insensitive code match — manual track preferred over ASR
 *   2. Base language prefix match (e.g. `en-US` <-> `en`, `zh-Hans` <-> `zh`) — manual preferred over ASR
 * Fallback if none of the preferred languages exist:
 *   3. First manual track, then first ASR track (when `includeAutoGenerated` is true).
 */
export function selectCaptionTrack(tracks, languages = ['en', 'en-US', 'zh-Hans', 'zh-CN'], includeAutoGenerated = true) {
    if (!Array.isArray(tracks) || tracks.length === 0) return null;

    const eligible = includeAutoGenerated
        ? tracks
        : tracks.filter((t) => !t.isAutoGenerated);

    if (eligible.length === 0) return null;

    const preferred = Array.isArray(languages) && languages.length > 0
        ? languages
        : ['en', 'en-US', 'zh-Hans', 'zh-CN'];

    const lowerCode = (code) => String(code || '').trim().toLowerCase();
    const baseLang = (code) => lowerCode(code).split('-')[0];

    for (const lang of preferred) {
        const target = lowerCode(lang);
        if (!target) continue;

        // 1. Exact match (manual first, then ASR)
        const exactManual = eligible.find((t) => !t.isAutoGenerated && lowerCode(t.languageCode) === target);
        if (exactManual) return exactManual;

        const exactAsr = eligible.find((t) => t.isAutoGenerated && lowerCode(t.languageCode) === target);
        if (exactAsr) return exactAsr;

        // 2. Prefix / base language match (e.g. en <-> en-US, zh-Hans <-> zh)
        const targetBase = baseLang(target);
        const prefixManual = eligible.find(
            (t) =>
                !t.isAutoGenerated &&
                (baseLang(t.languageCode) === targetBase ||
                    lowerCode(t.languageCode).startsWith(`${target}-`) ||
                    target.startsWith(`${lowerCode(t.languageCode)}-`))
        );
        if (prefixManual) return prefixManual;

        const prefixAsr = eligible.find(
            (t) =>
                t.isAutoGenerated &&
                (baseLang(t.languageCode) === targetBase ||
                    lowerCode(t.languageCode).startsWith(`${target}-`) ||
                    target.startsWith(`${lowerCode(t.languageCode)}-`))
        );
        if (prefixAsr) return prefixAsr;
    }

    // 3. Fallback to any available manual track, then any available ASR track
    return eligible.find((t) => !t.isAutoGenerated) || eligible[0] || null;
}

function extractMetadataFromPlayerResponse(videoId, playerResponse) {
    const details = playerResponse?.videoDetails || {};
    const micro = playerResponse?.microformat?.playerMicroformatRenderer || {};

    const durationRaw = details.lengthSeconds ?? micro.lengthSeconds ?? 0;
    const viewCountRaw = details.viewCount ?? micro.viewCount ?? 0;
    const publishDateRaw = micro.publishDate || micro.uploadDate || null;

    return {
        videoId: details.videoId || videoId,
        url: `https://www.youtube.com/watch?v=${videoId}`,
        title: details.title || micro.title?.simpleText || '',
        channelName: details.author || micro.ownerChannelName || '',
        channelId: details.channelId || micro.externalChannelId || '',
        durationSeconds: Number.isFinite(Number(durationRaw)) ? Number(durationRaw) : 0,
        publishDate: publishDateRaw ? String(publishDateRaw) : null,
        viewCount: Number.isFinite(Number(viewCountRaw)) ? Number(viewCountRaw) : 0,
        description: details.shortDescription || micro.description?.simpleText || '',
    };
}

function mergeMetadata(primary, secondary) {
    if (!primary) return secondary;
    if (!secondary) return primary;
    return {
        videoId: primary.videoId || secondary.videoId,
        url: primary.url || secondary.url,
        title: primary.title || secondary.title,
        channelName: primary.channelName || secondary.channelName,
        channelId: primary.channelId || secondary.channelId,
        durationSeconds: primary.durationSeconds || secondary.durationSeconds || 0,
        publishDate: primary.publishDate || secondary.publishDate || null,
        viewCount: primary.viewCount || secondary.viewCount || 0,
        description: primary.description || secondary.description || '',
    };
}

async function fetchWatchPageData(videoId, fetchImpl) {
    const watchUrl = assertSafeYouTubeUrl(`https://www.youtube.com/watch?v=${videoId}&hl=en`);
    const res = await fetchImpl(watchUrl.toString(), {
        headers: {
            'User-Agent': WEB_USER_AGENT,
            'Accept-Language': 'en-US,en;q=0.9',
            Cookie: 'CONSENT=PENDING+987; SOCS=CAI',
        },
    });
    if (!res.ok) {
        throw new Error(`Watch page returned HTTP ${res.status}`);
    }
    const html = await res.text();
    const apiKey = html.match(/"INNERTUBE_API_KEY":"([^"]+)"/)?.[1] || null;
    const clientVersion = html.match(/"INNERTUBE_CLIENT_VERSION":"([^"]+)"/)?.[1] || DEFAULT_INNERTUBE_WEB_VERSION;

    const playerResponse =
        extractBalancedJson(html, 'var ytInitialPlayerResponse =') ||
        extractBalancedJson(html, 'window["ytInitialPlayerResponse"] =') ||
        extractBalancedJson(html, 'ytInitialPlayerResponse =');

    return { playerResponse, apiKey, clientVersion };
}

async function fetchInnerTubePlayer(videoId, clientConfig, userAgent, apiKey, fetchImpl) {
    const endpoint = apiKey
        ? `https://www.youtube.com/youtubei/v1/player?key=${encodeURIComponent(apiKey)}&prettyPrint=false`
        : 'https://www.youtube.com/youtubei/v1/player?prettyPrint=false';

    const safeUrl = assertSafeYouTubeUrl(endpoint);
    const res = await fetchImpl(safeUrl.toString(), {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'User-Agent': userAgent,
            'Accept-Language': 'en-US,en;q=0.9',
        },
        body: JSON.stringify({
            context: { client: clientConfig },
            videoId,
            contentCheckOk: true,
            racyCheckOk: true,
        }),
    });

    if (!res.ok) {
        throw new Error(`InnerTube ${clientConfig.clientName} returned HTTP ${res.status}`);
    }
    return res.json();
}

async function fetchCaptionSegments(track, userAgent, fetchImpl) {
    // Strictly validate caption URL against allowlisted YouTube/Google caption hosts
    const baseUrl = assertSafeYouTubeUrl(track.baseUrl, { allowCaptionHosts: true });

    // 1. Prefer JSON3 format (exact ms timestamps & clean UTF-8 segments)
    const json3Url = new URL(baseUrl.toString());
    json3Url.searchParams.set('fmt', 'json3');

    const attempts = [json3Url.toString(), baseUrl.toString()];
    for (const attemptUrl of attempts) {
        try {
            const res = await fetchImpl(attemptUrl, {
                headers: {
                    'User-Agent': userAgent || WEB_USER_AGENT,
                    'Accept-Language': 'en-US,en;q=0.9',
                },
            });
            if (!res.ok) continue;
            const body = await res.text();
            if (!body || !body.trim()) continue;
            const segments = parseTimedtext(body);
            if (segments.length > 0) {
                return segments;
            }
        } catch {
            // Try fallback format
        }
    }

    return [];
}

/**
 * Extracts video metadata, timestamped transcript segments, chapter alignments,
 * clean Markdown, and optional SRT for a single YouTube video using resilient
 * multi-strategy extraction:
 *   1. Watch page `ytInitialPlayerResponse` (rich metadata + publishDate + API key)
 *   2. InnerTube `ANDROID` client player API
 *   3. InnerTube `IOS` client player API
 *   4. InnerTube `WEB` client player API
 */
export async function extractVideoTranscript(
    videoId,
    {
        languages = ['en', 'en-US', 'zh-Hans', 'zh-CN'],
        includeAutoGenerated = true,
        includeSrt = false,
        includeSegments = true,
        fetchImpl = fetch,
    } = {}
) {
    let mergedMetadata = null;
    let apiKey = null;
    let webClientVersion = DEFAULT_INNERTUBE_WEB_VERSION;
    let availableTracks = [];
    let selectedTrack = null;
    let segments = [];
    let extractionStrategy = null;
    const strategyErrors = [];

    // Strategy 1: Watch Page ytInitialPlayerResponse
    try {
        const watchData = await fetchWatchPageData(videoId, fetchImpl);
        apiKey = watchData.apiKey;
        webClientVersion = watchData.clientVersion || DEFAULT_INNERTUBE_WEB_VERSION;

        if (watchData.playerResponse) {
            const meta = extractMetadataFromPlayerResponse(videoId, watchData.playerResponse);
            mergedMetadata = mergeMetadata(mergedMetadata, meta);

            const tracks = normalizeCaptionTracks(watchData.playerResponse);
            if (tracks.length > 0) {
                availableTracks = tracks;
                const chosen = selectCaptionTrack(tracks, languages, includeAutoGenerated);
                if (chosen) {
                    const parsed = await fetchCaptionSegments(chosen, WEB_USER_AGENT, fetchImpl);
                    if (parsed.length > 0) {
                        selectedTrack = chosen;
                        segments = parsed;
                        extractionStrategy = 'watch-page';
                    }
                }
            } else if (watchData.playerResponse?.playabilityStatus?.status !== 'OK') {
                strategyErrors.push(
                    `watch-page: ${watchData.playerResponse?.playabilityStatus?.status || 'UNKNOWN'} (${watchData.playerResponse?.playabilityStatus?.reason || 'no reason'})`
                );
            }
        }
    } catch (err) {
        strategyErrors.push(`watch-page: ${err.message}`);
    }

    // Strategies 2-4: InnerTube ANDROID -> IOS -> WEB fallbacks
    if (segments.length === 0) {
        const innerTubeStrategies = [
            {
                name: 'innertube-android',
                client: {
                    clientName: 'ANDROID',
                    clientVersion: '20.10.38',
                    androidSdkVersion: 34,
                    hl: 'en',
                    gl: 'US',
                },
                userAgent: ANDROID_USER_AGENT,
            },
            {
                name: 'innertube-ios',
                client: {
                    clientName: 'IOS',
                    clientVersion: '20.10.4',
                    hl: 'en',
                    gl: 'US',
                },
                userAgent: IOS_USER_AGENT,
            },
            {
                name: 'innertube-web',
                client: {
                    clientName: 'WEB',
                    clientVersion: webClientVersion,
                    hl: 'en',
                    gl: 'US',
                },
                userAgent: WEB_USER_AGENT,
            },
        ];

        for (const strategy of innerTubeStrategies) {
            try {
                const useApiKey = strategy.name === 'innertube-web' ? apiKey : null;
                const playerRes = await fetchInnerTubePlayer(
                    videoId,
                    strategy.client,
                    strategy.userAgent,
                    useApiKey,
                    fetchImpl
                );
                const meta = extractMetadataFromPlayerResponse(videoId, playerRes);
                mergedMetadata = mergeMetadata(mergedMetadata, meta);

                const tracks = normalizeCaptionTracks(playerRes);
                if (tracks.length > 0) {
                    availableTracks = tracks;
                    const chosen = selectCaptionTrack(tracks, languages, includeAutoGenerated);
                    if (!chosen) {
                        strategyErrors.push(
                            `${strategy.name}: captions exist (${tracks.map((t) => t.languageCode).join(', ')}) but none matched includeAutoGenerated=${includeAutoGenerated}`
                        );
                        continue;
                    }

                    const parsed = await fetchCaptionSegments(chosen, strategy.userAgent, fetchImpl);
                    if (parsed.length > 0) {
                        selectedTrack = chosen;
                        segments = parsed;
                        extractionStrategy = strategy.name;
                        break;
                    }
                    strategyErrors.push(`${strategy.name}: caption track "${chosen.languageCode}" returned empty transcript`);
                } else {
                    const status = playerRes?.playabilityStatus?.status || 'NO_CAPTIONS';
                    const reason = playerRes?.playabilityStatus?.reason || 'No caption tracks found';
                    strategyErrors.push(`${strategy.name}: ${status} (${reason})`);
                }
            } catch (err) {
                strategyErrors.push(`${strategy.name}: ${err.message}`);
            }
        }
    }

    if (segments.length === 0 || !selectedTrack) {
        const detail = strategyErrors.length > 0 ? ` [${strategyErrors.join('; ')}]` : '';
        const err = new Error(`Failed to extract captions for video "${videoId}"${detail}`);
        err.code = 'TRANSCRIPT_UNAVAILABLE';
        err.videoId = videoId;
        err.strategyErrors = strategyErrors;
        throw err;
    }

    const metadata = mergedMetadata || {
        videoId,
        url: `https://www.youtube.com/watch?v=${videoId}`,
        title: '',
        channelName: '',
        channelId: '',
        durationSeconds: 0,
        publishDate: null,
        viewCount: 0,
        description: '',
    };

    const availableLanguages = [...new Set(availableTracks.map((t) => t.languageCode))];
    const rawChapters = parseChaptersFromDescription(metadata.description, metadata.durationSeconds);
    const chapters = alignTranscriptToChapters(segments, rawChapters);
    const fullText = joinSegmentsToText(segments);
    const { wordCount, estimatedTokens } = countWordsAndTokens(fullText);

    const record = {
        videoId: metadata.videoId || videoId,
        url: metadata.url || `https://www.youtube.com/watch?v=${videoId}`,
        title: metadata.title,
        channelName: metadata.channelName,
        channelId: metadata.channelId,
        durationSeconds: metadata.durationSeconds,
        publishDate: metadata.publishDate,
        viewCount: metadata.viewCount,
        description: metadata.description,
        availableLanguages,
        selectedLanguage: selectedTrack.languageCode,
        isAutoGenerated: Boolean(selectedTrack.isAutoGenerated),
        extractionStrategy,
        chapters,
        fullText,
        markdown: buildCleanMarkdown({
            ...metadata,
            selectedLanguage: selectedTrack.languageCode,
            isAutoGenerated: Boolean(selectedTrack.isAutoGenerated),
            wordCount,
            estimatedTokens,
            chapters,
            fullText,
        }),
        wordCount,
        estimatedTokens,
    };

    if (includeSegments) {
        record.segments = segments;
    }

    if (includeSrt) {
        record.srt = formatSrt(segments);
    }

    return record;
}
