import test from 'node:test';
import assert from 'node:assert/strict';

import {
    SSRFError,
    InputValidationError,
    assertSafeYouTubeUrl,
    parseYouTubeInput,
    extractVideoIdsFromRssXml,
    extractVideoIdsFromYtInitialData,
    extractChannelIdFromHtml,
    resolveSourceToVideoIds,
} from '../src/url_resolver.js';

import {
    decodeHtmlEntities,
    parseTimedtextJson3,
    parseTimedtextXml,
    parseTimedtext,
    parseTimestampToSeconds,
    parseChaptersFromDescription,
    alignTranscriptToChapters,
    formatSrtTimestamp,
    formatSrt,
    countWordsAndTokens,
    buildCleanMarkdown,
} from '../src/parser.js';

import {
    normalizeCaptionTracks,
    selectCaptionTrack,
    extractVideoTranscript,
} from '../src/extractor.js';

import { runYouTubeTranscriptBatch } from '../src/core.js';
import { executeActor } from '../src/main.js';

// ---------------------------------------------------------------------------
// 1. URL / ID / Playlist / Channel Parsing & SSRF Rejection
// ---------------------------------------------------------------------------

test('parseYouTubeInput resolves videos, IDs, shorts, embeds, playlists, and channels', () => {
    assert.deepEqual(parseYouTubeInput('dQw4w9WgXcQ'), {
        type: 'video',
        videoId: 'dQw4w9WgXcQ',
        sourceUrl: 'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
    });

    assert.equal(
        parseYouTubeInput('https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=42s').videoId,
        'dQw4w9WgXcQ'
    );
    assert.equal(
        parseYouTubeInput('https://youtu.be/dQw4w9WgXcQ?si=abc123').videoId,
        'dQw4w9WgXcQ'
    );
    assert.equal(
        parseYouTubeInput('https://m.youtube.com/shorts/abcdefghijk').videoId,
        'abcdefghijk'
    );
    assert.equal(
        parseYouTubeInput('https://www.youtube-nocookie.com/embed/1234567890_').videoId,
        '1234567890_'
    );
    assert.equal(
        parseYouTubeInput('https://www.youtube.com/live/aB3_dE6-gH9?feature=share').videoId,
        'aB3_dE6-gH9'
    );
    assert.equal(
        parseYouTubeInput('youtube.com/watch?v=dQw4w9WgXcQ').videoId,
        'dQw4w9WgXcQ'
    );

    assert.deepEqual(
        parseYouTubeInput('https://www.youtube.com/playlist?list=PLrAXtmErZgOeiKm4sgNOknGvNjby9efdf'),
        {
            type: 'playlist',
            playlistId: 'PLrAXtmErZgOeiKm4sgNOknGvNjby9efdf',
            sourceUrl: 'https://www.youtube.com/playlist?list=PLrAXtmErZgOeiKm4sgNOknGvNjby9efdf',
        }
    );

    assert.deepEqual(
        parseYouTubeInput('https://www.youtube.com/channel/UCuAXFkgsw1L7xaCfnd5JJOw'),
        {
            type: 'channel_id',
            channelId: 'UCuAXFkgsw1L7xaCfnd5JJOw',
            sourceUrl: 'https://www.youtube.com/channel/UCuAXFkgsw1L7xaCfnd5JJOw',
        }
    );

    assert.deepEqual(parseYouTubeInput('@GoogleDevelopers'), {
        type: 'channel_handle',
        handle: '@GoogleDevelopers',
        sourceUrl: 'https://www.youtube.com/@GoogleDevelopers',
    });

    assert.deepEqual(parseYouTubeInput('https://www.youtube.com/@RickAstleyYT/videos'), {
        type: 'channel_handle',
        handle: '@RickAstleyYT',
        sourceUrl: 'https://www.youtube.com/@RickAstleyYT',
    });

    assert.deepEqual(parseYouTubeInput('https://www.youtube.com/c/GoogleDevelopers'), {
        type: 'channel_page',
        channelPath: '/c/GoogleDevelopers',
        sourceUrl: 'https://www.youtube.com/c/GoogleDevelopers',
    });
});

test('SSRF hardening blocks internal IPs, localhost, non-YouTube domains, credentials, ports, and bad schemes', () => {
    const blockedUrls = [
        'http://127.0.0.1/watch?v=dQw4w9WgXcQ',
        'http://localhost:8080/watch?v=dQw4w9WgXcQ',
        'http://169.254.169.254/latest/meta-data/',
        'http://10.0.0.1/admin',
        'http://[::1]/watch?v=dQw4w9WgXcQ',
        'file:///etc/passwd',
        'ftp://www.youtube.com/watch?v=dQw4w9WgXcQ',
        'javascript:alert(1)',
        'https://youtube.com@evil.com/watch?v=dQw4w9WgXcQ',
        'https://www.youtube.com.evil.com/watch?v=dQw4w9WgXcQ',
        'https://www.youtube.com:8443/watch?v=dQw4w9WgXcQ',
        'https://evil.example.org/watch?v=dQw4w9WgXcQ',
    ];

    for (const bad of blockedUrls) {
        assert.throws(
            () => parseYouTubeInput(bad),
            (err) => err instanceof SSRFError && err.code === 'SSRF_BLOCKED',
            `Expected SSRFError for: ${bad}`
        );
    }

    // Caption track URL validation must reject HTTP and non-allowlisted hosts
    assert.throws(
        () => assertSafeYouTubeUrl('http://www.youtube.com/api/timedtext?v=dQw4w9WgXcQ', { allowCaptionHosts: true }),
        SSRFError
    );
    assert.throws(
        () => assertSafeYouTubeUrl('https://attacker.com/api/timedtext?v=dQw4w9WgXcQ', { allowCaptionHosts: true }),
        SSRFError
    );
    assert.equal(
        assertSafeYouTubeUrl('https://www.youtube.com/api/timedtext?v=dQw4w9WgXcQ&lang=en', {
            allowCaptionHosts: true,
        }).hostname,
        'www.youtube.com'
    );
});

test('Playlist & channel resolution via RSS XML and ytInitialData HTML respects maxVideosPerSource', async () => {
    const sampleRss = `<?xml version="1.0" encoding="UTF-8"?>
      <feed xmlns:yt="http://www.youtube.com/xml/schemas/2015">
        <entry><yt:videoId>vid00000001</yt:videoId></entry>
        <entry><yt:videoId>vid00000002</yt:videoId></entry>
        <entry><yt:videoId>vid00000001</yt:videoId></entry>
      </feed>`;
    assert.deepEqual(extractVideoIdsFromRssXml(sampleRss), ['vid00000001', 'vid00000002']);

    const ytData = {
        contents: {
            items: [
                { playlistVideoRenderer: { videoId: 'vid00000002' } },
                { playlistVideoRenderer: { videoId: 'vid00000003' } },
                { videoRenderer: { videoId: 'vid00000004' } },
            ],
        },
    };
    assert.deepEqual(extractVideoIdsFromYtInitialData(ytData), [
        'vid00000002',
        'vid00000003',
        'vid00000004',
    ]);

    const channelHtml = `<html><head><link rel="canonical" href="https://www.youtube.com/channel/UC1234567890123456789012"></head></html>`;
    assert.equal(extractChannelIdFromHtml(channelHtml), 'UC1234567890123456789012');

    const mockFetch = async (url) => {
        if (url.includes('@TestCreator')) {
            return { ok: true, status: 200, text: async () => channelHtml };
        }
        if (url.includes('feeds/videos.xml?channel_id=UC1234567890123456789012')) {
            return { ok: true, status: 200, text: async () => sampleRss };
        }
        if (url.includes('playlist?list=UU1234567890123456789012')) {
            return {
                ok: true,
                status: 200,
                text: async () => `<script>var ytInitialData = ${JSON.stringify(ytData)};</script>`,
            };
        }
        return { ok: false, status: 404, text: async () => '' };
    };

    const parsed = parseYouTubeInput('https://www.youtube.com/@TestCreator');
    const resolved = await resolveSourceToVideoIds(parsed, {
        maxVideosPerSource: 3,
        fetchImpl: mockFetch,
    });
    assert.deepEqual(resolved, ['vid00000001', 'vid00000002', 'vid00000003']);
});

// ---------------------------------------------------------------------------
// 2. Timedtext XML (<text> and <p>/<s>) & JSON3 Parsing + HTML Entities
// ---------------------------------------------------------------------------

test('decodeHtmlEntities decodes named, numeric, hex, and double-encoded YouTube entities', () => {
    assert.equal(decodeHtmlEntities('We&amp;#39;re &amp;quot;ready&amp;quot; &lt;now&gt; &amp; always!'), 'We\'re "ready" <now> & always!');
    assert.equal(decodeHtmlEntities('Rocket &#x1F680; &mdash; test&#39;s'), 'Rocket \u{1F680} \u2014 test\'s');
});

test('parseTimedtextXml supports both legacy <text> and format-3 <p>/<s> XML', () => {
    const legacyXml = `<?xml version="1.0" encoding="utf-8" ?>
      <transcript>
        <text start="1.36" dur="2.5">We&amp;#39;re no strangers\nto love</text>
        <text start="4.1" dur="3.0">You know the rules &amp; so do I</text>
      </transcript>`;

    const legacySegments = parseTimedtextXml(legacyXml);
    assert.deepEqual(legacySegments, [
        { start: 1.36, duration: 2.5, text: "We're no strangers to love" },
        { start: 4.1, duration: 3, text: 'You know the rules & so do I' },
    ]);

    const format3Xml = `<?xml version="1.0" encoding="utf-8" ?>
      <timedtext format="3">
        <body>
          <p t="1500" d="2200"><s>Hello</s><s t="400"> world&amp;#39;s</s><s t="900"> builders!</s></p>
          <p t="5000" d="1800">Second line</p>
          <p t="7000" d="500">   </p>
        </body>
      </timedtext>`;

    const srv3Segments = parseTimedtext(format3Xml);
    assert.deepEqual(srv3Segments, [
        { start: 1.5, duration: 2.2, text: "Hello world's builders!" },
        { start: 5, duration: 1.8, text: 'Second line' },
    ]);
});

test('parseTimedtextJson3 parses JSON3 events cleanly and infers missing durations', () => {
    const json3 = JSON.stringify({
        wireMagic: 'pb3',
        events: [
            { tStartMs: 0, dDurationMs: 2500, segs: [{ utf8: 'Welcome ' }, { utf8: 'everyone.' }] },
            { tStartMs: 3000, segs: [{ utf8: '\n' }] }, // whitespace-only skipped
            { tStartMs: 3500, segs: [{ utf8: 'Let&#39;s dive in.' }] },
            { tStartMs: 6000, dDurationMs: 2000, segs: [{ utf8: 'Done.' }] },
        ],
    });

    const segments = parseTimedtextJson3(json3);
    assert.deepEqual(segments, [
        { start: 0, duration: 2.5, text: 'Welcome everyone.' },
        { start: 3.5, duration: 2.5, text: "Let's dive in." },
        { start: 6, duration: 2, text: 'Done.' },
    ]);
});

// ---------------------------------------------------------------------------
// 3. Chapters, Alignment, SRT, Word/Token Counts & Clean Markdown
// ---------------------------------------------------------------------------

test('parseChaptersFromDescription & alignTranscriptToChapters align transcript under chapters', () => {
    assert.equal(parseTimestampToSeconds('0:00'), 0);
    assert.equal(parseTimestampToSeconds('02:15'), 135);
    assert.equal(parseTimestampToSeconds('1:05:30'), 3930);
    assert.equal(parseTimestampToSeconds('1:75:00'), null);

    const description = `
Deep dive into production RAG architectures.

Chapters:
0:00 Intro
02:15 - System Architecture
[05:00] Live Demo
1:05:30 Final Q&A

Links:
https://example.com/docs
`;

    const parsedChapters = parseChaptersFromDescription(description, 4500);
    assert.deepEqual(parsedChapters, [
        { title: 'Intro', startSeconds: 0 },
        { title: 'System Architecture', startSeconds: 135 },
        { title: 'Live Demo', startSeconds: 300 },
        { title: 'Final Q&A', startSeconds: 3930 },
    ]);

    const segments = [
        { start: 0, duration: 4, text: 'Welcome to the talk.' },
        { start: 10, duration: 5, text: 'Today we cover RAG.' },
        { start: 135, duration: 5, text: 'Here is the ingestion pipeline.' },
        { start: 142, duration: 4, text: 'We chunk by chapter headings.' },
        { start: 305, duration: 5, text: 'Now let us run the demo.' },
        { start: 3940, duration: 6, text: 'Thanks for your questions!' },
    ];

    const aligned = alignTranscriptToChapters(segments, parsedChapters);
    assert.equal(aligned.length, 4);
    assert.equal(aligned[0].title, 'Intro');
    assert.match(aligned[0].text, /Welcome to the talk\./);
    assert.match(aligned[0].text, /Today we cover RAG\./);
    assert.equal(aligned[1].title, 'System Architecture');
    assert.match(aligned[1].text, /ingestion pipeline/);
    assert.equal(aligned[2].title, 'Live Demo');
    assert.match(aligned[2].text, /run the demo/);
    assert.equal(aligned[3].title, 'Final Q&A');
    assert.match(aligned[3].text, /Thanks for your questions!/);

    // Pre-chapter segments preserved with implicit Intro when first chapter starts > 0
    const lateAligned = alignTranscriptToChapters(
        [
            { start: 5, duration: 3, text: 'Opening teaser.' },
            { start: 30, duration: 4, text: 'Part one starts.' },
            { start: 90, duration: 4, text: 'Part two starts.' },
        ],
        [
            { title: 'Part One', startSeconds: 30 },
            { title: 'Part Two', startSeconds: 90 },
        ]
    );
    assert.equal(lateAligned.length, 3);
    assert.equal(lateAligned[0].title, 'Intro');
    assert.equal(lateAligned[0].startSeconds, 0);
    assert.equal(lateAligned[0].text, 'Opening teaser.');
});

test('formatSrt generates valid SubRip timestamps and blocks', () => {
    assert.equal(formatSrtTimestamp(0), '00:00:00,000');
    assert.equal(formatSrtTimestamp(1.36), '00:00:01,360');
    assert.equal(formatSrtTimestamp(3661.5), '01:01:01,500');

    const srt = formatSrt([
        { start: 1.36, duration: 1.68, text: 'First subtitle line' },
        { start: 65.25, duration: 2.75, text: 'Second subtitle line' },
    ]);
    assert.equal(
        srt,
        '1\n00:00:01,360 --> 00:00:03,040\nFirst subtitle line\n\n2\n00:01:05,250 --> 00:01:08,000\nSecond subtitle line'
    );
});

test('countWordsAndTokens and buildCleanMarkdown handle English, CJK, frontmatter, and chapters', () => {
    const enStats = countWordsAndTokens('Hello world this is a test.');
    assert.equal(enStats.wordCount, 6);
    assert.equal(enStats.estimatedTokens, 8);

    const cjkStats = countWordsAndTokens('你好世界 AI 模型');
    assert.equal(cjkStats.wordCount, 7); // 4 CJK chars + "AI" + 2 CJK chars = 7
    assert.ok(cjkStats.estimatedTokens >= 10);

    const md = buildCleanMarkdown({
        videoId: 'dQw4w9WgXcQ',
        url: 'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
        title: 'Talk: "Clean RAG" Architecture',
        channelName: 'Tech Channel',
        channelId: 'UC1234567890123456789012',
        durationSeconds: 305,
        publishDate: '2026-01-15',
        viewCount: 12000,
        selectedLanguage: 'en',
        isAutoGenerated: false,
        wordCount: 42,
        estimatedTokens: 56,
        chapters: [
            { title: 'Intro', startSeconds: 0, text: 'Welcome everyone.' },
            { title: 'Architecture', startSeconds: 135, text: 'Here is the diagram.' },
        ],
        fullText: 'Welcome everyone.\n\nHere is the diagram.',
    });

    assert.match(md, /^---\nvideoId: "dQw4w9WgXcQ"/);
    assert.match(md, /title: "Talk: \\"Clean RAG\\" Architecture"/);
    assert.match(md, /## 0:00 Intro\n\nWelcome everyone\./);
    assert.match(md, /## 2:15 Architecture\n\nHere is the diagram\./);
});

// ---------------------------------------------------------------------------
// 4. Language Fallback Selection
// ---------------------------------------------------------------------------

test('selectCaptionTrack respects priority list, manual over ASR preference, prefix matching, and includeAutoGenerated', () => {
    const tracks = normalizeCaptionTracks({
        captions: {
            playerCaptionsTracklistRenderer: {
                captionTracks: [
                    { languageCode: 'en', kind: 'asr', name: { simpleText: 'English (auto)' }, baseUrl: 'https://www.youtube.com/api/timedtext?lang=en&kind=asr' },
                    { languageCode: 'en-US', name: { simpleText: 'English (US)' }, baseUrl: 'https://www.youtube.com/api/timedtext?lang=en-US' },
                    { languageCode: 'zh-Hans', name: { simpleText: 'Chinese (Simplified)' }, baseUrl: 'https://www.youtube.com/api/timedtext?lang=zh-Hans' },
                    { languageCode: 'ja', kind: 'asr', name: { simpleText: 'Japanese (auto)' }, baseUrl: 'https://www.youtube.com/api/timedtext?lang=ja&kind=asr' },
                ],
            },
        },
    });

    // Requesting ["en-US", "en"] picks manual en-US
    const pick1 = selectCaptionTrack(tracks, ['en-US', 'en'], true);
    assert.equal(pick1.languageCode, 'en-US');
    assert.equal(pick1.isAutoGenerated, false);

    // Requesting ["en"] with includeAutoGenerated=false skips en ASR and prefix-matches manual en-US!
    const pick2 = selectCaptionTrack(tracks, ['en'], false);
    assert.equal(pick2.languageCode, 'en-US');
    assert.equal(pick2.isAutoGenerated, false);

    // Requesting ["fr", "zh-CN"] prefix-matches manual zh-Hans
    const pick3 = selectCaptionTrack(tracks, ['fr', 'zh-CN'], true);
    assert.equal(pick3.languageCode, 'zh-Hans');

    // Only ASR tracks with includeAutoGenerated=false returns null
    const asrOnly = tracks.filter((t) => t.isAutoGenerated);
    assert.equal(selectCaptionTrack(asrOnly, ['en'], false), null);
    assert.equal(selectCaptionTrack(asrOnly, ['en'], true).languageCode, 'en');
});

// ---------------------------------------------------------------------------
// 5. Resilient Multi-Strategy Extraction & PPE Charging
// ---------------------------------------------------------------------------

test('extractVideoTranscript falls back from empty watch-page timedtext to InnerTube ANDROID while preserving watch-page publishDate', async () => {
    const watchPlayerResponse = {
        playabilityStatus: { status: 'OK' },
        videoDetails: {
            videoId: 'testVid0001',
            title: 'Production RAG Deep Dive',
            author: 'AI Engineering',
            channelId: 'UCaaaaaaaaaaaaaaaaaaaaaa',
            lengthSeconds: '420',
            viewCount: '98765',
            shortDescription: '0:00 Intro\n01:00 Pipeline\n',
        },
        microformat: {
            playerMicroformatRenderer: {
                publishDate: '2026-03-01',
            },
        },
        captions: {
            playerCaptionsTracklistRenderer: {
                captionTracks: [
                    {
                        languageCode: 'en',
                        name: { simpleText: 'English' },
                        baseUrl: 'https://www.youtube.com/api/timedtext?v=testVid0001&lang=en&src=web',
                    },
                ],
            },
        },
    };

    const androidPlayerResponse = {
        playabilityStatus: { status: 'OK' },
        videoDetails: watchPlayerResponse.videoDetails,
        // Android response omits microformat.publishDate (real YouTube behavior!)
        captions: {
            playerCaptionsTracklistRenderer: {
                captionTracks: [
                    {
                        languageCode: 'en',
                        name: { simpleText: 'English' },
                        baseUrl: 'https://www.youtube.com/api/timedtext?v=testVid0001&lang=en&src=android',
                    },
                ],
            },
        },
    };

    const mockFetch = async (url, opts = {}) => {
        if (url.includes('/watch?v=testVid0001')) {
            return {
                ok: true,
                status: 200,
                text: async () =>
                    `<html><script>"INNERTUBE_API_KEY":"TEST_KEY"; var ytInitialPlayerResponse = ${JSON.stringify(watchPlayerResponse)};</script></html>`,
            };
        }
        if (url.includes('src=web')) {
            // Simulate YouTube returning empty 200 body for web timedtext URLs
            return { ok: true, status: 200, text: async () => '' };
        }
        if (url.includes('/youtubei/v1/player')) {
            const body = JSON.parse(opts.body);
            if (body.context.client.clientName === 'ANDROID') {
                return { ok: true, status: 200, json: async () => androidPlayerResponse };
            }
        }
        if (url.includes('src=android')) {
            return {
                ok: true,
                status: 200,
                text: async () =>
                    JSON.stringify({
                        events: [
                            { tStartMs: 0, dDurationMs: 3000, segs: [{ utf8: 'Welcome to RAG.' }] },
                            { tStartMs: 65000, dDurationMs: 4000, segs: [{ utf8: 'Now the pipeline.' }] },
                        ],
                    }),
            };
        }
        return { ok: false, status: 404, text: async () => '' };
    };

    const record = await extractVideoTranscript('testVid0001', {
        languages: ['en'],
        includeSrt: true,
        includeSegments: true,
        fetchImpl: mockFetch,
    });

    assert.equal(record.videoId, 'testVid0001');
    assert.equal(record.publishDate, '2026-03-01');
    assert.equal(record.extractionStrategy, 'innertube-android');
    assert.equal(record.selectedLanguage, 'en');
    assert.equal(record.isAutoGenerated, false);
    assert.equal(record.chapters.length, 2);
    assert.equal(record.chapters[0].title, 'Intro');
    assert.equal(record.chapters[1].title, 'Pipeline');
    assert.match(record.srt, /00:00:00,000 --> 00:00:03,000/);
    assert.equal(record.segments.length, 2);
    assert.match(record.markdown, /## 1:00 Pipeline/);
});

test('executeActor charges PPE video-transcribed ($0.0025) only for succeeded videos and stops on budget cap', async () => {
    const makeVideoFetch = () => async (url) => {
        if (url.includes('/watch?v=vidFail0000')) {
            return {
                ok: true,
                status: 200,
                text: async () =>
                    `<html><script>var ytInitialPlayerResponse = {"playabilityStatus":{"status":"ERROR","reason":"Video unavailable"}};</script></html>`,
            };
        }
        if (url.includes('/youtubei/v1/player')) {
            return {
                ok: true,
                status: 200,
                json: async () => ({ playabilityStatus: { status: 'ERROR', reason: 'Unavailable' } }),
            };
        }
        const match = url.match(/v=([a-zA-Z0-9_-]{11})/);
        const vid = match ? match[1] : 'vidGood0001';
        if (url.includes('/watch?')) {
            const pr = {
                playabilityStatus: { status: 'OK' },
                videoDetails: {
                    videoId: vid,
                    title: `Video ${vid}`,
                    author: 'Channel',
                    channelId: 'UCbbbbbbbbbbbbbbbbbbbbbb',
                    lengthSeconds: '60',
                    viewCount: '100',
                    shortDescription: 'Simple description',
                },
                captions: {
                    playerCaptionsTracklistRenderer: {
                        captionTracks: [
                            {
                                languageCode: 'en',
                                name: { simpleText: 'English' },
                                baseUrl: `https://www.youtube.com/api/timedtext?v=${vid}&lang=en`,
                            },
                        ],
                    },
                },
            };
            return {
                ok: true,
                status: 200,
                text: async () => `<script>var ytInitialPlayerResponse = ${JSON.stringify(pr)};</script>`,
            };
        }
        if (url.includes('/api/timedtext')) {
            return {
                ok: true,
                status: 200,
                text: async () => `<transcript><text start="0" dur="3">Hello from ${vid}</text></transcript>`,
            };
        }
        return { ok: false, status: 404, text: async () => '' };
    };

    // 1. 2 valid videos + 1 failed video -> charges exactly 2 * $0.0025 = $0.005
    const run1 = await executeActor({
        forceStandalone: true,
        inMemoryOnly: true,
        inputOverride: {
            urls: ['vidGood0001', 'vidFail0000', 'vidGood0002'],
            includeSegments: false,
            includeSrt: false,
            concurrency: 1,
        },
        fetchImpl: makeVideoFetch(),
    });

    assert.equal(run1.result.summary.videosResolved, 3);
    assert.equal(run1.result.summary.videosTranscribed, 2);
    assert.equal(run1.result.summary.videosFailed, 1);
    assert.equal(run1.billing.byEvent['video-transcribed'].count, 2);
    assert.equal(run1.billing.totalChargedUsd, 0.005);
    assert.equal(run1.datasetItems.length, 2);
    assert.equal(run1.datasetItems[0].segments, undefined);
    assert.equal(run1.datasetItems[0].srt, undefined);

    // 2. SDK v3 delegation + charge limit reached stops cleanly
    const sdkCalls = [];
    const mockSdkActor = {
        init: async () => sdkCalls.push('init'),
        getInput: async () => ({
            urls: ['vidGood0001', 'vidGood0002', 'vidGood0003'],
            concurrency: 1,
            proxyConfiguration: { useApifyProxy: false },
        }),
        createProxyConfiguration: async () => ({ newUrl: async () => null }),
        pushData: async (items) => sdkCalls.push(`push:${items.length}`),
        setValue: async (k) => sdkCalls.push(`set:${k}`),
        charge: async ({ eventName, count }) => {
            sdkCalls.push(`charge:${eventName}:${count}`);
            return { eventChargeLimitReached: true };
        },
        exit: async () => sdkCalls.push('exit'),
    };

    const run2 = await executeActor({
        inMemoryOnly: true,
        sdkActorOverride: mockSdkActor,
        fetchImpl: makeVideoFetch(),
    });

    assert.equal(run2.runtimeMode, 'apify-sdk');
    assert.equal(run2.result.summary.videosTranscribed, 1);
    assert.equal(run2.result.summary.chargeLimitReached, true);
    assert.ok(sdkCalls.includes('init'));
    assert.ok(sdkCalls.includes('charge:video-transcribed:1'));
    assert.ok(sdkCalls.includes('exit'));

    // 3. Reject empty input cleanly
    await assert.rejects(() => runYouTubeTranscriptBatch({ urls: [] }), InputValidationError);
});
