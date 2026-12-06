import {
    clampInt,
    decodeHtmlEntities,
    fetchJsonSafe,
    fetchTextSafe,
    formatIsoNow,
    normalizeOutputFormat,
    sanitizeText,
} from './http_utils.js';

export const ARXIV_OPENALEX_INTEL_SCHEMA = {
    name: 'arxiv_openalex_intel_mcp',
    title: 'Technical Literature & Prior-Art Intelligence (OpenAlex + arXiv)',
    description: 'Search and synthesize technical papers and prior art across OpenAlex and arXiv APIs: citation velocity, top institutions, open-access PDF links, deduplicated abstracts, and an LLM-ready prior-art Markdown brief.',
    priceUsd: '0.04',
    category: 'research',
    tags: ['arxiv', 'openalex', 'research', 'prior-art', 'citations', 'academic', 'ai-papers', 'mcp'],
    exampleInput: {
        query: 'retrieval augmented generation',
        maxResults: 8,
        fromYear: 2023,
        sortBy: 'citations',
        outputFormat: 'mcp_markdown',
    },
    inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['query'],
        properties: {
            query: {
                type: 'string',
                description: 'Technical research topic, keywords, or prior-art query (e.g. "speculative decoding LLM").',
                minLength: 2,
                maxLength: 200,
            },
            maxResults: {
                type: 'integer',
                description: 'Maximum deduplicated papers to return (1-25).',
                minimum: 1,
                maximum: 25,
                default: 10,
            },
            fromYear: {
                type: 'integer',
                description: 'Optional minimum publication year filter (e.g. 2022).',
                minimum: 1950,
                maximum: 2100,
            },
            sortBy: {
                type: 'string',
                enum: ['relevance', 'citations', 'recent'],
                default: 'relevance',
            },
            sources: {
                type: 'array',
                description: 'Sources to query: subset of ["openalex", "arxiv"].',
                items: { type: 'string', enum: ['openalex', 'arxiv'] },
                default: ['openalex', 'arxiv'],
            },
            outputFormat: {
                type: 'string',
                enum: ['json', 'mcp_markdown', 'both'],
                default: 'mcp_markdown',
            },
        },
    },
    outputSchema: {
        type: 'object',
        required: ['generatedAt', 'query', 'papers', 'topInstitutions', 'citationVelocity', 'summary'],
        properties: {
            generatedAt: { type: 'string', format: 'date-time' },
            query: { type: 'string' },
            papers: { type: 'array', items: { type: 'object' } },
            topInstitutions: { type: 'array', items: { type: 'object' } },
            citationVelocity: { type: 'object' },
            sourceStatus: { type: 'object' },
            markdown: { type: ['string', 'null'] },
            summary: {
                type: 'object',
                properties: {
                    totalPapers: { type: 'integer' },
                    openAlexCount: { type: 'integer' },
                    arxivCount: { type: 'integer' },
                    openAccessCount: { type: 'integer' },
                    totalCitations: { type: 'integer' },
                    avgCitationsPerYear: { type: 'number' },
                },
            },
        },
    },
};

export function reconstructOpenAlexAbstract(invertedIndex, maxWords = 60) {
    if (!invertedIndex || typeof invertedIndex !== 'object') return null;
    const pairs = [];
    for (const [word, positions] of Object.entries(invertedIndex)) {
        if (!Array.isArray(positions)) continue;
        for (const pos of positions) {
            if (Number.isInteger(pos) && pos >= 0 && pos < maxWords * 2) {
                pairs.push([pos, word]);
            }
        }
    }
    if (pairs.length === 0) return null;
    pairs.sort((a, b) => a[0] - b[0]);
    const text = pairs.slice(0, maxWords).map((p) => p[1]).join(' ');
    return sanitizeText(text, 340);
}

export function normalizeTitleKey(title) {
    return String(title || '')
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, ' ')
        .trim();
}

export function extractArxivId(rawUrlOrId) {
    const str = String(rawUrlOrId || '');
    const m = str.match(/arxiv\.org\/(?:abs|pdf)\/([0-9]{4}\.[0-9]{4,5}(?:v\d+)?|[a-z-]+\/[0-9]{7}(?:v\d+)?)/i)
        || str.match(/^([0-9]{4}\.[0-9]{4,5})(?:v\d+)?$/i);
    if (!m) return null;
    return m[1].replace(/v\d+$/i, '');
}

export function parseArxivAtomXml(xmlText) {
    const entries = [];
    const entryRegex = /<entry\b[^>]*>([\s\S]*?)<\/entry>/gi;
    let match;

    while ((match = entryRegex.exec(String(xmlText || ''))) !== null) {
        const block = match[1];
        const tag = (name) => {
            const m = block.match(new RegExp(`<${name}\\b[^>]*>([\\s\\S]*?)<\\/${name}>`, 'i'));
            return m ? decodeHtmlEntities(m[1]).trim() : '';
        };

        const rawId = tag('id');
        const arxivId = extractArxivId(rawId);
        const title = sanitizeText(tag('title'), 300);
        if (!title) continue;

        const summary = sanitizeText(tag('summary'), 340);
        const published = tag('published') || null;
        const pubYear = published ? Number.parseInt(published.slice(0, 4), 10) : null;

        const authors = [];
        const authorRe = /<author\b[^>]*>[\s\S]*?<name>([\s\S]*?)<\/name>[\s\S]*?<\/author>/gi;
        let am;
        while ((am = authorRe.exec(block)) !== null) {
            const name = sanitizeText(decodeHtmlEntities(am[1]), 80);
            if (name) authors.push(name);
        }

        const categories = [];
        const catRe = /<category\b[^>]*term="([^"]+)"/gi;
        let cm;
        while ((cm = catRe.exec(block)) !== null) {
            if (cm[1]) categories.push(cm[1]);
        }

        const pdfMatch = block.match(/<link\b[^>]*title="pdf"[^>]*href="([^"]+)"/i)
            || block.match(/<link\b[^>]*href="([^"]+)"[^>]*title="pdf"/i);
        const pdfUrl = pdfMatch?.[1] || (arxivId ? `https://arxiv.org/pdf/${arxivId}.pdf` : null);
        const landingUrl = rawId || (arxivId ? `https://arxiv.org/abs/${arxivId}` : null);

        entries.push({
            id: arxivId ? `arxiv:${arxivId}` : rawId,
            arxivId,
            doi: null,
            title,
            publicationYear: Number.isFinite(pubYear) ? pubYear : null,
            publicationDate: published ? published.slice(0, 10) : null,
            citedByCount: 0,
            citationsPerYear: 0,
            recent2YrCitations: 0,
            authors: authors.slice(0, 8),
            institutions: [],
            venue: 'arXiv',
            categories: [...new Set(categories)].slice(0, 5),
            isOpenAccess: true,
            pdfUrl,
            landingUrl,
            abstractSnippet: summary || null,
            sources: ['arxiv'],
        });
    }

    return entries;
}

function normalizeOpenAlexWork(work, currentYear) {
    const title = sanitizeText(work?.display_name || work?.title || '', 300);
    if (!title) return null;

    const pubYear = Number.isInteger(work?.publication_year) ? work.publication_year : null;
    const citedByCount = Number.isFinite(Number(work?.cited_by_count)) ? Number(work.cited_by_count) : 0;
    const ageYears = pubYear ? Math.max(1, currentYear - pubYear + 1) : 1;
    const citationsPerYear = Number((citedByCount / ageYears).toFixed(2));

    const countsByYear = Array.isArray(work?.counts_by_year) ? work.counts_by_year : [];
    const recent2YrCitations = countsByYear
        .filter((c) => Number(c.year) >= currentYear - 1)
        .reduce((sum, c) => sum + Number(c.cited_by_count || 0), 0);

    const authors = [];
    const institutions = new Set();
    for (const auth of (work?.authorships || [])) {
        const name = auth?.author?.display_name;
        if (name) authors.push(name);
        for (const inst of (auth?.institutions || [])) {
            if (inst?.display_name) institutions.add(inst.display_name);
        }
    }

    const primaryLoc = work?.primary_location || {};
    const bestOaLoc = work?.best_oa_location || {};
    const pdfUrl = bestOaLoc.pdf_url || primaryLoc.pdf_url || work?.open_access?.oa_url || null;
    const landingUrl = primaryLoc.landing_page_url || work?.doi || work?.id || null;
    const arxivId = extractArxivId(landingUrl) || extractArxivId(pdfUrl);

    return {
        id: work?.id || null,
        arxivId,
        doi: work?.doi || null,
        title,
        publicationYear: pubYear,
        publicationDate: work?.publication_date || null,
        citedByCount,
        citationsPerYear,
        recent2YrCitations,
        authors: authors.slice(0, 8),
        institutions: [...institutions].slice(0, 6),
        venue: primaryLoc?.source?.display_name || null,
        categories: (work?.topics || work?.concepts || [])
            .map((t) => t?.display_name)
            .filter(Boolean)
            .slice(0, 4),
        isOpenAccess: Boolean(work?.open_access?.is_oa || pdfUrl),
        pdfUrl,
        landingUrl,
        abstractSnippet: reconstructOpenAlexAbstract(work?.abstract_inverted_index),
        sources: ['openalex'],
    };
}

function mergePapers(openAlexPapers, arxivPapers, { fromYear, sortBy, maxResults }) {
    const byKey = new Map();
    const byArxiv = new Map();

    const addOrMerge = (paper) => {
        if (fromYear && paper.publicationYear && paper.publicationYear < fromYear) {
            return;
        }
        const titleKey = normalizeTitleKey(paper.title);
        const existing = (paper.arxivId && byArxiv.get(paper.arxivId)) || byKey.get(titleKey);
        if (!existing) {
            const copy = { ...paper, sources: [...paper.sources] };
            byKey.set(titleKey, copy);
            if (copy.arxivId) byArxiv.set(copy.arxivId, copy);
            return;
        }

        // Merge complementary fields
        for (const s of paper.sources) {
            if (!existing.sources.includes(s)) existing.sources.push(s);
        }
        if (!existing.pdfUrl && paper.pdfUrl) existing.pdfUrl = paper.pdfUrl;
        if (!existing.abstractSnippet && paper.abstractSnippet) existing.abstractSnippet = paper.abstractSnippet;
        if (!existing.arxivId && paper.arxivId) existing.arxivId = paper.arxivId;
        if (paper.citedByCount > existing.citedByCount) {
            existing.citedByCount = paper.citedByCount;
            existing.citationsPerYear = paper.citationsPerYear;
            existing.recent2YrCitations = paper.recent2YrCitations;
        }
        if (existing.institutions.length === 0 && paper.institutions.length > 0) {
            existing.institutions = paper.institutions;
        }
        existing.isOpenAccess = existing.isOpenAccess || paper.isOpenAccess;
    };

    for (const p of openAlexPapers) addOrMerge(p);
    for (const p of arxivPapers) addOrMerge(p);

    const merged = [...byKey.values()];
    if (sortBy === 'citations') {
        merged.sort((a, b) => (b.citedByCount - a.citedByCount) || ((b.publicationYear || 0) - (a.publicationYear || 0)));
    } else if (sortBy === 'recent') {
        merged.sort((a, b) => String(b.publicationDate || b.publicationYear || '').localeCompare(String(a.publicationDate || a.publicationYear || '')));
    }

    return merged.slice(0, maxResults);
}

function buildMarkdownBrief(result) {
    const lines = [
        `# Technical Literature & Prior-Art Brief: "${result.query}"`,
        '',
        `- **Generated At**: ${result.generatedAt}`,
        `- **Total Deduplicated Papers**: ${result.summary.totalPapers} (OpenAlex: ${result.summary.openAlexCount}, arXiv: ${result.summary.arxivCount})`,
        `- **Open-Access PDFs Available**: ${result.summary.openAccessCount}/${result.summary.totalPapers}`,
        `- **Total Citations**: ${result.summary.totalCitations.toLocaleString('en-US')} (Avg Velocity: ${result.summary.avgCitationsPerYear} cites/yr)`,
        '',
    ];

    if (result.topInstitutions.length > 0) {
        const instList = result.topInstitutions.slice(0, 6)
            .map((i) => `${i.institution} (${i.paperCount} papers, ${i.totalCitations} cites)`)
            .join(' · ');
        lines.push(`- **Top Institutions**: ${instList}`, '');
    }

    lines.push(
        '## Key Papers & Prior Art',
        '',
        '| Year | Title | Citations | Velocity | Sources | Open PDF |',
        '| --- | --- | --- | --- | --- | --- |'
    );

    for (const p of result.papers) {
        const titleShort = sanitizeText(p.title, 72);
        const pdfLink = p.pdfUrl ? `[PDF](${p.pdfUrl})` : (p.landingUrl ? `[Link](${p.landingUrl})` : 'n/a');
        lines.push(`| ${p.publicationYear || 'n/a'} | ${titleShort} | ${p.citedByCount} | ${p.citationsPerYear}/yr | ${p.sources.join('+')} | ${pdfLink} |`);
    }

    for (const p of result.papers.slice(0, 5)) {
        lines.push('', `### ${p.title} (${p.publicationYear || 'n/a'})`);
        if (p.authors.length > 0) lines.push(`- **Authors**: ${p.authors.slice(0, 5).join(', ')}`);
        if (p.institutions.length > 0) lines.push(`- **Institutions**: ${p.institutions.slice(0, 4).join(', ')}`);
        if (p.pdfUrl) lines.push(`- **Open-Access PDF**: ${p.pdfUrl}`);
        if (p.abstractSnippet) lines.push(`- **Summary**: ${p.abstractSnippet}`);
    }

    return lines.join('\n');
}

export async function runArxivOpenAlexIntel(rawInput = {}, { fetchImpl = fetch, nowImpl = Date.now } = {}) {
    const query = String(rawInput.query || '').trim();
    if (!query || query.length < 2) {
        throw new Error('Input requires "query" (string, min 2 chars).');
    }

    const maxResults = clampInt(rawInput.maxResults, 1, 25, 10);
    const fromYear = rawInput.fromYear !== undefined && rawInput.fromYear !== null
        ? clampInt(rawInput.fromYear, 1950, 2100, null)
        : null;
    const sortBy = ['relevance', 'citations', 'recent'].includes(rawInput.sortBy) ? rawInput.sortBy : 'relevance';
    const rawSources = Array.isArray(rawInput.sources) && rawInput.sources.length > 0
        ? rawInput.sources.map((s) => String(s).toLowerCase())
        : ['openalex', 'arxiv'];
    const useOpenAlex = rawSources.includes('openalex');
    const useArxiv = rawSources.includes('arxiv');
    if (!useOpenAlex && !useArxiv) {
        throw new Error('Input "sources" must include at least one of "openalex" or "arxiv".');
    }

    const outputFormat = normalizeOutputFormat(rawInput.outputFormat, 'mcp_markdown');
    const nowMs = typeof nowImpl === 'function' ? nowImpl() : Date.now();
    const currentYear = new Date(nowMs).getUTCFullYear();

    // Build OpenAlex query
    const oaSortMap = {
        relevance: 'relevance_score:desc',
        citations: 'cited_by_count:desc',
        recent: 'publication_date:desc',
    };
    const oaParams = new URLSearchParams({
        search: query,
        'per-page': String(Math.min(25, maxResults)),
        sort: oaSortMap[sortBy],
        mailto: 'research@apify-actor-factory.local',
    });
    if (fromYear) {
        // OpenAlex filter syntax uses strict ">" (not ">=") for publication_year bounds
        oaParams.set('filter', `publication_year:>${fromYear - 1}`);
    }
    const openAlexUrl = `https://api.openalex.org/works?${oaParams.toString()}`;

    // Build arXiv Atom query
    const arxivSort = sortBy === 'recent' ? 'submittedDate' : 'relevance';
    const arxivParams = new URLSearchParams({
        search_query: `all:${query}`,
        start: '0',
        max_results: String(Math.min(20, maxResults)),
        sortBy: arxivSort,
        sortOrder: 'descending',
    });
    const arxivUrl = `https://export.arxiv.org/api/query?${arxivParams.toString()}`;

    const [oaRes, arxivRes] = await Promise.all([
        useOpenAlex
            ? fetchJsonSafe(openAlexUrl, {}, { fetchImpl, timeoutMs: 9000 })
            : Promise.resolve({ ok: false, skipped: true }),
        useArxiv
            ? fetchTextSafe(arxivUrl, { headers: { Accept: 'application/atom+xml, application/xml, text/xml' } }, { fetchImpl, timeoutMs: 9000 })
            : Promise.resolve({ ok: false, skipped: true }),
    ]);

    const openAlexPapers = oaRes.ok && Array.isArray(oaRes.data?.results)
        ? oaRes.data.results.map((w) => normalizeOpenAlexWork(w, currentYear)).filter(Boolean)
        : [];

    const arxivPapers = arxivRes.ok && arxivRes.text
        ? parseArxivAtomXml(arxivRes.text)
        : [];

    const papers = mergePapers(openAlexPapers, arxivPapers, { fromYear, sortBy, maxResults });

    // Aggregate institutions
    const instMap = new Map();
    for (const p of papers) {
        for (const inst of p.institutions) {
            const cur = instMap.get(inst) || { institution: inst, paperCount: 0, totalCitations: 0 };
            cur.paperCount += 1;
            cur.totalCitations += p.citedByCount;
            instMap.set(inst, cur);
        }
    }
    const topInstitutions = [...instMap.values()]
        .sort((a, b) => (b.paperCount - a.paperCount) || (b.totalCitations - a.totalCitations))
        .slice(0, 10);

    const totalCitations = papers.reduce((sum, p) => sum + p.citedByCount, 0);
    const avgCitationsPerYear = papers.length > 0
        ? Number((papers.reduce((sum, p) => sum + p.citationsPerYear, 0) / papers.length).toFixed(2))
        : 0;
    const recent2YrTotal = papers.reduce((sum, p) => sum + p.recent2YrCitations, 0);
    const topVelocityPaper = [...papers].sort((a, b) => b.citationsPerYear - a.citationsPerYear)[0] || null;

    const citationVelocity = {
        totalCitations,
        avgCitationsPerYear,
        recent2YrCitations: recent2YrTotal,
        topVelocityPaper: topVelocityPaper
            ? {
                title: topVelocityPaper.title,
                publicationYear: topVelocityPaper.publicationYear,
                citedByCount: topVelocityPaper.citedByCount,
                citationsPerYear: topVelocityPaper.citationsPerYear,
            }
            : null,
    };

    const sourceStatus = {
        openalex: oaRes.skipped ? 'skipped' : (oaRes.ok ? 'ok' : `error: ${oaRes.error}`),
        arxiv: arxivRes.skipped ? 'skipped' : (arxivRes.ok ? 'ok' : `error: ${arxivRes.error}`),
    };

    const summary = {
        totalPapers: papers.length,
        openAlexCount: openAlexPapers.length,
        arxivCount: arxivPapers.length,
        openAccessCount: papers.filter((p) => p.isOpenAccess).length,
        totalCitations,
        avgCitationsPerYear,
    };

    const result = {
        generatedAt: formatIsoNow(nowImpl),
        query,
        papers,
        topInstitutions,
        citationVelocity,
        sourceStatus,
        summary,
        markdown: null,
    };

    if (outputFormat === 'mcp_markdown' || outputFormat === 'both') {
        result.markdown = buildMarkdownBrief(result);
    }

    return result;
}
