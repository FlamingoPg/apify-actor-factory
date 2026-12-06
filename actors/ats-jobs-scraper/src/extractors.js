/**
 * Deterministic extractors & normalizers for B2B hiring intelligence:
 * - HTML entity decoding + clean HTML -> Markdown & plain text conversion
 * - Remote/Hybrid/Onsite classification
 * - Structured & regex salary parsing
 * - Tech-stack tag extraction
 * - Employment type & ISO date normalization
 */

const NAMED_ENTITIES = Object.freeze({
    amp: '&',
    lt: '<',
    gt: '>',
    quot: '"',
    apos: "'",
    '#39': "'",
    nbsp: ' ',
    ndash: '–',
    mdash: '—',
    rsquo: '’',
    lsquo: '‘',
    rdquo: '”',
    ldquo: '“',
    bull: '•',
    hellip: '…',
    copy: '©',
    reg: '®',
    trade: '™',
    euro: '€',
    pound: '£',
    yen: '¥',
});

export function decodeHtmlEntities(input) {
    if (!input || typeof input !== 'string') return '';
    let result = input;
    // Decode up to 2 passes to handle double-encoded Greenhouse HTML (&amp;lt;p&amp;gt; or &lt;p&gt;)
    for (let pass = 0; pass < 2; pass += 1) {
        const next = result.replace(/&(#x[0-9a-f]+|#\d+|[a-z0-9#]+);/gi, (match, entity) => {
            const lower = entity.toLowerCase();
            if (Object.prototype.hasOwnProperty.call(NAMED_ENTITIES, lower)) {
                return NAMED_ENTITIES[lower];
            }
            if (lower.startsWith('#x')) {
                const code = parseInt(lower.slice(2), 16);
                return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
            }
            if (lower.startsWith('#')) {
                const code = parseInt(lower.slice(1), 10);
                return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : match;
            }
            return match;
        });
        if (next === result) break;
        result = next;
    }
    return result;
}

function stripScriptsAndStyles(html) {
    return html
        .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
        .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '')
        .replace(/<!--[\s\S]*?-->/g, '');
}

export function htmlToMarkdown(rawHtml) {
    if (!rawHtml || typeof rawHtml !== 'string') return '';
    let md = decodeHtmlEntities(rawHtml);
    md = stripScriptsAndStyles(md);

    // Headings
    for (let level = 1; level <= 6; level += 1) {
        const hashes = '#'.repeat(level);
        const re = new RegExp(`<h${level}\\b[^>]*>([\\s\\S]*?)<\\/h${level}>`, 'gi');
        md = md.replace(re, (_, inner) => `\n\n${hashes} ${inner.replace(/<[^>]+>/g, '').trim()}\n\n`);
    }

    // Links
    md = md.replace(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, href, text) => {
        const label = text.replace(/<[^>]+>/g, '').trim();
        const url = href.trim();
        if (!label) return url;
        if (label === url || !/^https?:\/\//i.test(url)) return label;
        return `[${label}](${url})`;
    });

    // Inline emphasis
    md = md.replace(/<(strong|b)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, __, inner) => {
        const t = inner.trim();
        return t ? `**${t}**` : '';
    });
    md = md.replace(/<(em|i)\b[^>]*>([\s\S]*?)<\/\1>/gi, (_, __, inner) => {
        const t = inner.trim();
        return t ? `*${t}*` : '';
    });
    md = md.replace(/<code\b[^>]*>([\s\S]*?)<\/code>/gi, (_, inner) => {
        const t = inner.trim();
        return t ? `\`${t}\`` : '';
    });

    // List items & structural breaks
    md = md.replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => {
        const clean = inner.replace(/<\/?(p|div)\b[^>]*>/gi, ' ').trim();
        return clean ? `\n- ${clean}` : '';
    });
    md = md.replace(/<\/(ul|ol)>/gi, '\n\n');
    md = md.replace(/<br\s*\/?>/gi, '\n');
    md = md.replace(/<\/(p|div|section|article|blockquote|tr)>/gi, '\n\n');
    md = md.replace(/<(hr)\s*\/?>/gi, '\n---\n');

    // Strip any remaining HTML tags
    md = md.replace(/<[^>]+>/g, '');
    md = decodeHtmlEntities(md);

    // Normalize whitespace cleanly
    return md
        .replace(/\r\n/g, '\n')
        .replace(/[ \t]+\n/g, '\n')
        .replace(/\n[ \t]+/g, '\n')
        .replace(/[ \t]{2,}/g, ' ')
        .replace(/\n{3,}/g, '\n\n')
        .trim();
}

export function htmlToText(rawHtml) {
    if (!rawHtml || typeof rawHtml !== 'string') return '';
    let txt = decodeHtmlEntities(rawHtml);
    txt = stripScriptsAndStyles(txt);

    txt = txt
        .replace(/<br\s*\/?>/gi, '\n')
        .replace(/<li\b[^>]*>/gi, '\n• ')
        .replace(/<\/(p|div|section|article|h[1-6]|li|ul|ol|tr|blockquote)>/gi, '\n')
        .replace(/<[^>]+>/g, '');

    txt = decodeHtmlEntities(txt);

    return txt
        .replace(/\r\n/g, '\n')
        .replace(/[ \t]+\n/g, '\n')
        .replace(/\n[ \t]+/g, '\n')
        .replace(/[ \t]{2,}/g, ' ')
        .replace(/\n{3,}/g, '\n\n')
        .trim();
}

export function detectRemoteType({
    title = '',
    location = '',
    workplaceType = '',
    isRemote = null,
    isHybrid = null,
    descriptionText = '',
} = {}) {
    // 1. Explicit ATS boolean flags
    if (isHybrid === true) return 'hybrid';
    if (isRemote === true) return 'remote';

    // 2. Explicit ATS workplaceType field
    const wp = String(workplaceType || '').trim().toLowerCase();
    if (wp) {
        if (wp.includes('hybrid') || wp.includes('flexible')) return 'hybrid';
        if (wp.includes('remote') || wp.includes('distributed') || wp.includes('telecommute')) return 'remote';
        if (wp.includes('on-site') || wp.includes('onsite') || wp.includes('in-office') || wp.includes('office')) return 'onsite';
    }

    // 3. Location & Title signals
    const headerText = `${title || ''} | ${location || ''}`.toLowerCase();
    if (/\bhybrid\b/.test(headerText)) return 'hybrid';
    if (/\b(remote|work from home|wfh|distributed|anywhere)\b/.test(headerText)) return 'remote';
    if (/\b(on-?site|in-?office|in person)\b/.test(headerText)) return 'onsite';

    // 4. Description signals (conservative to avoid false positives)
    const desc = String(descriptionText || '').toLowerCase();
    if (desc) {
        if (/\b(hybrid work|hybrid schedule|hybrid model|hybrid role|days (?:a|per) week in (?:the )?office|days in-?office)\b/.test(desc)) {
            return 'hybrid';
        }
        if (/\b(100% remote|fully remote|remote-first|work remotely from anywhere|remote position|remote role|this is a remote)\b/.test(desc)) {
            return 'remote';
        }
        if (/\b(on-?site role|on-?site position|in-?office role|full-time in (?:our|the) office|must be located in|expected to work on-?site)\b/.test(desc)) {
            return 'onsite';
        }
    }

    // 5. Explicit false flags when no other indicator matched
    if (isRemote === false && isHybrid === false && location) {
        return 'onsite';
    }

    return 'unknown';
}

const CURRENCY_SYMBOL_MAP = Object.freeze({
    '$': 'USD',
    'us$': 'USD',
    'usd': 'USD',
    'ca$': 'CAD',
    'cad': 'CAD',
    'c$': 'CAD',
    'a$': 'AUD',
    'au$': 'AUD',
    'aud': 'AUD',
    '€': 'EUR',
    'eur': 'EUR',
    '£': 'GBP',
    'gbp': 'GBP',
    'chf': 'CHF',
    'sgd': 'SGD',
    's$': 'SGD',
    'inr': 'INR',
    '₹': 'INR',
    'jpy': 'JPY',
    '¥': 'JPY',
    'sek': 'SEK',
    'nok': 'NOK',
    'dkk': 'DKK',
    'pln': 'PLN',
});

function parseNumericAmount(numStr, suffix) {
    if (!numStr) return null;
    const cleaned = String(numStr).replace(/,/g, '').trim();
    const val = Number(cleaned);
    if (!Number.isFinite(val) || val <= 0) return null;
    const isK = typeof suffix === 'string' && suffix.toLowerCase() === 'k';
    return Math.round(isK ? val * 1000 : val);
}

function normalizeCurrency(rawToken) {
    if (!rawToken) return null;
    const key = String(rawToken).trim().toLowerCase();
    return CURRENCY_SYMBOL_MAP[key] || (/^[A-Z]{3}$/.test(rawToken.trim()) ? rawToken.trim().toUpperCase() : null);
}

function isPlausibleSalary(minVal, maxVal, currency, isHourly = false) {
    if (minVal === null && maxVal === null) return false;
    const low = minVal ?? maxVal;
    const high = maxVal ?? minVal;
    if (low <= 0 || high <= 0) return false;
    if (minVal !== null && maxVal !== null && minVal > maxVal) return false;

    if (isHourly) {
        return low >= 10 && high <= 500;
    }

    // Guard against misreading funding ($50M), small fees ($500), or year numbers (2025)
    const highCurrencies = new Set(['INR', 'JPY', 'SEK', 'NOK', 'DKK']);
    const minFloor = highCurrencies.has(currency) ? 100000 : 15000;
    const maxCap = highCurrencies.has(currency) ? 50000000 : 2000000;
    return low >= minFloor && high <= maxCap;
}

/**
 * Extract structured salary fields from ATS compensation metadata or job description text.
 */
export function extractSalary({ structured = null, title = '', descriptionText = '' } = {}) {
    // 1. Check structured compensation first (Ashby, Lever, etc.)
    if (structured && typeof structured === 'object') {
        const minVal = typeof structured.min === 'number' && Number.isFinite(structured.min) && structured.min > 0
            ? Math.round(structured.min)
            : null;
        const maxVal = typeof structured.max === 'number' && Number.isFinite(structured.max) && structured.max > 0
            ? Math.round(structured.max)
            : null;
        const currency = normalizeCurrency(structured.currency) || (minVal || maxVal ? 'USD' : null);
        const raw = typeof structured.raw === 'string' && structured.raw.trim()
            ? structured.raw.trim()
            : (minVal || maxVal
                ? `${currency || ''} ${minVal ? minVal.toLocaleString('en-US') : ''}${minVal && maxVal ? ' - ' : ''}${maxVal ? maxVal.toLocaleString('en-US') : ''}`.trim()
                : null);

        if (minVal !== null || maxVal !== null) {
            return {
                salaryMin: minVal,
                salaryMax: maxVal,
                salaryCurrency: currency,
                salaryRaw: raw,
            };
        }
        // If structured only had a raw summary string (e.g., Ashby compensationTierSummary), parse it first!
        if (raw) {
            const parsedFromSummary = extractSalaryFromText(raw);
            if (parsedFromSummary.salaryMin !== null || parsedFromSummary.salaryMax !== null) {
                return {
                    ...parsedFromSummary,
                    salaryRaw: raw,
                };
            }
        }
    }

    // 2. Fall back to regex extraction over title + description
    const combined = `${title || ''}\n${descriptionText || ''}`;
    return extractSalaryFromText(combined);
}

export function extractSalaryFromText(text) {
    if (!text || typeof text !== 'string') {
        return { salaryMin: null, salaryMax: null, salaryCurrency: null, salaryRaw: null };
    }

    // Pattern A: Currency symbol/code range e.g. "$180,000 - $240,000", "$180k–$240k USD", "EUR 80,000 to 110,000", "£70k - £95k"
    const rangeRegex = /(US\$|CA\$|AU\$|A\$|C\$|S\$|USD|EUR|GBP|CAD|AUD|CHF|SGD|INR|JPY|[\$€£₹¥])\s?(\d{2,3}(?:,\d{3})+|\d{2,4}(?:\.\d+)?)\s?([kK])?\s*(?:-|–|—|to)\s*(?:US\$|CA\$|AU\$|A\$|C\$|S\$|USD|EUR|GBP|CAD|AUD|CHF|SGD|INR|JPY|[\$€£₹¥])?\s?(\d{2,3}(?:,\d{3})+|\d{2,4}(?:\.\d+)?)\s?([kK])?(?:\s*(USD|EUR|GBP|CAD|AUD|CHF|SGD|INR|JPY))?(?:\s*(?:\/|\bper\b)\s*(hour|hr|year|yr|annum))?/gi;

    let match;
    while ((match = rangeRegex.exec(text)) !== null) {
        const [fullMatch, curPrefix, rawMin, minK, rawMax, maxK, curSuffix, period] = match;
        // Skip if immediately followed by M/B/million/billion (e.g. "$100M - $200M funding")
        const trailing = text.slice(match.index + fullMatch.length, match.index + fullMatch.length + 12);
        if (/^\s*(?:m\b|b\b|million|billion)/i.test(trailing)) continue;

        const currency = normalizeCurrency(curSuffix) || normalizeCurrency(curPrefix) || 'USD';
        const effectiveMinK = minK || (!rawMin.includes(',') && maxK ? maxK : '');
        const minVal = parseNumericAmount(rawMin, effectiveMinK);
        const maxVal = parseNumericAmount(rawMax, maxK);
        const isHourly = Boolean(period && /^(hour|hr)$/i.test(period));

        if (isPlausibleSalary(minVal, maxVal, currency, isHourly)) {
            return {
                salaryMin: minVal,
                salaryMax: maxVal,
                salaryCurrency: currency,
                salaryRaw: fullMatch.replace(/\s+/g, ' ').trim(),
            };
        }
    }

    // Pattern B: Numeric range followed by explicit currency code e.g. "120,000 - 160,000 USD" or "85k - 110k EUR"
    const suffixRangeRegex = /\b(\d{2,3}(?:,\d{3})+|\d{2,3})\s?([kK])?\s*(?:-|–|—|to)\s*(\d{2,3}(?:,\d{3})+|\d{2,3})\s?([kK])?\s*(USD|EUR|GBP|CAD|AUD|CHF|SGD|INR|JPY)\b/g;
    while ((match = suffixRangeRegex.exec(text)) !== null) {
        const [fullMatch, rawMin, minK, rawMax, maxK, curCode] = match;
        const currency = normalizeCurrency(curCode);
        const effectiveMinK = minK || (!rawMin.includes(',') && maxK ? maxK : '');
        const minVal = parseNumericAmount(rawMin, effectiveMinK);
        const maxVal = parseNumericAmount(rawMax, maxK);
        if (isPlausibleSalary(minVal, maxVal, currency, false)) {
            return {
                salaryMin: minVal,
                salaryMax: maxVal,
                salaryCurrency: currency,
                salaryRaw: fullMatch.replace(/\s+/g, ' ').trim(),
            };
        }
    }

    // Pattern C: Single explicit annual salary near compensation keywords e.g. "Base salary: $195,000"
    const singleRegex = /(?:salary|compensation|pay|ote|base)[^.\n]{0,40}?(US\$|CA\$|AU\$|A\$|C\$|S\$|USD|EUR|GBP|CAD|AUD|CHF|[\$€£])\s?(\d{2,3}(?:,\d{3})+|\d{2,3}[kK])(?:\s*(USD|EUR|GBP|CAD|AUD|CHF))?/gi;
    while ((match = singleRegex.exec(text)) !== null) {
        const [, curPrefix, rawAmt, curSuffix] = match;
        const isK = rawAmt.toLowerCase().endsWith('k');
        const numPart = isK ? rawAmt.slice(0, -1) : rawAmt;
        const currency = normalizeCurrency(curSuffix) || normalizeCurrency(curPrefix) || 'USD';
        const val = parseNumericAmount(numPart, isK ? 'k' : '');
        if (isPlausibleSalary(val, val, currency, false)) {
            return {
                salaryMin: val,
                salaryMax: val,
                salaryCurrency: currency,
                salaryRaw: `${curPrefix}${rawAmt}${curSuffix ? ` ${curSuffix}` : ''}`.trim(),
            };
        }
    }

    return { salaryMin: null, salaryMax: null, salaryCurrency: null, salaryRaw: null };
}

/**
 * Curated B2B tech-stack taxonomy with precision word-boundary patterns
 * to prevent false positives (e.g. "Go" in "go to market", "Java" in "JavaScript").
 */
const TECH_STACK_RULES = [
    // Languages
    ['TypeScript', /\btypescript\b/i],
    ['JavaScript', /\bjavascript\b/i],
    ['Python', /\bpython\b/i],
    ['Rust', /\brust\b/i],
    ['Go', /\b(?:golang|go\s+programming|go\s+developer|go\s+engineer|go\/|\/go\b|in\s+go\b|with\s+go\b)\b/i],
    ['Java', /\bjava\b(?!\s*script)/i],
    ['Kotlin', /\bkotlin\b/i],
    ['Scala', /\bscala\b/i],
    ['C++', /(?:^|[\s(,/;])c\+\+(?=$|[\s),/;:.])/i],
    ['C#', /(?:^|[\s(,/;])c#(?=$|[\s),/;:.])/i],
    ['Ruby', /\bruby\b/i],
    ['PHP', /\bphp\b/i],
    ['Swift', /\bswift\b/i],
    ['Elixir', /\belixir\b/i],
    ['SQL', /\bsql\b/i],
    ['GraphQL', /\bgraphql\b/i],
    ['Solidity', /\bsolidity\b/i],
    ['WebAssembly', /\b(?:webassembly|wasm)\b/i],

    // Frontend & Mobile
    ['React', /\breact(?:\.?js)?\b/i],
    ['Next.js', /\bnext\.?js\b/i],
    ['Vue', /\bvue(?:\.?js)?\b/i],
    ['Angular', /\bangular\b/i],
    ['Svelte', /\bsvelte(?:kit)?\b/i],
    ['Tailwind CSS', /\btailwind(?:\s*css)?\b/i],
    ['React Native', /\breact\s+native\b/i],
    ['Flutter', /\bflutter\b/i],
    ['iOS', /\bios\b/],
    ['Android', /\bandroid\b/i],

    // Backend & APIs
    ['Node.js', /\bnode\.?js\b/i],
    ['Django', /\bdjango\b/i],
    ['FastAPI', /\bfastapi\b/i],
    ['Flask', /\bflask\b/i],
    ['Ruby on Rails', /\b(?:ruby on rails|rails)\b/i],
    ['Spring Boot', /\bspring\s*boot\b/i],
    ['gRPC', /\bgrpc\b/i],
    ['REST API', /\brest(?:ful)?\s+apis?\b/i],

    // Databases & Data Engineering
    ['PostgreSQL', /\b(?:postgresql|postgres)\b/i],
    ['MySQL', /\bmysql\b/i],
    ['MongoDB', /\bmongodb\b/i],
    ['Redis', /\bredis\b/i],
    ['Elasticsearch', /\belasticsearch\b/i],
    ['ClickHouse', /\bclickhouse\b/i],
    ['DynamoDB', /\bdynamodb\b/i],
    ['Snowflake', /\bsnowflake\b/i],
    ['Databricks', /\bdatabricks\b/i],
    ['BigQuery', /\bbigquery\b/i],
    ['Kafka', /\b(?:apache\s+)?kafka\b/i],
    ['RabbitMQ', /\brabbitmq\b/i],
    ['Apache Spark', /\b(?:apache\s+)?spark\b/i],
    ['Airflow', /\b(?:apache\s+)?airflow\b/i],
    ['dbt', /\bdbt\b/],
    ['DuckDB', /\bduckdb\b/i],

    // Cloud, DevOps & Observability
    ['AWS', /\b(?:aws|amazon web services)\b/i],
    ['GCP', /\b(?:gcp|google cloud(?: platform)?)\b/i],
    ['Azure', /\b(?:microsoft\s+)?azure\b/i],
    ['Cloudflare', /\bcloudflare\b/i],
    ['Docker', /\bdocker\b/i],
    ['Kubernetes', /\b(?:kubernetes|k8s)\b/i],
    ['Terraform', /\bterraform\b/i],
    ['Ansible', /\bansible\b/i],
    ['Linux', /\blinux\b/i],
    ['GitHub Actions', /\bgithub\s+actions\b/i],
    ['Datadog', /\bdatadog\b/i],
    ['Prometheus', /\bprometheus\b/i],
    ['Grafana', /\bgrafana\b/i],
    ['OpenTelemetry', /\bopentelemetry\b/i],

    // AI / ML / Infra
    ['PyTorch', /\bpytorch\b/i],
    ['TensorFlow', /\btensorflow\b/i],
    ['JAX', /\bjax\b/i],
    ['CUDA', /\bcuda\b/i],
    ['LLM', /\bllms?\b/i],
    ['RAG', /\brag\b/],
    ['LangChain', /\blangchain\b/i],
    ['Hugging Face', /\bhugging\s*face\b/i],
    ['OpenAI', /\bopenai\b/i],
    ['Ray', /\bray\s+(?:cluster|serve|train|core|distributed)\b/i],
    ['vLLM', /\bvllm\b/i],
    ['Triton', /\btriton\b/i],
    ['scikit-learn', /\bscikit-?learn\b/i],
    ['MLOps', /\bmlops\b/i],
    ['MCP', /\b(?:model context protocol|mcp)\b/i],
];

export function extractTechStackTags(title = '', descriptionText = '') {
    const haystack = `${title || ''}\n${descriptionText || ''}`;
    if (!haystack.trim()) return [];
    const tags = [];
    for (const [label, regex] of TECH_STACK_RULES) {
        if (regex.test(haystack)) {
            tags.push(label);
        }
    }
    return tags;
}

export function normalizeEmploymentType(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const cleaned = raw.trim();
    if (!cleaned) return null;
    const lower = cleaned.toLowerCase().replace(/[_\s]+/g, '-');

    if (lower.includes('full-time') || lower === 'fulltime' || lower === 'permanent') return 'Full-time';
    if (lower.includes('part-time') || lower === 'parttime') return 'Part-time';
    if (lower.includes('intern')) return 'Internship';
    if (lower.includes('contract') || lower.includes('freelance') || lower.includes('consultant')) return 'Contract';
    if (lower.includes('temp')) return 'Temporary';
    return cleaned;
}

export function normalizeIsoDate(value, now = new Date()) {
    if (value === null || value === undefined || value === '') return null;

    if (typeof value === 'number' && Number.isFinite(value)) {
        // Distinguish seconds vs milliseconds
        const ms = value < 1e12 ? value * 1000 : value;
        const d = new Date(ms);
        return Number.isNaN(d.getTime()) ? null : d.toISOString();
    }

    if (typeof value === 'string') {
        const trimmed = value.trim();
        if (!trimmed) return null;

        // Handle Workday relative strings: "Posted Today", "Posted Yesterday", "Posted 3 Days Ago", "Posted 30+ Days Ago"
        const lower = trimmed.toLowerCase();
        if (lower === 'posted today' || lower === 'today') {
            return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())).toISOString();
        }
        if (lower === 'posted yesterday' || lower === 'yesterday') {
            const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
            d.setUTCDate(d.getUTCDate() - 1);
            return d.toISOString();
        }
        const relMatch = lower.match(/posted\s+(\d+)\+?\s+days?\s+ago/);
        if (relMatch) {
            const days = Number(relMatch[1]);
            if (Number.isFinite(days)) {
                const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
                d.setUTCDate(d.getUTCDate() - days);
                return d.toISOString();
            }
        }

        const parsed = new Date(trimmed);
        if (!Number.isNaN(parsed.getTime())) {
            return parsed.toISOString();
        }
    }

    return null;
}

export function titleCaseSlug(slug) {
    if (!slug || typeof slug !== 'string') return '';
    return slug
        .split(/[-_]+/)
        .filter(Boolean)
        .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
        .join(' ');
}
