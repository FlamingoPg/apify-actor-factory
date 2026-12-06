import { load } from 'cheerio';

/**
 * High-signal B2B, SaaS, and e-commerce technology signatures.
 * Each signature checks normalized HTTP headers, <meta> tags, <script src>, <link href>, and HTML markers.
 */
export const TECH_SIGNATURES = [
    // --- E-Commerce ---
    {
        name: 'Shopify',
        category: 'Ecommerce',
        headers: { 'x-shopify-stage': /.+/, 'x-shopid': /.+/ },
        scripts: [/cdn\.shopify\.com/i],
        links: [/cdn\.shopify\.com/i],
        html: [/Shopify\.theme\b/, /Shopify\.shop\b/, /myshopify\.com/i],
    },
    {
        name: 'WooCommerce',
        category: 'Ecommerce',
        meta: { generator: /woocommerce/i },
        scripts: [/\/plugins\/woocommerce\//i, /woocommerce(?:\.min)?\.js/i],
        links: [/\/plugins\/woocommerce\//i],
        html: [/wc-ajax/i, /woocommerce-no-js/i],
    },
    {
        name: 'BigCommerce',
        category: 'Ecommerce',
        headers: { 'x-bc-storefront-type': /.+/ },
        scripts: [/cdn\d*\.bigcommerce\.com/i, /bigcommerce\.com\/s-/i],
        html: [/bigcommerce\.com\/s-/i],
    },
    {
        name: 'Magento',
        category: 'Ecommerce',
        headers: { 'x-magento-vary': /.+/, 'x-magento-tags': /.+/ },
        scripts: [/mage\/cookies/i, /Magento_Ui/i],
        html: [/text\/x-magento-init/i],
    },
    {
        name: 'Squarespace',
        category: 'CMS',
        headers: { server: /squarespace/i },
        scripts: [/static\d*\.squarespace\.com/i],
        html: [/<!-- This is Squarespace\. -->/i, /Static\.SQUARESPACE_CONTEXT/],
    },

    // --- CMS & Site Builders ---
    {
        name: 'Webflow',
        category: 'CMS',
        meta: { generator: /webflow/i },
        scripts: [/assets(?:-global)?\.website-files\.com/i, /cdn\.prod\.website-files\.com/i],
        links: [/assets(?:-global)?\.website-files\.com/i, /cdn\.prod\.website-files\.com/i],
        html: [/\bdata-wf-site=/i, /\bdata-wf-page=/i],
    },
    {
        name: 'WordPress',
        category: 'CMS',
        meta: { generator: /wordpress/i },
        headers: { 'x-powered-by': /wp engine/i, 'x-pingback': /xmlrpc\.php/i },
        scripts: [/\/wp-content\//i, /\/wp-includes\//i],
        links: [/\/wp-content\//i, /\/wp-json\//i],
    },
    {
        name: 'Wix',
        category: 'CMS',
        meta: { generator: /wix\.com/i },
        headers: { 'x-wix-request-id': /.+/ },
        scripts: [/static\.wixstatic\.com/i, /static\.parastorage\.com/i],
    },
    {
        name: 'Framer',
        category: 'CMS',
        meta: { generator: /framer/i },
        scripts: [/framerusercontent\.com/i, /events\.framer\.com/i],
        links: [/framerusercontent\.com/i],
        html: [/data-framer-hydrate-v2/i, /__framer-badge-container/i],
    },
    {
        name: 'Ghost',
        category: 'CMS',
        meta: { generator: /ghost/i },
        headers: { 'x-ghost-cache-status': /.+/ },
        scripts: [/ghost-portal/i, /\/public\/ghost-sdk/i],
    },
    {
        name: 'Contentful',
        category: 'CMS',
        links: [/images\.ctfassets\.net/i, /cdn\.contentful\.com/i],
        html: [/images\.ctfassets\.net/i],
    },
    {
        name: 'Sanity',
        category: 'CMS',
        links: [/cdn\.sanity\.io/i],
        html: [/cdn\.sanity\.io\/images\//i],
    },
    {
        name: 'Drupal',
        category: 'CMS',
        meta: { generator: /drupal/i },
        headers: { 'x-drupal-cache': /.+/, 'x-generator': /drupal/i },
        scripts: [/\/sites\/default\/files\//i, /drupalSettings/i],
    },

    // --- Frontend Frameworks ---
    {
        name: 'Next.js',
        category: 'Framework',
        headers: { 'x-powered-by': /next\.js/i, 'x-nextjs-cache': /.+/, 'x-nextjs-matched-path': /.+/ },
        scripts: [/\/_next\/static\//i],
        links: [/\/_next\/static\//i],
        html: [/<script[^>]+id=["']__NEXT_DATA__["']/i, /self\.__next_f\.push/],
    },
    {
        name: 'Nuxt',
        category: 'Framework',
        scripts: [/\/_nuxt\//i],
        links: [/\/_nuxt\//i],
        html: [/window\.__NUXT__/, /id=["']__nuxt["']/i],
    },
    {
        name: 'Gatsby',
        category: 'Framework',
        meta: { generator: /gatsby/i },
        html: [/id=["']___gatsby["']/i],
    },
    {
        name: 'Astro',
        category: 'Framework',
        meta: { generator: /astro/i },
        html: [/<astro-island\b/i, /data-astro-cid-/i],
    },
    {
        name: 'React',
        category: 'Framework',
        scripts: [/react(?:-dom)?(?:\.production)?(?:\.min)?\.js/i],
        html: [/data-reactroot/i, /__REACT_DEVTOOLS_GLOBAL_HOOK__/],
    },
    {
        name: 'Vue.js',
        category: 'Framework',
        scripts: [/vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js/i],
        html: [/\bdata-v-[0-9a-f]{8}\b/i, /__VUE__/],
    },
    {
        name: 'Tailwind CSS',
        category: 'CSS Framework',
        scripts: [/cdn\.tailwindcss\.com/i],
        links: [/tailwind(?:css)?(?:\.min)?\.css/i],
        html: [/--tw-bg-opacity\s*:/, /--tw-text-opacity\s*:/],
    },

    // --- Payments & Billing ---
    {
        name: 'Stripe',
        category: 'Payments',
        scripts: [/js\.stripe\.com/i, /checkout\.stripe\.com/i, /m\.stripe\.network/i],
        links: [/js\.stripe\.com/i, /checkout\.stripe\.com/i],
        html: [/js\.stripe\.com\/v3/i, /Stripe\(['"]pk_(?:live|test)_/],
    },
    {
        name: 'PayPal',
        category: 'Payments',
        scripts: [/paypal\.com\/sdk\/js/i, /paypalobjects\.com/i],
    },
    {
        name: 'Paddle',
        category: 'Payments',
        scripts: [/cdn\.paddle\.com/i, /paddle\.com\/paddle/i],
        html: [/Paddle\.Setup\(/, /Paddle\.Initialize\(/],
    },
    {
        name: 'Chargebee',
        category: 'Payments',
        scripts: [/js\.chargebee\.com/i],
        html: [/Chargebee\.init\(/],
    },

    // --- CRM & Marketing Automation ---
    {
        name: 'HubSpot',
        category: 'CRM / Marketing',
        headers: { 'x-hubspot-correlation-id': /.+/, 'x-hs-cf-cache-status': /.+/ },
        scripts: [
            /js\.hs-scripts\.com/i,
            /js\.hsforms\.net/i,
            /js\.hs-analytics\.net/i,
            /js\.hubspot\.com/i,
            /js-eu1\.hs-scripts\.com/i,
        ],
        html: [/hs-script-loader/i, /hbspt\.forms\.create/],
    },
    {
        name: 'Salesforce',
        category: 'CRM / Marketing',
        scripts: [
            /pi\.pardot\.com/i,
            /salesforceliveagent\.com/i,
            /service\.force\.com/i,
            /cdn\.c360a\.salesforce\.com/i,
        ],
        html: [/pi\.pardot\.com\/pd\.js/i, /embedded_svc\.init/],
    },
    {
        name: 'Marketo',
        category: 'CRM / Marketing',
        scripts: [/munchkin\.marketo\.net/i, /marketo\.com\/js\/forms2/i],
        html: [/Munchkin\.init\(/, /MktoForms2\.loadForm\(/],
    },
    {
        name: 'Klaviyo',
        category: 'CRM / Marketing',
        scripts: [/static\.klaviyo\.com/i, /a\.klaviyo\.com/i],
        html: [/window\._learnq/, /klaviyo\.js/i],
    },
    {
        name: 'Mailchimp',
        category: 'CRM / Marketing',
        scripts: [/chimpstatic\.com/i, /s3\.amazonaws\.com\/downloads\.mailchimp\.com/i],
        html: [/list-manage\.com\/subscribe\/post/i],
    },
    {
        name: 'Clearbit',
        category: 'B2B Enrichment',
        scripts: [/tag\.clearbitscripts\.com/i, /reveal\.clearbit\.com/i],
    },
    {
        name: '6sense',
        category: 'B2B Intent',
        scripts: [/j\.6sc\.co/i, /epsilon\.6sense\.com/i],
    },

    // --- Live Chat, Support & Scheduling ---
    {
        name: 'Intercom',
        category: 'Chat / Support',
        scripts: [/widget\.intercom\.io/i, /js\.intercomcdn\.com/i],
        html: [/window\.intercomSettings/, /Intercom\(['"](?:boot|reattach_activator)['"]/],
    },
    {
        name: 'Zendesk',
        category: 'Chat / Support',
        scripts: [/static\.zdassets\.com/i, /ekr\.zdassets\.com/i, /v2\.zopim\.com/i],
        html: [/zESettings/, /zdassets\.com\/ekr\/snippet\.js/i],
    },
    {
        name: 'Drift',
        category: 'Chat / Support',
        scripts: [/js\.driftt\.com/i],
        html: [/drift\.load\(/i, /js\.driftt\.com\/include/i],
    },
    {
        name: 'Crisp',
        category: 'Chat / Support',
        scripts: [/client\.crisp\.chat/i],
        html: [/window\.\$crisp/, /CRISP_WEBSITE_ID/],
    },
    {
        name: 'Freshdesk',
        category: 'Chat / Support',
        scripts: [/widget\.freshworks\.com/i, /wchat\.freshchat\.com/i, /freshdesk\.com\/support/i],
    },
    {
        name: 'Calendly',
        category: 'Scheduling',
        scripts: [/assets\.calendly\.com/i],
        links: [/assets\.calendly\.com/i],
        html: [/calendly\.com\/[a-z0-9_-]+/i, /Calendly\.initInlineWidget/],
    },
    {
        name: 'Chili Piper',
        category: 'Scheduling',
        scripts: [/js\.chilipiper\.com/i],
        html: [/ChiliPiper\.submit/],
    },

    // --- Analytics & Product Telemetry ---
    {
        name: 'Segment',
        category: 'Analytics',
        scripts: [/cdn\.segment\.com\/analytics\.js/i, /cdn\.segment\.io\/analytics\.js/i],
        html: [/analytics\.load\(['"][A-Za-z0-9]{16,}['"]\)/, /cdn\.segment\.com\/analytics\.js/i],
    },
    {
        name: 'PostHog',
        category: 'Analytics',
        scripts: [/(?:app|us|eu)(?:\.i)?\.posthog\.com/i, /us-assets\.i\.posthog\.com/i, /eu-assets\.i\.posthog\.com/i],
        html: [/posthog\.init\(/, /app\.posthog\.com/i],
    },
    {
        name: 'Google Analytics 4',
        category: 'Analytics',
        scripts: [/googletagmanager\.com\/gtag\/js\?id=G-/i],
        html: [/gtag\(\s*['"]config['"]\s*,\s*['"]G-[A-Z0-9]+['"]/i, /googletagmanager\.com\/gtag\/js\?id=G-/i],
    },
    {
        name: 'Google Tag Manager',
        category: 'Tag Manager',
        scripts: [/googletagmanager\.com\/gtm\.js/i],
        html: [/googletagmanager\.com\/ns\.html\?id=GTM-/i, /GTM-[A-Z0-9]{4,}/],
    },
    {
        name: 'Mixpanel',
        category: 'Analytics',
        scripts: [/cdn\.mxpnl\.com/i, /cdn4\.mxpnl\.com/i],
        html: [/mixpanel\.init\(/],
    },
    {
        name: 'Amplitude',
        category: 'Analytics',
        scripts: [/cdn\.amplitude\.com/i],
        html: [/amplitude\.getInstance\(/, /amplitude\.init\(/],
    },
    {
        name: 'Hotjar',
        category: 'Analytics',
        scripts: [/static\.hotjar\.com/i],
        html: [/static\.hotjar\.com\/c\/hotjar-/i, /_hjSettings\s*=/],
    },
    {
        name: 'FullStory',
        category: 'Analytics',
        scripts: [/fullstory\.com\/s\/fs\.js/i, /edge\.fullstory\.com/i],
        html: [/_fs_org\s*=/],
    },
    {
        name: 'Microsoft Clarity',
        category: 'Analytics',
        scripts: [/clarity\.ms\/tag\//i],
        html: [/clarity\.ms\/tag\//i],
    },
    {
        name: 'Plausible',
        category: 'Analytics',
        scripts: [/plausible\.io\/js\//i],
    },

    // --- Advertising Pixels ---
    {
        name: 'Meta Pixel',
        category: 'Advertising',
        scripts: [/connect\.facebook\.net\/[^"'\s]*fbevents\.js/i],
        html: [/fbq\(\s*['"]init['"]/i, /facebook\.com\/tr\?id=/i],
    },
    {
        name: 'TikTok Pixel',
        category: 'Advertising',
        scripts: [/analytics\.tiktok\.com\/i18n\/pixel/i],
        html: [/ttq\.load\(/, /analytics\.tiktok\.com\/i18n\/pixel/i],
    },
    {
        name: 'LinkedIn Insight Tag',
        category: 'Advertising',
        scripts: [/snap\.licdn\.com\/li\.lms-analytics\/insight/i],
        html: [/_linkedin_partner_id\s*=/],
    },

    // --- Monitoring ---
    {
        name: 'Sentry',
        category: 'Monitoring',
        scripts: [/browser\.sentry-cdn\.com/i, /js\.sentry-cdn\.com/i],
        html: [/Sentry\.init\(/, /browser\.sentry-cdn\.com/i],
    },
    {
        name: 'Datadog RUM',
        category: 'Monitoring',
        scripts: [/datadoghq-browser-agent\.com/i],
        html: [/DD_RUM\.init\(/],
    },

    // --- Infrastructure, Hosting, CDN & Security ---
    {
        name: 'Cloudflare',
        category: 'CDN / Security',
        headers: { server: /^cloudflare$/i, 'cf-ray': /.+/ },
        scripts: [/static\.cloudflareinsights\.com/i],
    },
    {
        name: 'Vercel',
        category: 'Hosting / CDN',
        headers: { server: /^vercel$/i, 'x-vercel-id': /.+/, 'x-vercel-cache': /.+/ },
    },
    {
        name: 'Netlify',
        category: 'Hosting / CDN',
        headers: { server: /^netlify$/i, 'x-nf-request-id': /.+/ },
    },
    {
        name: 'AWS CloudFront',
        category: 'CDN',
        headers: {
            'x-amz-cf-id': /.+/,
            'x-amz-cf-pop': /.+/,
            via: /cloudfront/i,
            'x-cache': /cloudfront/i,
        },
    },
    {
        name: 'Fastly',
        category: 'CDN',
        headers: { 'x-fastly-request-id': /.+/, 'fastly-debug-digest': /.+/ },
    },
    {
        name: 'Google reCAPTCHA',
        category: 'Security',
        scripts: [/google\.com\/recaptcha/i, /gstatic\.com\/recaptcha/i, /recaptcha\.net\/recaptcha/i],
        html: [/g-recaptcha/i],
    },
    {
        name: 'Cloudflare Turnstile',
        category: 'Security',
        scripts: [/challenges\.cloudflare\.com\/turnstile/i],
        html: [/cf-turnstile/i],
    },
];

export function detectTechStackFromPage({ html = '', headers = {} } = {}) {
    const normalizedHeaders = {};
    for (const [k, v] of Object.entries(headers || {})) {
        normalizedHeaders[k.toLowerCase()] = String(v || '');
    }

    const $ = load(html || '');

    const metaTags = {};
    $('meta[name], meta[property]').each((_, el) => {
        const key = ($(el).attr('name') || $(el).attr('property') || '').toLowerCase().trim();
        const content = ($(el).attr('content') || '').trim();
        if (key && content) {
            metaTags[key] = metaTags[key] ? `${metaTags[key]} ${content}` : content;
        }
    });

    const scriptUrls = [];
    $('script[src]').each((_, el) => {
        const src = ($(el).attr('src') || '').trim();
        if (src) scriptUrls.push(src);
    });

    const linkUrls = [];
    $('link[href]').each((_, el) => {
        const href = ($(el).attr('href') || '').trim();
        if (href) linkUrls.push(href);
    });

    const detected = [];

    for (const sig of TECH_SIGNATURES) {
        const evidence = [];

        if (sig.headers) {
            for (const [hName, pattern] of Object.entries(sig.headers)) {
                const val = normalizedHeaders[hName.toLowerCase()];
                if (val && pattern.test(val)) {
                    evidence.push(`header:${hName}`);
                }
            }
        }

        if (sig.meta) {
            for (const [mName, pattern] of Object.entries(sig.meta)) {
                const val = metaTags[mName.toLowerCase()];
                if (val && pattern.test(val)) {
                    evidence.push(`meta:${mName}`);
                }
            }
        }

        if (sig.scripts) {
            for (const pattern of sig.scripts) {
                const matched = scriptUrls.find((u) => pattern.test(u));
                if (matched) {
                    evidence.push(`script:${matched.slice(0, 120)}`);
                    break;
                }
            }
        }

        if (sig.links) {
            for (const pattern of sig.links) {
                const matched = linkUrls.find((u) => pattern.test(u));
                if (matched) {
                    evidence.push(`link:${matched.slice(0, 120)}`);
                    break;
                }
            }
        }

        if (sig.html && html) {
            for (const pattern of sig.html) {
                if (pattern.test(html)) {
                    evidence.push(`html:${pattern.source.slice(0, 60)}`);
                    break;
                }
            }
        }

        if (evidence.length > 0) {
            const hasStrongSignal = evidence.some(
                (e) => e.startsWith('header:') || e.startsWith('meta:') || e.startsWith('script:')
            );
            detected.push({
                name: sig.name,
                category: sig.category,
                confidence: evidence.length >= 2 || hasStrongSignal ? 'high' : 'medium',
                evidence: [...new Set(evidence)],
            });
        }
    }

    return detected;
}

export function mergeTechDetections(pageDetectionsList = []) {
    const byName = new Map();
    for (const detections of pageDetectionsList) {
        for (const item of detections || []) {
            const existing = byName.get(item.name);
            if (!existing) {
                byName.set(item.name, {
                    name: item.name,
                    category: item.category,
                    confidence: item.confidence,
                    evidence: [...item.evidence],
                });
            } else {
                const mergedEvidence = [...new Set([...existing.evidence, ...item.evidence])];
                existing.evidence = mergedEvidence.slice(0, 5);
                if (item.confidence === 'high' || mergedEvidence.length >= 2) {
                    existing.confidence = 'high';
                }
            }
        }
    }

    const details = [...byName.values()].sort(
        (a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name)
    );
    const names = details.map((d) => d.name);
    return { techStack: names, techStackDetails: details };
}
