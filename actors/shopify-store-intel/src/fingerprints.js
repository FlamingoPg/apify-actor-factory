/**
 * Ecommerce App, Ad Pixel & Growth Signal Fingerprinting Engine
 * + Deterministic Store Maturity Scoring (0-100) & Tier Classification.
 */

export const APP_FINGERPRINTS = [
    // Email & SMS Marketing
    {
        id: 'klaviyo',
        name: 'Klaviyo',
        category: 'emailSms',
        patterns: [
            /static\.klaviyo\.com/i,
            /a\.klaviyo\.com/i,
            /klaviyo\.js/i,
            /\b_learnq\b/,
            /klaviyo_onsite/i,
        ],
    },
    {
        id: 'omnisend',
        name: 'Omnisend',
        category: 'emailSms',
        patterns: [
            /omnisnippet1\.com/i,
            /omnisend\.com/i,
            /\bomnisend\b/i,
        ],
    },
    {
        id: 'mailchimp',
        name: 'Mailchimp',
        category: 'emailSms',
        patterns: [
            /chimpstatic\.com/i,
            /list-manage\.com/i,
            /mcjs\.js/i,
            /mailchimp\.com\/embedcode/i,
        ],
    },
    {
        id: 'attentive',
        name: 'Attentive',
        category: 'emailSms',
        patterns: [
            /cdn\.attn\.tv/i,
            /attentivemobile\.com/i,
            /__attentive/i,
        ],
    },
    {
        id: 'postscript',
        name: 'Postscript',
        category: 'emailSms',
        patterns: [
            /sdk\.postscript\.io/i,
            /postscript\.io/i,
        ],
    },
    {
        id: 'privy',
        name: 'Privy',
        category: 'emailSms',
        patterns: [
            /widget\.privy\.com/i,
            /privy\.com\/assets/i,
        ],
    },

    // Subscriptions & Returns
    {
        id: 'recharge',
        name: 'Recharge',
        category: 'subscriptionsReturns',
        patterns: [
            /static\.rechargecdn\.com/i,
            /rechargeapps\.com/i,
            /rechargepayments\.com/i,
            /rc-widget/i,
        ],
    },
    {
        id: 'skio',
        name: 'Skio',
        category: 'subscriptionsReturns',
        patterns: [
            /skio\.com/i,
            /skio-plan-picker/i,
            /skio_subscriptions/i,
        ],
    },
    {
        id: 'loop_returns',
        name: 'Loop Returns',
        category: 'subscriptionsReturns',
        patterns: [
            /loopreturns\.com/i,
            /cdn\.loopreturns\.com/i,
            /loop-returns/i,
        ],
    },

    // Reviews & Social Proof
    {
        id: 'judgeme',
        name: 'Judge.me',
        category: 'reviews',
        patterns: [
            /cdn\.judge\.me/i,
            /judge\.me\/assets/i,
            /\bjdgm-widget\b/i,
            /\bjdgm_shop_domain\b/i,
        ],
    },
    {
        id: 'yotpo',
        name: 'Yotpo',
        category: 'reviews',
        patterns: [
            /staticw2\.yotpo\.com/i,
            /cdn-widgetsrepository\.yotpo\.com/i,
            /yotpo\.com\/js/i,
            /\byotpo-widget\b/i,
        ],
    },
    {
        id: 'loox',
        name: 'Loox',
        category: 'reviews',
        patterns: [
            /loox\.io\/widget/i,
            /loox-rating/i,
            /looxReviews/i,
        ],
    },
    {
        id: 'okendo',
        name: 'Okendo',
        category: 'reviews',
        patterns: [
            /cdn-static\.okendo\.io/i,
            /api\.okendo\.io/i,
            /\bokeReviews\b/i,
            /okendo-reviews/i,
        ],
    },
    {
        id: 'stamped',
        name: 'Stamped',
        category: 'reviews',
        patterns: [
            /cdn1\.stamped\.io/i,
            /stamped\.io\/files/i,
            /stamped-main-widget/i,
        ],
    },

    // Customer Support & Helpdesk
    {
        id: 'gorgias',
        name: 'Gorgias',
        category: 'support',
        patterns: [
            /config\.gorgias\.chat/i,
            /gorgias\.chat\/gorgias-chat-bundle/i,
            /gorgias\.io/i,
            /gorgias-chat/i,
        ],
    },
    {
        id: 'zendesk',
        name: 'Zendesk',
        category: 'support',
        patterns: [
            /static\.zdassets\.com/i,
            /ekr\.zdassets\.com/i,
            /v2\.zopim\.com/i,
            /zendesk\.com\/embeddable/i,
        ],
    },
    {
        id: 'intercom',
        name: 'Intercom',
        category: 'support',
        patterns: [
            /widget\.intercom\.io/i,
            /js\.intercomcdn\.com/i,
            /api-iam\.intercom\.io/i,
            /\bintercomSettings\b/,
        ],
    },

    // Advertising & Analytics Pixels
    {
        id: 'meta_pixel',
        name: 'Meta Pixel',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: true,
        patterns: [
            /connect\.facebook\.net\\?\/[^"']*fbevents\.js/i,
            /\bfbq\s*\(\s*['"]init['"]/i,
            /facebook\.com\\?\/tr\?id=/i,
            /"facebookCapiEnabled"\s*:\s*true/i,
        ],
    },
    {
        id: 'tiktok_pixel',
        name: 'TikTok Pixel',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: true,
        patterns: [
            /analytics\.tiktok\.com/i,
            /\bttq\.load\s*\(/i,
            /\bttq\.track\s*\(/i,
            /"tiktok_pixel_id"\s*:\s*"[^"]+"/i,
        ],
    },
    {
        id: 'google_ads_ga4',
        name: 'Google Ads / GA4',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: true,
        patterns: [
            /googletagmanager\.com\/gtag\/js/i,
            /googleadservices\.com\/pagead/i,
            /\bgtag\s*\(\s*['"]config['"]\s*,\s*['"](G|AW)-[A-Z0-9]+['"]/i,
            /google-analytics\.com\/g\/collect/i,
        ],
    },
    {
        id: 'google_tag_manager',
        name: 'Google Tag Manager',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: false,
        patterns: [
            /googletagmanager\.com\/gtm\.js/i,
            /\bGTM-[A-Z0-9]{4,}\b/,
        ],
    },
    {
        id: 'pinterest_tag',
        name: 'Pinterest Tag',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: true,
        patterns: [
            /s\.pinimg\.com\/ct\/core\.js/i,
            /\bpintrk\s*\(\s*['"]load['"]/i,
            /ct\.pinterest\.com/i,
        ],
    },
    {
        id: 'snapchat_pixel',
        name: 'Snapchat Pixel',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: true,
        patterns: [
            /sc-static\.net\/scevent\.min\.js/i,
            /\bsnaptr\s*\(\s*['"]init['"]/i,
        ],
    },
    {
        id: 'hotjar',
        name: 'Hotjar',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: false,
        patterns: [
            /static\.hotjar\.com/i,
            /hotjar\.com\/c\/hotjar-/i,
            /\bhjid\s*:/i,
        ],
    },
    {
        id: 'microsoft_clarity',
        name: 'Microsoft Clarity',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: false,
        patterns: [
            /clarity\.ms\/tag\//i,
            /www\.clarity\.ms/i,
        ],
    },
    {
        id: 'triple_whale',
        name: 'Triple Whale',
        category: 'pixelsAnalytics',
        isPixel: true,
        isPaidAdPixel: false,
        patterns: [
            /api\.config-security\.com\/event/i,
            /\bTriplePixel\b/i,
            /triplewhale\.com/i,
        ],
    },

    // Mobile App & Page Builders / Merchandising
    {
        id: 'tapcart',
        name: 'Tapcart',
        category: 'buildersMobile',
        patterns: [
            /tapcart\.com/i,
            /cdn\.tapcart\.com/i,
            /tapcart-webbridge/i,
        ],
    },
    {
        id: 'shogun',
        name: 'Shogun',
        category: 'buildersMobile',
        patterns: [
            /getshogun\.com/i,
            /shgcdn\.com/i,
            /\bshg-c-\b/i,
        ],
    },
    {
        id: 'pagefly',
        name: 'PageFly',
        category: 'buildersMobile',
        patterns: [
            /cdn\.pagefly\.io/i,
            /pagefly\.io/i,
            /__pagefly/i,
        ],
    },
    {
        id: 'rebuy',
        name: 'Rebuy',
        category: 'buildersMobile',
        patterns: [
            /cdn\.rebuyengine\.com/i,
            /rebuyengine\.com/i,
            /rebuy-widget/i,
        ],
    },

    // BNPL & Express Payments
    {
        id: 'affirm',
        name: 'Affirm',
        category: 'paymentsBnpl',
        patterns: [
            /cdn1\.affirm\.com/i,
            /affirm\.com\/js/i,
            /affirm-as-low-as/i,
        ],
    },
    {
        id: 'klarna',
        name: 'Klarna',
        category: 'paymentsBnpl',
        patterns: [
            /x\.klarnacdn\.net/i,
            /js\.klarna\.com/i,
            /klarna-placement/i,
            /klarna-onsite-messaging/i,
        ],
    },
    {
        id: 'shop_pay',
        name: 'Shop Pay',
        category: 'paymentsBnpl',
        patterns: [
            /shop\.app\\?\/pay/i,
            /shopify-payment-terms/i,
            /shopify-payment-button/i,
            /\bshop_pay\b/i,
            /shop-pay-installments/i,
            /cdn\.shopify\.com\\?\/[^"']*(?:shop-pay|payment-sheet)/i,
        ],
    },
    {
        id: 'afterpay',
        name: 'Afterpay',
        category: 'paymentsBnpl',
        patterns: [
            /js\.afterpay\.com/i,
            /static\.afterpay\.com/i,
            /afterpay-placement/i,
        ],
    },
];

export function detectAppsAndPixels(html = '', headers = {}) {
    const body = String(html || '');
    const headerBlob = Object.entries(headers || {})
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n');
    const corpus = `${body}\n${headerBlob}`;

    const detectedAppDetails = [];
    const appsByCategory = {
        emailSms: [],
        subscriptionsReturns: [],
        reviews: [],
        support: [],
        pixelsAnalytics: [],
        buildersMobile: [],
        paymentsBnpl: [],
    };

    let pixelCount = 0;
    let paidAdPixelCount = 0;

    for (const fp of APP_FINGERPRINTS) {
        let matchedEvidence = null;
        for (const regex of fp.patterns) {
            const match = corpus.match(regex);
            if (match) {
                matchedEvidence = match[0].slice(0, 80);
                break;
            }
        }
        if (matchedEvidence) {
            detectedAppDetails.push({
                id: fp.id,
                name: fp.name,
                category: fp.category,
                evidence: matchedEvidence,
            });
            if (appsByCategory[fp.category]) {
                appsByCategory[fp.category].push(fp.name);
            }
            if (fp.isPixel) pixelCount += 1;
            if (fp.isPaidAdPixel) paidAdPixelCount += 1;
        }
    }

    const detectedApps = detectedAppDetails.map((d) => d.name).sort((a, b) => a.localeCompare(b));
    const ids = new Set(detectedAppDetails.map((d) => d.id));

    const growthSignals = {
        hasEmailMarketing: ids.has('klaviyo') || ids.has('omnisend') || ids.has('mailchimp') || ids.has('privy'),
        hasSmsMarketing: ids.has('attentive') || ids.has('postscript') || ids.has('klaviyo') || ids.has('omnisend'),
        hasSubscriptions: ids.has('recharge') || ids.has('skio'),
        hasReturnsPortal: ids.has('loop_returns'),
        hasReviewsApp: appsByCategory.reviews.length > 0,
        hasHelpdesk: appsByCategory.support.length > 0,
        hasPaidAdPixels: paidAdPixelCount > 0,
        hasAnalyticsPixels: pixelCount > 0,
        hasBnpl: appsByCategory.paymentsBnpl.length > 0,
        hasMobileAppBuilder: ids.has('tapcart'),
        hasPageBuilder: ids.has('shogun') || ids.has('pagefly'),
    };

    return {
        detectedApps,
        detectedAppDetails,
        appsByCategory,
        appCount: detectedApps.length,
        pixelCount,
        paidAdPixelCount,
        growthSignals,
    };
}

/**
 * Deterministic store maturity score (0-100) and estimated tier classification.
 *
 * Components:
 *  - Custom domain & HTTPS (up to 10 pts)
 *  - Catalog & SKU depth (up to 25 pts)
 *  - App stack depth & category diversity (up to 35 pts)
 *  - Advertising & analytics pixel stack (up to 20 pts)
 *  - Lead & social completeness (up to 10 pts)
 */
export function computeStoreMaturity({
    domain = '',
    storeUrl = '',
    productCountSampled = 0,
    publishedProductsCount = null,
    variantCount = 0,
    collectionCount = 0,
    appsResult = null,
    emails = [],
    socialLinks = {},
} = {}) {
    let score = 0;

    // 1. Custom domain & HTTPS (10 pts)
    const lowerDomain = String(domain || '').toLowerCase();
    const isCustomDomain = Boolean(
        lowerDomain
        && !lowerDomain.endsWith('.myshopify.com')
        && !lowerDomain.endsWith('.wordpress.com')
    );
    if (isCustomDomain) score += 8;
    if (String(storeUrl || '').startsWith('https://')) score += 2;

    // 2. Catalog & SKU depth (25 pts)
    const effectiveProducts = Math.max(
        Number(productCountSampled) || 0,
        Number(publishedProductsCount) || 0
    );
    if (effectiveProducts >= 100) score += 12;
    else if (effectiveProducts >= 40) score += 9;
    else if (effectiveProducts >= 15) score += 6;
    else if (effectiveProducts >= 1) score += 3;

    const variants = Number(variantCount) || 0;
    if (variants >= 300) score += 8;
    else if (variants >= 100) score += 6;
    else if (variants >= 25) score += 4;
    else if (variants >= 5) score += 2;

    const cols = Number(collectionCount) || 0;
    if (cols >= 20) score += 5;
    else if (cols >= 8) score += 3;
    else if (cols >= 2) score += 2;
    else if (cols >= 1) score += 1;

    // 3. App stack depth & category diversity (35 pts)
    const appDetails = appsResult?.detectedAppDetails || [];
    const nonPixelApps = appDetails.filter((a) => a.category !== 'pixelsAnalytics');
    const nonPixelCategories = new Set(nonPixelApps.map((a) => a.category));
    const gs = appsResult?.growthSignals || {};

    // Category diversity (up to 18 pts: 3 pts per active non-pixel category)
    score += Math.min(18, nonPixelCategories.size * 3);
    // Count depth (up to 9 pts)
    score += Math.min(9, nonPixelApps.length * 2);
    // High-revenue enterprise signals (up to 8 pts)
    if (gs.hasSubscriptions || gs.hasReturnsPortal) score += 3;
    if (gs.hasHelpdesk) score += 2;
    if (gs.hasSmsMarketing || gs.hasMobileAppBuilder) score += 3;

    // 4. Ad & Analytics Pixel presence (20 pts)
    const pixelCount = Number(appsResult?.pixelCount) || 0;
    const paidAdPixelCount = Number(appsResult?.paidAdPixelCount) || 0;
    score += Math.min(12, pixelCount * 3);
    score += Math.min(8, paidAdPixelCount * 3);

    // 5. Lead & social completeness (10 pts)
    if (Array.isArray(emails) && emails.length > 0) score += 4;
    const socialCount = Object.values(socialLinks || {}).filter(Boolean).length;
    if (socialCount >= 4) score += 6;
    else if (socialCount >= 2) score += 4;
    else if (socialCount >= 1) score += 2;

    const storeMaturityScore = Math.max(0, Math.min(100, Math.round(score)));

    let estimatedTier = 'starter';
    if (storeMaturityScore >= 80) estimatedTier = 'enterprise_signal';
    else if (storeMaturityScore >= 60) estimatedTier = 'established';
    else if (storeMaturityScore >= 35) estimatedTier = 'growing';

    return {
        storeMaturityScore,
        estimatedTier,
        isCustomDomain,
    };
}
