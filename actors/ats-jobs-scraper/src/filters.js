/**
 * Deterministic B2B job filtering:
 * - keywordInclude (OR semantics across title, department, location, techStackTags, descriptionText)
 * - keywordExclude (drop if any keyword matches title, department, or descriptionText)
 * - remoteOnly (requires remoteType === 'remote')
 * - locationFilter (case-insensitive substring match against location)
 */

function normalizeStringList(val) {
    if (!val) return [];
    if (typeof val === 'string') {
        return val.trim() ? [val.trim().toLowerCase()] : [];
    }
    if (Array.isArray(val)) {
        return val
            .filter((item) => typeof item === 'string' && item.trim())
            .map((item) => item.trim().toLowerCase());
    }
    return [];
}

export function normalizeFilters(rawInput = {}) {
    return {
        keywordInclude: normalizeStringList(rawInput.keywordInclude),
        keywordExclude: normalizeStringList(rawInput.keywordExclude),
        remoteOnly: Boolean(rawInput.remoteOnly),
        locationFilter: normalizeStringList(rawInput.locationFilter),
    };
}

export function matchesJobFilters(job, rawFilters = {}) {
    const filters = {
        keywordInclude: normalizeStringList(rawFilters.keywordInclude),
        keywordExclude: normalizeStringList(rawFilters.keywordExclude),
        remoteOnly: Boolean(rawFilters.remoteOnly),
        locationFilter: normalizeStringList(rawFilters.locationFilter),
    };

    if (filters.remoteOnly && job.remoteType !== 'remote') {
        return false;
    }

    if (filters.locationFilter.length > 0) {
        const loc = String(job.location || '').toLowerCase();
        const matchesLoc = filters.locationFilter.some((needle) => loc.includes(needle));
        if (!matchesLoc) {
            return false;
        }
    }

    const includeHaystack = [
        job.title,
        job.department,
        job.location,
        Array.isArray(job.techStackTags) ? job.techStackTags.join(' ') : '',
        job.descriptionText,
    ]
        .filter(Boolean)
        .join('\n')
        .toLowerCase();

    if (filters.keywordInclude.length > 0) {
        const matchedAny = filters.keywordInclude.some((kw) => includeHaystack.includes(kw));
        if (!matchedAny) {
            return false;
        }
    }

    if (filters.keywordExclude.length > 0) {
        const excludeHaystack = [job.title, job.department, job.descriptionText]
            .filter(Boolean)
            .join('\n')
            .toLowerCase();
        const matchedExcluded = filters.keywordExclude.some((kw) => excludeHaystack.includes(kw));
        if (matchedExcluded) {
            return false;
        }
    }

    return true;
}
