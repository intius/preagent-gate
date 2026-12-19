export const SEVERITY_RANK = {
    low: 1,
    medium: 2,
    high: 3,
    critical: 4,
};
export function isSeverity(value) {
    return value === "low" || value === "medium" || value === "high" || value === "critical";
}
export function meetsSeverityThreshold(severity, threshold) {
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold];
}
export function summarizeFindings(findings, failOn) {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    for (const f of findings) {
        if (f.severity === "critical")
            critical++;
        else if (f.severity === "high")
            high++;
        else if (f.severity === "medium")
            medium++;
        else
            low++;
    }
    const blocked = findings.some((f) => meetsSeverityThreshold(f.severity, failOn));
    return {
        total: findings.length,
        critical,
        high,
        medium,
        low,
        failOn,
        blocked,
    };
}
export function sortFindings(findings) {
    return [...findings].sort((a, b) => {
        const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
        if (sevDiff !== 0)
            return sevDiff;
        const fileDiff = (a.file ?? "").localeCompare(b.file ?? "");
        if (fileDiff !== 0)
            return fileDiff;
        const lineDiff = (a.line ?? 0) - (b.line ?? 0);
        if (lineDiff !== 0)
            return lineDiff;
        return a.ruleId.localeCompare(b.ruleId);
    });
}
