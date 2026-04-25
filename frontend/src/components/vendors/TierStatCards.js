import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
export function TierStatCards({ stats }) {
    const cards = [
        { label: 'Tier-1 Vendors', value: stats.tier_1_vendors, accent: 'text-slate-100' },
        { label: 'Active Breaches', value: stats.active_breaches, accent: 'text-red-300' },
        { label: 'KEV Matches', value: stats.kev_matches, accent: 'text-amber-300' },
        { label: 'Unowned Libraries', value: stats.unowned_libraries, accent: 'text-amber-300' },
    ];
    return (_jsx("div", { className: "grid grid-cols-4 gap-3 mb-4", children: cards.map(c => (_jsxs("div", { className: "bg-slate-900 border border-slate-800 rounded p-3", children: [_jsx("div", { className: "text-[11px] uppercase text-slate-400", children: c.label }), _jsx("div", { className: `text-2xl font-bold mt-1 ${c.accent}`, children: c.value })] }, c.label))) }));
}
