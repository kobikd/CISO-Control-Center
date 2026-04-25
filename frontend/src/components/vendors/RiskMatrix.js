import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { VendorChip } from './VendorChip';
function Heat({ label, tone }) {
    const styles = {
        red: 'bg-red-700 text-white font-bold',
        amber: 'bg-amber-700 text-white font-bold',
        green: 'bg-emerald-950 text-emerald-300',
        neutral: 'bg-slate-800 text-slate-400',
    }[tone];
    return (_jsx("div", { className: `h-6 rounded flex items-center justify-center text-[11px] ${styles}`, children: label }));
}
export function RiskMatrix({ cells }) {
    return (_jsxs("div", { className: "bg-slate-900 border border-slate-800 rounded overflow-hidden", children: [_jsxs("div", { className: "grid grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr_1fr] px-3.5 py-2.5 text-[10px] uppercase text-slate-400 border-b border-slate-800", children: [_jsx("div", { children: "Vendor" }), _jsx("div", { children: "Breach" }), _jsx("div", { children: "KEV" }), _jsx("div", { children: "EOL" }), _jsx("div", { children: "GPL" }), _jsx("div", { children: "Assets" }), _jsx("div", { children: "Teams" })] }), cells.map(c => (_jsxs("div", { className: "grid grid-cols-[2fr_1fr_1fr_1fr_1fr_1fr_1fr] px-3.5 py-3 border-b border-slate-800 items-center last:border-b-0", children: [_jsxs("div", { className: "font-semibold", children: [c.vendor_name, " ", _jsx(VendorChip, { variant: c.tier, children: c.tier.replace('_', ' ').toUpperCase() })] }), _jsx(Heat, { label: c.has_breach ? 'ACTIVE' : 'OK', tone: c.has_breach ? 'red' : 'green' }), _jsx(Heat, { label: c.kev_count ? String(c.kev_count) : '0', tone: c.kev_count ? 'red' : 'green' }), _jsx(Heat, { label: c.has_eol ? 'YES' : 'OK', tone: c.has_eol ? 'amber' : 'green' }), _jsx(Heat, { label: c.has_gpl ? 'GPL' : 'OK', tone: c.has_gpl ? 'amber' : 'green' }), _jsx("div", { className: "font-bold", children: c.assets }), _jsx("div", { children: c.teams })] }, c.vendor_id)))] }));
}
