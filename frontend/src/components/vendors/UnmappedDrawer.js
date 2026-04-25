import { jsx as _jsx, jsxs as _jsxs } from "react/jsx-runtime";
import { useEffect, useState } from 'react';
import { listUnmappedLibraries, mapLibraryVendor, listVendors, } from '../../api/vendors';
export function UnmappedDrawer({ open, onClose, onMapped }) {
    const [libs, setLibs] = useState([]);
    const [vendors, setVendors] = useState([]);
    const [loading, setLoading] = useState(false);
    useEffect(() => {
        if (!open)
            return;
        setLoading(true);
        Promise.all([listUnmappedLibraries(), listVendors()])
            .then(([l, v]) => { setLibs(l); setVendors(v.data); })
            .finally(() => setLoading(false));
    }, [open]);
    async function handleMap(libId, vendorId) {
        await mapLibraryVendor(libId, vendorId);
        setLibs(libs.filter(l => l.id !== libId));
        onMapped();
    }
    if (!open)
        return null;
    return (_jsxs("div", { className: "fixed inset-0 z-40 flex", children: [_jsx("div", { className: "flex-1 bg-black/60", onClick: onClose }), _jsxs("div", { className: "w-[520px] bg-slate-950 border-l border-slate-800 p-5 overflow-y-auto", children: [_jsxs("div", { className: "flex items-center justify-between mb-4", children: [_jsx("h2", { className: "text-lg font-bold", children: "Unmapped Libraries" }), _jsx("button", { onClick: onClose, className: "text-slate-400 hover:text-slate-200", children: "\u2715" })] }), loading ? _jsx("p", { className: "text-slate-400", children: "Loading\u2026" })
                        : libs.length === 0 ? _jsx("p", { className: "text-slate-400", children: "All libraries mapped." })
                            : (_jsx("ul", { className: "space-y-2", children: libs.map(l => (_jsxs("li", { className: "bg-slate-900 rounded p-3 border border-slate-800", children: [_jsx("div", { className: "font-semibold", children: l.name }), _jsxs("div", { className: "text-xs text-slate-400 mb-2", children: [l.ecosystem, " \u00B7 ", l.current_version ?? 'no version'] }), _jsxs("select", { defaultValue: "", className: "w-full bg-slate-800 text-slate-100 text-sm rounded px-2 py-1", onChange: e => {
                                                const vid = Number(e.target.value);
                                                if (vid)
                                                    handleMap(l.id, vid);
                                            }, children: [_jsx("option", { value: "", children: "Map to vendor\u2026" }), vendors.map(v => _jsx("option", { value: v.id, children: v.name }, v.id))] })] }, l.id))) }))] })] }));
}
