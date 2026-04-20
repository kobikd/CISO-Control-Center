export function Dashboard() {
  return (
    <div className="p-6">
      <h1 className="text-xl font-bold text-slate-100 mb-1">Dashboard</h1>
      <p className="text-slate-400 text-sm">Security posture overview</p>
      <div className="mt-6 grid grid-cols-4 gap-4">
        {['Critical', 'High', 'Medium', 'Assets'].map((label) => (
          <div key={label} className="bg-surface-2 rounded-lg p-4 border border-surface-3">
            <div className="text-2xl font-bold text-slate-100">—</div>
            <div className="text-xs text-slate-400 mt-1">{label}</div>
          </div>
        ))}
      </div>
    </div>
  )
}
