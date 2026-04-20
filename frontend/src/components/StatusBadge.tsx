type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'clean' | 'scanning'

interface Props {
  severity: Severity
}

const config: Record<Severity, { label: string; classes: string }> = {
  critical: { label: 'CRITICAL', classes: 'bg-red-900 text-red-300' },
  high:     { label: 'HIGH',     classes: 'bg-amber-900 text-amber-300' },
  medium:   { label: 'MEDIUM',   classes: 'bg-yellow-900 text-yellow-300' },
  low:      { label: 'LOW',      classes: 'bg-blue-900 text-blue-300' },
  info:     { label: 'INFO',     classes: 'bg-slate-700 text-slate-300' },
  clean:    { label: 'CLEAN',    classes: 'bg-green-900 text-green-300' },
  scanning: { label: 'SCANNING', classes: 'bg-indigo-900 text-indigo-300' },
}

export function StatusBadge({ severity }: Props) {
  const { label, classes } = config[severity]
  return (
    <span className={`text-xs font-semibold px-2 py-0.5 rounded ${classes}`}>
      {label}
    </span>
  )
}
