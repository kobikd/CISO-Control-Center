interface ChipProps {
  variant: 'tier_1' | 'tier_2' | 'tier_3' | 'breached' | 'disclosed' | 'ok' | 'eol' | 'gpl' | 'kev'
  children: React.ReactNode
}

const STYLES: Record<ChipProps['variant'], string> = {
  tier_1:    'bg-rose-950 text-rose-300',
  tier_2:    'bg-amber-900 text-amber-300',
  tier_3:    'bg-blue-900 text-blue-300',
  breached:  'bg-red-600 text-white font-bold',
  disclosed: 'bg-amber-700 text-amber-100',
  ok:        'bg-emerald-950 text-emerald-300',
  eol:       'bg-amber-800 text-amber-200 font-bold',
  gpl:       'bg-amber-700 text-white font-bold',
  kev:       'bg-rose-950 text-rose-300',
}

export function VendorChip({ variant, children }: ChipProps) {
  return (
    <span className={`inline-block px-2 py-0.5 rounded text-[11px] ${STYLES[variant]}`}>
      {children}
    </span>
  )
}
