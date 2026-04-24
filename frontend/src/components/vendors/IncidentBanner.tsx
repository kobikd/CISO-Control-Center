import { IncidentBanner as BannerPayload } from '../../api/supplyChain'

interface Props {
  banner: BannerPayload
}

export function IncidentBanner({ banner }: Props) {
  return (
    <div className="bg-red-950 border-2 border-red-400 rounded-lg p-4 mb-4">
      <div className="flex items-center gap-3">
        <span className="bg-red-300 text-red-900 font-black px-2.5 py-1 rounded text-[11px] tracking-widest animate-pulse">
          ● LIVE INCIDENT
        </span>
        <div className="text-lg font-bold text-white">
          {banner.vendor_name} — {banner.title ?? 'Active incident'}
        </div>
      </div>
      <div className="mt-2.5 flex gap-6 text-[13px] text-red-200">
        <div><span className="font-semibold">Blast radius:</span> {banner.blast_radius_assets} assets · {banner.blast_radius_teams} teams</div>
        {banner.disclosed_at && (
          <div><span className="font-semibold">Disclosed:</span> {new Date(banner.disclosed_at).toLocaleString()}</div>
        )}
        {banner.owning_team_slack && (
          <div>
            <span className="font-semibold">Owner:</span> {banner.owning_team_slack}
            {banner.owning_team_name && ` · ${banner.owning_team_name} team`}
          </div>
        )}
      </div>
    </div>
  )
}
