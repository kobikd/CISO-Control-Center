import { render, screen } from '@testing-library/react'
import { describe, it, expect } from 'vitest'
import { VendorTable } from './VendorTable'

describe('VendorTable', () => {
  it('renders a row per vendor with blast radius and KEV count', () => {
    render(
      <VendorTable
        rows={[
          { id: 1, name: 'Okta', slug: 'okta', tier: 'tier_1',
            breach_status: 'active_incident', blast_radius_assets: 47,
            detected_assets: 3, teams: 12, kev_count: 3 },
        ]}
      />,
    )
    expect(screen.getByText('Okta')).toBeInTheDocument()
    expect(screen.getByText('3 assets')).toBeInTheDocument()
    expect(screen.getByText('BREACHED')).toBeInTheDocument()
  })
})
