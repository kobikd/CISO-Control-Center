import { jsx as _jsx } from "react/jsx-runtime";
import { render, screen } from '@testing-library/react';
import { describe, it, expect } from 'vitest';
import { VendorTable } from './VendorTable';
describe('VendorTable', () => {
    it('renders a row per vendor with blast radius and KEV count', () => {
        render(_jsx(VendorTable, { rows: [
                { id: 1, name: 'Okta', slug: 'okta', tier: 'tier_1',
                    breach_status: 'active_incident', blast_radius_assets: 47,
                    teams: 12, kev_count: 3 },
            ] }));
        expect(screen.getByText('Okta')).toBeInTheDocument();
        expect(screen.getByText('47 assets')).toBeInTheDocument();
        expect(screen.getByText('BREACHED')).toBeInTheDocument();
    });
});
