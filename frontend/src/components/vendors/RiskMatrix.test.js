import { jsx as _jsx } from "react/jsx-runtime";
import { render, screen } from '@testing-library/react';
import { describe, it, expect } from 'vitest';
import { RiskMatrix } from './RiskMatrix';
describe('RiskMatrix', () => {
    it('marks a vendor with active breach', () => {
        render(_jsx(RiskMatrix, { cells: [
                { vendor_id: 1, vendor_name: 'Okta', tier: 'tier_1',
                    has_breach: true, kev_count: 3, has_eol: false, has_gpl: false,
                    assets: 47, teams: 12 },
            ] }));
        expect(screen.getByText('Okta')).toBeInTheDocument();
        expect(screen.getByText('ACTIVE')).toBeInTheDocument();
        expect(screen.getByText('47')).toBeInTheDocument();
    });
});
