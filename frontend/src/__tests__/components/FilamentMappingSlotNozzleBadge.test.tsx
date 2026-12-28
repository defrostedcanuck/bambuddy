/**
 * The print dialog's slot list says which nozzle each slot feeds (#4119).
 *
 * Every loaded slot is offered for every filament (#1722), so on an H2D the
 * list needs to say which side a slot is on: the same L/R badge the filament
 * row uses, in front of each slot and on the chosen one. Only on a two-nozzle
 * printer without a Filament Track Switch (there the [L]/[R] inlet letter is
 * what a slot has), and not for an external spool (Ext-L / Ext-R already).
 */

import { describe, it, expect, afterEach } from 'vitest';
import { screen, waitFor, cleanup, fireEvent, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { render } from '../utils';
import { server } from '../mocks/server';
import { FilamentMapping } from '../../components/PrintModal/FilamentMapping';
import type { PrinterStatus } from '../../api/client';

const reqs = {
  filaments: [{ slot_id: 1, type: 'PLA', color: '#FF0000', used_grams: 10, used_meters: 3, nozzle_id: 1 }],
};
// A single-nozzle slice has no nozzle per filament.
const singleNozzleReqs = {
  filaments: [{ slot_id: 1, type: 'PLA', color: '#FF0000', used_grams: 10, used_meters: 3 }],
};

function status(overrides: Partial<PrinterStatus>): PrinterStatus {
  return {
    id: 1,
    name: 'H2D',
    connected: true,
    state: 'IDLE',
    ams: [
      { id: 0, tray: [{ id: 0, tray_type: 'PLA', tray_color: 'FF0000', tray_info_idx: 'GFA00', tray_sub_brands: 'Bambu PLA' }] },
      { id: 1, tray: [{ id: 0, tray_type: 'PETG', tray_color: '00FF00', tray_info_idx: 'GFG00', tray_sub_brands: 'Bambu PETG' }] },
    ],
    vt_tray: [],
    ams_extruder_map: {},
    ...overrides,
  } as PrinterStatus;
}

async function renderWith(printerStatus: PrinterStatus, filamentReqs: typeof singleNozzleReqs = reqs) {
  server.use(http.get('/api/v1/printers/:id/status', () => HttpResponse.json(printerStatus)));
  render(
    <FilamentMapping
      printerId={1}
      blockedFilaments={[]}
      filamentReqs={filamentReqs}
      manualMappings={{}}
      onManualMappingChange={() => {}}
      currencySymbol="$"
      defaultCostPerKg={0}
      defaultExpanded
    />,
  );
  const trigger = await waitFor(() => screen.getAllByRole('combobox')[0]);
  await waitFor(() => expect(trigger).toHaveTextContent('Bambu PLA'));
  fireEvent.click(trigger);
  const listbox = await waitFor(() => screen.getByRole('listbox'));
  return { trigger, listbox };
}

function row(listbox: HTMLElement, text: RegExp): HTMLElement {
  return within(listbox).getByText(text).closest('[role="option"]') as HTMLElement;
}

afterEach(() => {
  cleanup();
  server.resetHandlers();
});

describe('FilamentMapping slot nozzle badge (#4119)', () => {
  it('marks each slot of an H2D without a switch with its nozzle', async () => {
    const { trigger, listbox } = await renderWith(status({ fila_switch: null, ams_extruder_map: { '0': 1, '1': 0 } }));

    const left = within(row(listbox, /Bambu PLA/)).getByTestId('slot-badge');
    const right = within(row(listbox, /Bambu PETG/)).getByTestId('slot-badge');
    expect(left).toHaveTextContent('L');
    expect(left).toHaveAttribute('title', 'Left nozzle');
    expect(right).toHaveTextContent('R');
    expect(right).toHaveAttribute('title', 'Right nozzle');
    // And on the chosen slot
    expect(within(trigger).getByTestId('slot-badge')).toHaveTextContent('L');
  });

  it('keeps the inlet letter and no nozzle badge with a Track Switch', async () => {
    const { trigger, listbox } = await renderWith(
      status({
        fila_switch: { installed: true, in_slots: [-1, 1], out_extruders: [0, 1], stat: 0, info: 2 },
        ams_switch_inlet: { '0': 'A', '1': 'B' },
        ams_extruder_map: {},
      } as Partial<PrinterStatus>),
    );

    expect(within(listbox).queryByTestId('slot-badge')).not.toBeInTheDocument();
    expect(within(trigger).queryByTestId('slot-badge')).not.toBeInTheDocument();
    expect(row(listbox, /Bambu PLA/)).toHaveTextContent('[L]');
    expect(row(listbox, /Bambu PETG/)).toHaveTextContent('[R]');
  });

  it('shows nothing on a single-nozzle printer', async () => {
    const { trigger, listbox } = await renderWith(status({ fila_switch: null }), singleNozzleReqs);

    expect(within(listbox).queryByTestId('slot-badge')).not.toBeInTheDocument();
    expect(within(trigger).queryByTestId('slot-badge')).not.toBeInTheDocument();
  });

  it('leaves the external spools to their Ext-L / Ext-R names', async () => {
    const { listbox } = await renderWith(
      status({
        fila_switch: null,
        ams_extruder_map: { '0': 1, '1': 0 },
        vt_tray: [
          { id: 254, tray_type: 'TPU', tray_color: '0000FF', tray_info_idx: 'GFU00', tray_sub_brands: 'Bambu TPU' },
          { id: 255, tray_type: 'ABS', tray_color: 'FFFFFF', tray_info_idx: 'GFB00', tray_sub_brands: 'Bambu ABS' },
        ],
      } as Partial<PrinterStatus>),
    );

    const extLeft = row(listbox, /Bambu TPU/);
    const extRight = row(listbox, /Bambu ABS/);
    expect(extLeft).toHaveTextContent('Ext-L');
    expect(extRight).toHaveTextContent('Ext-R');
    expect(within(extLeft).queryByTestId('slot-badge')).not.toBeInTheDocument();
    expect(within(extRight).queryByTestId('slot-badge')).not.toBeInTheDocument();
    expect(within(row(listbox, /Bambu PLA/)).getByTestId('slot-badge')).toHaveTextContent('L');
  });
});
