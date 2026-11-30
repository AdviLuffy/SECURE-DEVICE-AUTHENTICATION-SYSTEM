// Presentation helpers for hardware labels. The label text itself always comes from
// the backend (derived from hardware_type); this only picks badge styling.

export const badgeClassFor = (isSimulated: boolean | null | undefined): string =>
  isSimulated === false ? 'badge badge-warning' : 'badge badge-simulated';

/** "Simulated" for simulated readings/devices; "ZedBoard Prototype" otherwise. */
export const sourceLabelFor = (isSimulated: boolean): string =>
  isSimulated ? 'Simulated' : 'ZedBoard Prototype';
