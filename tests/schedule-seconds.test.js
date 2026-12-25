import { describe, it, expect } from 'vitest';
import { validateJunosInput } from '../src/security/junos-input-validation.js';
import { convertToSrxSetCommands } from '../src/converters/srx-converter.js';
import { buildSrxXml } from '../src/converters/srx-xml-builder.js';

const config = (start, end) => ({
  metadata: {}, zones: [], security_policies: [],
  schedules: [{ name: 'office', type: 'recurring', days: ['monday'], start, end }],
});

describe('recurring schedule times', () => {
  it.each([['08:00', '18:00'], ['08:00:00', '18:30:59']])('emits %s to %s in both outputs', (start, end) => {
    expect(convertToSrxSetCommands(config(start, end)).commands)
      .toContain(`set schedulers scheduler office monday start-time ${start} stop-time ${end}`);
    const { xml } = buildSrxXml(config(start, end));
    expect(xml).toContain(`<start-time>${start}</start-time>`);
    expect(xml).toContain(`<stop-time>${end}</stop-time>`);
  });

  it('keeps different times per day in both outputs', () => {
    const source = config('08:00', '20:00');
    source.schedules[0].days = ['Mon', 'Sat'];
    source.schedules[0].day_times = { Mon: { start: '08:00', end: '20:00' }, Sat: { start: '09:00', end: '12:00' } };
    expect(convertToSrxSetCommands(source).commands).toContain('set schedulers scheduler office saturday start-time 09:00 stop-time 12:00');
    expect(buildSrxXml(source).xml).toMatch(/<saturday>\s*<start-time>09:00<\/start-time>\s*<stop-time>12:00<\/stop-time>/);
    source.schedules[0].day_times.Sat.end = '12:00 x';
    expect(() => validateJunosInput(source)).toThrow(/day_times\.Sat\.end/);
  });

  it.each(['24:00', '08:60', '08:00:60', '08:00:00:00', '08:00:', '8:00', '08:00 daily', '08:00;x'])('refuses %j', (start) => {
    expect(() => validateJunosInput(config(start, '18:00'))).toThrow(/schedules\[0\]\.start/);
  });
});
