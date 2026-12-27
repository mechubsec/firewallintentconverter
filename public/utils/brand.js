export const BRAND = Object.freeze({
  product: 'firewallintentconverter',
  endorsement: 'a mechub project',
  accessibleName: 'firewallintentconverter · a mechub project',
});

/** The flat orange mark serves both themes. */
export function brandMarkFilename() {
  return 'mechub-mark.svg';
}

export function brandAssetUrl(filename, baseUrl = import.meta.env.BASE_URL) {
  return `${baseUrl}brand/${filename}`;
}

export const BRAND_COLORS = Object.freeze({
  ink0: '#111110',
  ink1: '#1b1b19',
  ink2: '#282724',
  border: '#393834',
  text1: '#f6f3eb',
  text2: '#bcbab2',
  text3: '#a3a199',
  orange: '#ff6429',
  signal: '#ff803f',
  signalDeep: '#ba3909',
  cobalt: '#2355d9',
  cobaltLight: '#79adff',
  juniper: '#90C641',
  success: '#34D399',
  warning: '#FBBF24',
  error: '#F87171',
  info: '#22d3ee',
});

export function reportBrandLockup() {
  return `<div class="report-brand" aria-label="${BRAND.accessibleName}">
    <svg class="mechub-report-mark" viewBox="0 0 360 276" aria-hidden="true">
      <path fill="${BRAND_COLORS.orange}" d="M0 0H90L180 102 270 0H360L180 205Z M0 26L80 117V276H0Z M360 26L280 117V276H360Z"/>
    </svg>
    <span class="report-brand-name">${BRAND.product}</span><span class="report-endorsement"> · ${BRAND.endorsement}</span>
  </div>`;
}
