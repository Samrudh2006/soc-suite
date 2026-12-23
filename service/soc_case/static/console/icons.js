/* Custom icon set: 24 px grid, 1.6 px stroke, currentColor, no fills
 * except the two state dots. One shape language across the console. */
const ICONS = {
  beacon: '<circle cx="12" cy="12" r="2" fill="currentColor" stroke="none"/><path d="M7.8 16.2a6 6 0 0 1 0-8.4M16.2 7.8a6 6 0 0 1 0 8.4"/><path d="M5 19a9.5 9.5 0 0 1 0-14M19 5a9.5 9.5 0 0 1 0 14"/>',
  session: '<path d="M9.5 14.5 14.5 9.5"/><path d="M11 6.5 12.6 5a4 4 0 0 1 5.6 5.6L16.6 12"/><path d="M13 17.5 11.4 19a4 4 0 0 1-5.6-5.6L7.4 12"/>',
  dns: '<path d="M12 4v5"/><path d="M12 9 6.5 14.5M12 9l5.5 5.5"/><circle cx="12" cy="19" r="1.6"/><circle cx="6.5" cy="16.5" r="1.6"/><circle cx="17.5" cy="16.5" r="1.6"/>',
  tls: '<path d="M5 12h4M15 12h4"/><path d="M9 8.5a4.5 4.5 0 0 1 6 0"/><path d="M9 15.5a4.5 4.5 0 0 0 6 0"/><circle cx="12" cy="12" r="1.6" fill="currentColor" stroke="none"/>',
  overview: '<path d="M4 19V9M10 19V5M16 19v-7M22 19H2"/>',
  case: '<path d="M4 8.5h16v10.5H4z"/><path d="M9 8.5V6h6v2.5"/>',
  export: '<path d="M12 4v10"/><path d="M8.5 10.5 12 14l3.5-3.5"/><path d="M5 17.5V20h14v-2.5"/>',
  replay: '<path d="M7 5.5 18 12 7 18.5z"/>',
  search: '<circle cx="11" cy="11" r="5.5"/><path d="M15.2 15.2 20 20"/>',
  empty: '<circle cx="12" cy="12" r="8"/><path d="M12 12 17 7"/><circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none"/>',
  alert: '<path d="M12 4 21 19H3z"/><path d="M12 10v4"/><circle cx="12" cy="16.6" r=".9" fill="currentColor" stroke="none"/>',
  close: '<path d="M6 6l12 12M18 6 6 18"/>',
};

function icon(name, size = 16, cls = "") {
  return `<svg class="ico ${cls}" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none"
    stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"
    aria-hidden="true">${ICONS[name] || ""}</svg>`;
}
