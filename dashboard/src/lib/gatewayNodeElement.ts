// © 2026 Patrick Matthews (Affinity Ops / Affinity Smart AI)
// SPDX-License-Identifier: Apache-2.0

/**
 * Safe DOM construction for the globe gateway-node markers.
 *
 * Tenant-controlled strings (company/tenant name, agent counts, ...) are only
 * ever assigned via `textContent` — NEVER interpolated into `innerHTML` — so
 * a stored name such as `<img src=x onerror=alert(1)>` renders as inert text.
 */

export interface GatewayNodeMarker {
  name: unknown;
  agents: unknown;
  color: string;
  glow: string;
  size: number;
}

// Only allow plain CSS colour literals we generate ourselves (hex / rgb[a]).
const SAFE_COLOR_RE = /^(#[0-9a-fA-F]{3,8}|rgba?\(\s*[0-9.,\s]+\))$/;
const FALLBACK_COLOR = '#ff2a2a';
const FALLBACK_GLOW = 'rgba(255, 42, 42, 0.4)';

function safeColor(value: unknown, fallback: string): string {
  return typeof value === 'string' && SAFE_COLOR_RE.test(value.trim()) ? value.trim() : fallback;
}

function safeNumber(value: unknown, fallback: number): number {
  const n = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(n) ? n : fallback;
}

export function createGatewayNodeElement(
  node: GatewayNodeMarker,
  onClick?: () => void,
): HTMLDivElement {
  const color = safeColor(node.color, FALLBACK_COLOR);
  const glow = safeColor(node.glow, FALLBACK_GLOW);
  const sizeFactor = safeNumber(node.size, 1);
  const size = 10 + sizeFactor * 6;
  const innerSize = 3 + sizeFactor * 2;

  const root = document.createElement('div');

  const wrapper = document.createElement('div');
  wrapper.style.cssText = 'cursor: pointer; position: relative;';

  const dot = document.createElement('div');
  dot.style.cssText = [
    `width: ${size}px`,
    `height: ${size}px`,
    'border-radius: 50%',
    `background: ${color}`,
    'display: flex',
    'align-items: center',
    'justify-content: center',
    'transform: translate(-50%, -50%)',
    `box-shadow: 0 0 ${size}px ${glow}, 0 0 ${size * 2}px ${glow}`,
    'animation: pulse-glow 2s ease-in-out infinite',
  ].join('; ');

  const inner = document.createElement('div');
  inner.style.cssText = `width: ${innerSize}px; height: ${innerSize}px; border-radius: 50%; background: white;`;
  dot.appendChild(inner);

  const labelWrap = document.createElement('div');
  labelWrap.style.cssText = `position: absolute; top: -14px; left: ${size / 2 + 6}px; white-space: nowrap; pointer-events: none;`;

  const label = document.createElement('div');
  label.style.cssText = [
    "font-family: 'JetBrains Mono', monospace",
    'font-size: 8px',
    'font-weight: bold',
    'background: rgba(0,0,0,0.85)',
    'color: white',
    'padding: 2px 8px',
    'border: 1px solid rgba(255,255,255,0.08)',
    'border-radius: 4px',
    `border-left: 2px solid ${color}`,
    'text-transform: uppercase',
    'letter-spacing: 0.05em',
    'backdrop-filter: blur(4px)',
  ].join('; ');

  // Tenant-controlled text → textContent ONLY.
  label.appendChild(document.createTextNode(String(node.name ?? '')));

  const agents = document.createElement('span');
  agents.style.cssText = `color: ${color}; margin-left: 6px; font-size: 7px;`;
  agents.textContent = `● ${String(node.agents ?? 0)} agents`;
  label.appendChild(agents);

  labelWrap.appendChild(label);
  wrapper.appendChild(dot);
  wrapper.appendChild(labelWrap);
  root.appendChild(wrapper);

  if (onClick) {
    root.onclick = onClick;
  }
  return root;
}
