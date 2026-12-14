import type { ReactNode } from 'react'

// Chip colors (DESIGN.md: color only carries meaning). CSS variables work in
// style properties; SVG chart attributes need the hex values (see RiskMap).
export const SEV_COLOR: Record<string, string> = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
}

export const ACTION_COLOR: Record<string, string> = {
  blocked: 'var(--sev-high)',
  blocked_hard: 'var(--sev-critical)',
  allowed: 'var(--sev-low)',
}

/** Severity/action chip: the color at 14% as background, the color as text. */
export function Chip({ color, children, title }: { color: string; children: ReactNode; title?: string }) {
  return (
    <span
      title={title}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        padding: '2px 8px',
        borderRadius: 4,
        fontSize: 11,
        fontWeight: 500,
        color,
        background: `color-mix(in srgb, ${color} 14%, transparent)`,
        border: `1px solid color-mix(in srgb, ${color} 28%, transparent)`,
      }}
    >
      {children}
    </span>
  )
}
