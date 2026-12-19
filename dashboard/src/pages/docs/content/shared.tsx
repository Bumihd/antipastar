// Shared helpers for the documentation content.
//
// Every documentation (user / mdm / api) has a folder with one file per language.
// en.ts is the reference; all other languages are typed against the same type,
// so a missing section breaks the type check.
// New language: add <doc>/<code>.ts and register it in <doc>/index.ts.
// If a language is missing, the page falls back to English.

import { Fragment, type ReactNode } from 'react'
import type { Lang } from '../../../lib/i18n'
import { withProduct } from '../../../lib/brand'

export type DocSet<T> = { en: T } & Partial<Record<Lang, T>>

// Texts use the {product} placeholder like the locale files; filled once per document
const filled = new WeakMap<object, unknown>()

function fillProduct(value: unknown): unknown {
  if (typeof value === 'string') return withProduct(value)
  if (Array.isArray(value)) return value.map(fillProduct)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, fillProduct(v)]))
  }
  return value
}

export function pickDoc<T>(set: DocSet<T>, lang: Lang): T {
  const doc = (set[lang] ?? set.en) as T & object
  if (!filled.has(doc)) filled.set(doc, fillProduct(doc))
  return filled.get(doc) as T
}

/**
 * Minimal inline markup for documentation texts (no HTML in the language files):
 *   `code`   → <code>
 *   **bold** → <strong>
 */
export function Rich({ text }: { text: string }) {
  const parts: ReactNode[] = []
  const re = /`([^`]+)`|\*\*([^*]+)\*\*/g
  let last = 0
  let m: RegExpExecArray | null
  let i = 0
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) parts.push(<Fragment key={i++}>{text.slice(last, m.index)}</Fragment>)
    if (m[1] !== undefined) {
      parts.push(
        <code key={i++} style={inlineCode}>
          {m[1]}
        </code>,
      )
    } else {
      parts.push(
        <strong key={i++} style={{ fontWeight: 500, color: 'var(--text)' }}>
          {m[2]}
        </strong>,
      )
    }
    last = re.lastIndex
  }
  if (last < text.length) parts.push(<Fragment key={i}>{text.slice(last)}</Fragment>)
  return <>{parts}</>
}

const inlineCode: React.CSSProperties = {
  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
  fontSize: '0.95em',
  color: 'var(--text)',
  background: 'var(--bg-elevated)',
  border: '1px solid var(--border)',
  borderRadius: 4,
  padding: '0 4px',
}

export const codeBlock: React.CSSProperties = {
  background: 'var(--bg-elevated)',
  border: '1px solid var(--border)',
  borderRadius: 'var(--radius)',
  padding: '10px 12px',
  fontSize: 11.5,
  lineHeight: 1.6,
  color: 'var(--text)',
  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
  margin: '8px 0',
  overflowX: 'auto',
  whiteSpace: 'pre',
}
