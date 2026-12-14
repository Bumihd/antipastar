import { useEffect, useRef, useState } from 'react'
import { Eye, Pencil, Plus, RefreshCw, Send, Trash, X } from 'lucide-react'
import { useLang } from '../../lib/LangContext'
import { useAuth } from '../../lib/auth'
import {
  siem,
  type SiemConfigValue,
  type SiemFieldSpec,
  type SiemHealthState,
  type SiemIntegration,
  type SiemIntegrationInput,
  type SiemKind,
  type SiemKindSpec,
  type SiemKinds,
  type SiemSecretSpec,
} from '../../lib/api'
import { fmtDateTime, fmtNumber } from '../../lib/format'
import type { Lang } from '../../lib/i18n'
import { Card, Btn, Alert } from '../../components/ui/Card'
import { Chip } from '../../components/ui/Chip'

// SIEM integrations: destinations the server forwards events to.
// Reading: itsec, infosec, admin, dataprivacy. Changing: itsec and infosec –
// the server enforces both, the checks here only hide buttons.
//
// Secrets are write-only: never prefilled, only "set" / "not set" is shown.
// Typed values live in the draft only while the form is open; the draft is
// dropped after a save and on cancel.

const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const
const ACTIONS = ['blocked', 'blocked_hard', 'allowed'] as const
const TEST_REFRESH_MS = 6000

// Color only where it means something: delivery problems in the "high" color,
// everything else neutral (no green for status, see DESIGN.md).
const STATE_COLOR: Record<SiemHealthState, string> = {
  new: 'var(--sev-low)',
  ok: 'var(--text-muted)',
  failing: 'var(--sev-high)',
  paused: 'var(--sev-high)',
  disabled: 'var(--sev-low)',
}

type T = (key: string, vars?: Record<string, string | number>) => string

interface Draft {
  name: string
  kind: SiemKind
  enabled: boolean
  // Form values as typed; empty = not set (the server applies the default)
  config: Record<string, string>
  // New secret values; empty = keep the stored value
  secrets: Record<string, string>
  min_severity: string
  actions: string[]
  include_url_hash: boolean
}

function emptyDraft(kind: SiemKind): Draft {
  return {
    name: '',
    kind,
    enabled: false,
    config: {},
    secrets: {},
    min_severity: 'low',
    actions: [...ACTIONS],
    include_url_hash: false,
  }
}

function draftFrom(i: SiemIntegration): Draft {
  const config: Record<string, string> = {}
  for (const [k, v] of Object.entries(i.config)) config[k] = v === null || v === undefined ? '' : String(v)
  return {
    name: i.name,
    kind: i.kind,
    enabled: i.enabled,
    config,
    secrets: {},
    min_severity: i.min_severity,
    actions: [...i.actions],
    include_url_hash: i.include_url_hash,
  }
}

function buildConfig(spec: SiemKindSpec, values: Record<string, string>): Record<string, SiemConfigValue> {
  const out: Record<string, SiemConfigValue> = {}
  for (const f of spec.fields) {
    const raw = values[f.name] ?? ''
    if (!raw.trim()) continue // not set → default
    if (f.type === 'integer') {
      const n = Number(raw.trim())
      out[f.name] = Number.isFinite(n) ? n : raw // the server reports a wrong type
    } else if (f.type === 'boolean') {
      out[f.name] = raw === 'true'
    } else {
      out[f.name] = f.multiline ? raw : raw.trim()
    }
  }
  return out
}

function buildSecrets(values: Record<string, string>): Record<string, string> {
  // Only fields with a new value; empty means "keep"
  return Object.fromEntries(Object.entries(values).filter(([, v]) => v.trim() !== ''))
}

/** Stored settings as a request body, for actions outside the form (clear a secret). */
function bodyFromStored(i: SiemIntegration): SiemIntegrationInput {
  return {
    name: i.name,
    kind: i.kind,
    enabled: i.enabled,
    config: i.config,
    secrets: {},
    min_severity: i.min_severity,
    actions: i.actions,
    include_url_hash: i.include_url_hash,
  }
}

/** Translated text if the key exists, otherwise the fallback. */
function tOr(t: T, key: string, fallback: string): string {
  const s = t(key)
  return s === key ? fallback : s
}

// Secrets holding a PEM key need line breaks: masked text area instead of a one-line field
function isMultilineSecret(name: string): boolean {
  return name.endsWith('_key') || name.endsWith('_pem')
}

export default function SiemIntegrations() {
  const { t, lang } = useLang()
  const { user } = useAuth()
  const canWrite = user?.role === 'itsec' || user?.role === 'infosec'

  const [kinds, setKinds] = useState<SiemKinds | null>(null)
  const [items, setItems] = useState<SiemIntegration[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [formError, setFormError] = useState('')
  const [notice, setNotice] = useState('')
  const [editing, setEditing] = useState<{ id: string | null } | null>(null)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [saving, setSaving] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null)
  const editorRef = useRef<HTMLDivElement>(null)
  const newBtnRef = useRef<HTMLDivElement>(null)

  const load = () =>
    Promise.all([siem.kinds(), siem.list()])
      .then(([k, list]) => {
        setKinds(k)
        setItems(list)
        setError('')
      })
      .catch((e: any) => setError(e?.message || t('load_failed')))
      .finally(() => setLoading(false))

  useEffect(() => {
    load()
    return () => {
      if (refreshTimer.current) clearTimeout(refreshTimer.current)
    }
  }, [])

  // Focus: the first field when the form opens, the "new" button when it closes
  const editKey = editing ? (editing.id ?? 'new') : null
  const prevEditKey = useRef<string | null>(null)
  useEffect(() => {
    if (editKey) {
      editorRef.current?.scrollIntoView({ block: 'nearest' })
      // First usable form field; read-only (all fields disabled): the close button
      const all = [...(editorRef.current?.querySelectorAll<HTMLElement>('input, select, textarea, button') ?? [])]
      const usable = all.filter(el => el.matches(':enabled'))
      ;(usable.find(el => el.tagName !== 'BUTTON') ?? usable[0])?.focus()
    } else if (prevEditKey.current) {
      newBtnRef.current?.querySelector<HTMLElement>('button')?.focus()
    }
    prevEditKey.current = editKey
  }, [editKey])

  const specOf = (kind: SiemKind) => kinds?.kinds.find(k => k.kind === kind)
  const editingItem = editing?.id ? items.find(i => i.id === editing.id) : undefined

  const close = () => {
    setEditing(null)
    setDraft(null) // drops typed secrets
    setFormError('')
  }

  const openNew = () => {
    if (!kinds?.kinds.length) return
    setNotice('')
    setFormError('')
    setDraft(emptyDraft(kinds.kinds[0].kind))
    setEditing({ id: null })
  }

  const openEdit = (i: SiemIntegration) => {
    setNotice('')
    setFormError('')
    setDraft(draftFrom(i))
    setEditing({ id: i.id })
  }

  const save = async () => {
    if (!draft || !editing) return
    const spec = specOf(draft.kind)
    if (!spec) return
    setSaving(true)
    setFormError('')
    const body: SiemIntegrationInput = {
      name: draft.name.trim(),
      kind: draft.kind,
      enabled: draft.enabled,
      config: buildConfig(spec, draft.config),
      secrets: buildSecrets(draft.secrets),
      min_severity: draft.min_severity,
      actions: draft.actions,
      include_url_hash: draft.include_url_hash,
    }
    try {
      const saved = editing.id ? await siem.update(editing.id, body) : await siem.create(body)
      setItems(list => {
        const rest = list.filter(x => x.id !== saved.id)
        return [...rest, saved].sort((a, b) => a.name.localeCompare(b.name))
      })
      close()
      setNotice(t(editing.id ? 'siem_saved' : 'siem_created', { name: saved.name }))
    } catch (e: any) {
      setFormError(e?.message || t('siem_err_save'))
    } finally {
      setSaving(false)
    }
  }

  const clearSecret = async (i: SiemIntegration, field: string, label: string) => {
    if (!confirm(t('siem_secret_clear_confirm', { field: label, name: i.name }))) return
    setBusyId(i.id)
    setFormError('')
    try {
      const saved = await siem.update(i.id, { ...bodyFromStored(i), secrets: { [field]: null } })
      setItems(list => list.map(x => (x.id === saved.id ? saved : x)))
      setDraft(d => (d ? { ...d, secrets: { ...d.secrets, [field]: '' } } : d))
      setNotice(t('siem_secret_cleared', { field: label, name: saved.name }))
    } catch (e: any) {
      setFormError(e?.message || t('siem_err_save'))
    } finally {
      setBusyId(null)
    }
  }

  const remove = async (i: SiemIntegration) => {
    if (!confirm(t('siem_delete_confirm', { name: i.name, n: i.health.queued }))) return
    setBusyId(i.id)
    setError('')
    try {
      await siem.delete(i.id)
      if (editing?.id === i.id) close()
      setItems(list => list.filter(x => x.id !== i.id))
      setNotice(t('siem_deleted', { name: i.name }))
    } catch (e: any) {
      setError(e?.message || t('siem_err_delete'))
    } finally {
      setBusyId(null)
    }
  }

  const sendTest = async (i: SiemIntegration) => {
    setBusyId(i.id)
    setError('')
    setNotice('')
    try {
      await siem.test(i.id)
      setNotice(t('siem_test_queued', { name: i.name }))
      // Show the outcome of the delivery without a manual refresh
      if (refreshTimer.current) clearTimeout(refreshTimer.current)
      refreshTimer.current = setTimeout(() => {
        refreshTimer.current = null
        load()
      }, TEST_REFRESH_MS)
    } catch (e: any) {
      setError(e?.message || t('siem_err_test'))
    } finally {
      setBusyId(null)
    }
  }

  const refresh = () => {
    setLoading(true)
    load()
  }

  return (
    <div style={{ maxWidth: 1120 }}>
      <div
        style={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 16,
          flexWrap: 'wrap',
          marginBottom: 16,
        }}
      >
        <div style={{ minWidth: 0, flex: '1 1 420px' }}>
          <h1 style={{ fontSize: 16, fontWeight: 500 }}>{t('siem_h1')}</h1>
          <p style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 4, lineHeight: 1.6, maxWidth: 760 }}>
            {t('siem_intro')}
          </p>
        </div>
        {canWrite && !editing && (
          <div ref={newBtnRef}>
            <Btn type="button" onClick={openNew} disabled={!kinds?.kinds.length}>
              <Plus size={14} />
              {t('siem_new')}
            </Btn>
          </div>
        )}
      </div>

      {kinds && !kinds.secrets_available && (
        <div style={{ marginBottom: 12 }}>
          <Alert type="warning">
            <div style={{ fontWeight: 500 }}>{t('siem_no_key_title')}</div>
            <div>{t('siem_no_key_text')}</div>
          </Alert>
        </div>
      )}

      <div aria-live="polite" role="status">
        {notice && (
          <div style={noticeBox}>
            <span style={{ flex: 1 }}>{notice}</span>
            <button type="button" style={iconBtn} onClick={() => setNotice('')} aria-label={t('siem_dismiss')}>
              <X size={14} />
            </button>
          </div>
        )}
      </div>

      {error && (
        <div style={{ marginBottom: 12 }} role="alert">
          <Alert>{error}</Alert>
        </div>
      )}

      {editing && draft && kinds && (
        <div ref={editorRef} style={{ marginBottom: 16, scrollMarginTop: 64 }}>
          <Editor
            t={t}
            kinds={kinds}
            draft={draft}
            setDraft={setDraft}
            item={editingItem}
            isNew={!editing.id}
            readOnly={!canWrite}
            saving={saving}
            busy={!!editingItem && busyId === editingItem.id}
            error={formError}
            onSave={save}
            onCancel={close}
            onClearSecret={clearSecret}
          />
        </div>
      )}

      <Card
        title={`${t('siem_list_title')} · ${items.length}`}
        action={
          <Btn type="button" size="sm" variant="secondary" onClick={refresh} disabled={loading}>
            <RefreshCw size={13} />
            {t('siem_refresh')}
          </Btn>
        }
        style={{ overflow: 'visible' }}
      >
        {loading && items.length === 0 && (
          <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>{t('loading_short')}</div>
        )}
        {!loading && items.length === 0 && (
          <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>{t('siem_empty')}</div>
        )}

        {items.length > 0 && (
          <div style={{ overflowX: 'auto', margin: '-16px' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12.5 }}>
              <thead>
                <tr>
                  <th style={th}>{t('siem_col_name')}</th>
                  <th style={th}>{t('siem_col_kind')}</th>
                  <th style={th}>{t('siem_col_state')}</th>
                  <th style={{ ...th, textAlign: 'right' }}>{t('siem_col_queued')}</th>
                  <th style={{ ...th, textAlign: 'right' }}>{t('siem_col_dead')}</th>
                  <th style={th}>{t('siem_col_last_success')}</th>
                  <th style={th}>{t('siem_col_last_error')}</th>
                  <th style={{ ...th, textAlign: 'right' }}>
                    <span style={srOnly}>{t('siem_col_actions')}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map(i => (
                  <Row
                    key={i.id}
                    t={t}
                    lang={lang}
                    item={i}
                    selected={editing?.id === i.id}
                    canWrite={canWrite}
                    busy={busyId === i.id}
                    onOpen={() => openEdit(i)}
                    onTest={() => sendTest(i)}
                    onDelete={() => remove(i)}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

// ── List row ──────────────────────────────────────────────────────

function Row({
  t,
  lang,
  item: i,
  selected,
  canWrite,
  busy,
  onOpen,
  onTest,
  onDelete,
}: {
  t: T
  lang: Lang
  item: SiemIntegration
  selected: boolean
  canWrite: boolean
  busy: boolean
  onOpen: () => void
  onTest: () => void
  onDelete: () => void
}) {
  const h = i.health
  const stateTitle =
    h.state === 'paused' && h.backoff_until
      ? t('siem_paused_until', { time: fmtDateTime(h.backoff_until, lang) })
      : h.state === 'failing'
        ? t('siem_failures', { n: h.consecutive_failures })
        : undefined
  return (
    <tr style={{ background: selected ? 'var(--bg-elevated)' : undefined }}>
      <td style={{ ...td, minWidth: 200 }}>
        <div style={{ color: i.enabled ? 'var(--text)' : 'var(--text-muted)' }}>{i.name}</div>
        {h.insecure_transport && (
          <div style={{ fontSize: 11, color: 'var(--sev-high)', marginTop: 2 }}>{t('siem_insecure')}</div>
        )}
      </td>
      <td style={{ ...td, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
        {tOr(t, 'siem_kind_' + i.kind, i.kind)}
      </td>
      <td style={td}>
        <Chip color={STATE_COLOR[h.state] ?? 'var(--sev-low)'} title={stateTitle}>
          {tOr(t, 'siem_state_' + h.state, h.state)}
        </Chip>
        {stateTitle && <span style={srOnly}>{stateTitle}</span>}
      </td>
      <td style={{ ...td, ...num }}>{fmtNumber(h.queued, lang)}</td>
      <td style={{ ...td, ...num, color: h.dead > 0 ? 'var(--sev-high)' : 'var(--text-muted)' }}>
        {fmtNumber(h.dead, lang)}
      </td>
      <td style={{ ...td, ...mono, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
        {h.last_success_at ? fmtDateTime(h.last_success_at, lang) : t('siem_never')}
      </td>
      <td style={{ ...td, maxWidth: 280 }}>
        {h.last_error ? (
          <>
            <div
              title={h.last_error}
              style={{
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
                color: 'var(--text-muted)',
              }}
            >
              {h.last_error}
            </div>
            <div style={{ ...mono, fontSize: 11, color: 'var(--text-hint)', marginTop: 2 }}>
              {fmtDateTime(h.last_error_at, lang)}
            </div>
          </>
        ) : (
          <span style={{ color: 'var(--text-hint)' }}>—</span>
        )}
      </td>
      <td style={{ ...td, textAlign: 'right', whiteSpace: 'nowrap' }}>
        <span style={{ display: 'inline-flex', gap: 2 }}>
          {canWrite && (
            <button
              type="button"
              style={iconBtn}
              onClick={onTest}
              disabled={busy}
              title={t('siem_test')}
              aria-label={`${t('siem_test')}: ${i.name}`}
            >
              <Send size={14} />
            </button>
          )}
          <button
            type="button"
            style={iconBtn}
            onClick={onOpen}
            title={canWrite ? t('siem_edit') : t('siem_view')}
            aria-label={`${canWrite ? t('siem_edit') : t('siem_view')}: ${i.name}`}
          >
            {canWrite ? <Pencil size={14} /> : <Eye size={14} />}
          </button>
          {canWrite && (
            <button
              type="button"
              style={{ ...iconBtn, color: 'var(--sev-critical)' }}
              onClick={onDelete}
              disabled={busy}
              title={t('delete')}
              aria-label={`${t('delete')}: ${i.name}`}
            >
              <Trash size={14} />
            </button>
          )}
        </span>
      </td>
    </tr>
  )
}

// ── Form ──────────────────────────────────────────────────────────

function Editor({
  t,
  kinds,
  draft,
  setDraft,
  item,
  isNew,
  readOnly,
  saving,
  busy,
  error,
  onSave,
  onCancel,
  onClearSecret,
}: {
  t: T
  kinds: SiemKinds
  draft: Draft
  setDraft: React.Dispatch<React.SetStateAction<Draft | null>>
  item: SiemIntegration | undefined
  isNew: boolean
  readOnly: boolean
  saving: boolean
  busy: boolean
  error: string
  onSave: () => void
  onCancel: () => void
  onClearSecret: (i: SiemIntegration, field: string, label: string) => void
}) {
  const spec = kinds.kinds.find(k => k.kind === draft.kind)
  const set = (patch: Partial<Draft>) => setDraft(d => (d ? { ...d, ...patch } : d))
  const setConfig = (name: string, value: string) =>
    setDraft(d => (d ? { ...d, config: { ...d.config, [name]: value } } : d))
  const setSecret = (name: string, value: string) =>
    setDraft(d => (d ? { ...d, secrets: { ...d.secrets, [name]: value } } : d))
  const toggleAction = (a: string, on: boolean) =>
    set({
      actions: on ? ACTIONS.filter(x => x === a || draft.actions.includes(x)) : draft.actions.filter(x => x !== a),
    })

  const title = isNew
    ? t('siem_new')
    : readOnly
      ? t('siem_view_title', { name: item?.name ?? '' })
      : t('siem_edit_title', { name: item?.name ?? '' })
  const noActions = draft.actions.length === 0
  const id = (name: string) => `siem-${name}`

  return (
    <Card
      title={title}
      action={
        <button type="button" style={iconBtn} onClick={onCancel} aria-label={t('siem_close')} title={t('siem_close')}>
          <X size={14} />
        </button>
      }
    >
      <form
        onSubmit={e => {
          e.preventDefault()
          if (!readOnly && !noActions) onSave()
        }}
      >
        <fieldset disabled={readOnly || saving} style={fieldsetReset}>
          {/* General */}
          <div style={grid}>
            <div>
              <label htmlFor={id('name')} style={labelStyle}>
                {t('siem_field_name')}
              </label>
              <input
                id={id('name')}
                style={inputStyle}
                value={draft.name}
                onChange={e => set({ name: e.target.value })}
                required
                maxLength={80}
                autoComplete="off"
              />
            </div>
            <div>
              <label htmlFor={id('kind')} style={labelStyle}>
                {t('siem_field_kind')}
              </label>
              <select
                id={id('kind')}
                style={inputStyle}
                value={draft.kind}
                disabled={!isNew}
                aria-describedby={isNew ? undefined : id('kind-hint')}
                onChange={e => set({ kind: e.target.value as SiemKind, config: {}, secrets: {} })}
              >
                {kinds.kinds.map(k => (
                  <option key={k.kind} value={k.kind}>
                    {tOr(t, 'siem_kind_' + k.kind, k.kind)}
                  </option>
                ))}
              </select>
              {!isNew && (
                <div id={id('kind-hint')} style={hintStyle}>
                  {t('siem_type_fixed')}
                </div>
              )}
            </div>
            <div style={{ alignSelf: 'end' }}>
              <CheckBox
                label={t('siem_field_enabled')}
                hint={t('siem_field_enabled_hint')}
                checked={draft.enabled}
                onChange={v => set({ enabled: v })}
              />
            </div>
          </div>

          {/* Connection */}
          {spec && spec.fields.length > 0 && (
            <Section title={t('siem_section_connection')}>
              <div style={grid}>
                {spec.fields.map(f => (
                  <ConfigField
                    key={f.name}
                    t={t}
                    field={f}
                    id={id('cfg-' + f.name)}
                    value={draft.config[f.name] ?? ''}
                    onChange={v => setConfig(f.name, v)}
                  />
                ))}
              </div>
            </Section>
          )}

          {/* Secrets */}
          {spec && spec.secret_fields.length > 0 && (
            <Section title={t('siem_section_secrets')}>
              <p style={{ ...hintStyle, marginTop: 0, marginBottom: 10 }}>{t('siem_secrets_hint')}</p>
              <div style={grid}>
                {spec.secret_fields.map(s => (
                  <SecretField
                    key={s.name}
                    t={t}
                    spec={s}
                    id={id('secret-' + s.name)}
                    value={draft.secrets[s.name] ?? ''}
                    isSet={!!item?.secrets_set[s.name]}
                    needed={s.required || (!!s.required_with && !!(draft.config[s.required_with] ?? '').trim())}
                    available={kinds.secrets_available}
                    readOnly={readOnly}
                    busy={busy}
                    onChange={v => setSecret(s.name, v)}
                    onClear={label => item && onClearSecret(item, s.name, label)}
                  />
                ))}
              </div>
            </Section>
          )}

          {/* Filter */}
          <Section title={t('siem_section_filter')}>
            <div style={grid}>
              <div>
                <label htmlFor={id('min-severity')} style={labelStyle}>
                  {t('siem_field_min_severity')}
                </label>
                <select
                  id={id('min-severity')}
                  style={inputStyle}
                  value={draft.min_severity}
                  onChange={e => set({ min_severity: e.target.value })}
                >
                  {SEVERITIES.map(s => (
                    <option key={s} value={s}>
                      {t('sev_' + s)}
                    </option>
                  ))}
                </select>
                <div style={hintStyle}>{t('siem_field_min_severity_hint')}</div>
              </div>
              <fieldset style={fieldsetReset} aria-describedby={noActions ? id('actions-hint') : undefined}>
                <legend style={labelStyle}>{t('siem_field_actions')}</legend>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {ACTIONS.map(a => (
                    <CheckBox
                      key={a}
                      label={t('action_' + a)}
                      checked={draft.actions.includes(a)}
                      onChange={v => toggleAction(a, v)}
                    />
                  ))}
                </div>
                {noActions && (
                  <div id={id('actions-hint')} style={{ ...hintStyle, color: 'var(--sev-high)' }}>
                    {t('siem_actions_required')}
                  </div>
                )}
              </fieldset>
              <div>
                <CheckBox
                  label={t('siem_field_url_hash')}
                  hint={t('siem_field_url_hash_hint')}
                  checked={draft.include_url_hash}
                  onChange={v => set({ include_url_hash: v })}
                />
              </div>
            </div>
          </Section>
        </fieldset>

        {error && (
          <div style={{ marginTop: 12 }} role="alert">
            <Alert>{error}</Alert>
          </div>
        )}

        <div style={{ display: 'flex', gap: 8, marginTop: 16, flexWrap: 'wrap' }}>
          {!readOnly && (
            <Btn type="submit" disabled={saving || noActions}>
              {saving ? '…' : isNew ? t('siem_create') : t('siem_save')}
            </Btn>
          )}
          <Btn type="button" variant="secondary" onClick={onCancel}>
            {readOnly ? t('siem_close') : t('siem_cancel')}
          </Btn>
        </div>
      </form>
    </Card>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section style={{ marginTop: 20 }}>
      <h2 style={{ fontSize: 13, fontWeight: 500, marginBottom: 10 }}>{title}</h2>
      {children}
    </section>
  )
}

function FieldLabel({ t, htmlFor, name, prefix }: { t: T; htmlFor: string; name: string; prefix: string }) {
  return (
    <label htmlFor={htmlFor} style={labelStyle}>
      {tOr(t, prefix + name, name)}{' '}
      <code style={{ fontSize: 11, color: 'var(--text-hint)' }} aria-hidden="true">
        {name}
      </code>
    </label>
  )
}

function ConfigField({
  t,
  field: f,
  id,
  value,
  onChange,
}: {
  t: T
  field: SiemFieldSpec
  id: string
  value: string
  onChange: (v: string) => void
}) {
  const hintKey = 'siem_hint_' + f.name
  const hint = tOr(t, hintKey, '')
  const hintId = hint ? id + '-hint' : undefined
  const placeholder = f.default !== null && f.default !== undefined ? String(f.default) : undefined
  const common = {
    id,
    value,
    required: f.required,
    'aria-describedby': hintId,
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>) =>
      onChange(e.target.value),
  }

  let control: React.ReactNode
  if (f.choices || f.type === 'boolean') {
    const choices = f.choices ?? ['true', 'false']
    const emptyLabel =
      f.required && placeholder === undefined
        ? t('siem_choose')
        : placeholder !== undefined
          ? t('siem_default_value', { value: placeholder })
          : t('siem_automatic')
    control = (
      <select {...common} style={inputStyle}>
        <option value="">{emptyLabel}</option>
        {choices.map(c => (
          <option key={c} value={c}>
            {c}
          </option>
        ))}
      </select>
    )
  } else if (f.multiline) {
    control = (
      <textarea
        {...common}
        rows={5}
        maxLength={f.max_length ?? undefined}
        spellCheck={false}
        autoComplete="off"
        placeholder="-----BEGIN CERTIFICATE-----"
        style={{ ...inputStyle, ...mono, fontSize: 12, resize: 'vertical' }}
      />
    )
  } else {
    control = (
      <input
        {...common}
        type={f.type === 'integer' ? 'number' : 'text'}
        min={f.minimum ?? undefined}
        max={f.maximum ?? undefined}
        minLength={f.min_length ?? undefined}
        maxLength={f.max_length ?? undefined}
        pattern={f.pattern ? f.pattern.replace(/^\^/, '').replace(/\$$/, '') : undefined}
        placeholder={placeholder}
        spellCheck={false}
        autoComplete="off"
        style={{ ...inputStyle, ...(f.type === 'integer' ? num : {}) }}
      />
    )
  }

  return (
    <div style={f.multiline ? { gridColumn: '1 / -1' } : undefined}>
      <FieldLabel t={t} htmlFor={id} name={f.name} prefix="siem_cfg_" />
      {control}
      {hint && (
        <div id={hintId} style={hintStyle}>
          {hint}
        </div>
      )}
    </div>
  )
}

function SecretField({
  t,
  spec: s,
  id,
  value,
  isSet,
  needed,
  available,
  readOnly,
  busy,
  onChange,
  onClear,
}: {
  t: T
  spec: SiemSecretSpec
  id: string
  value: string
  isSet: boolean
  needed: boolean
  available: boolean
  readOnly: boolean
  busy: boolean
  onChange: (v: string) => void
  onClear: (label: string) => void
}) {
  const label = tOr(t, 'siem_sfield_' + s.name, s.name)
  const statusId = id + '-status'
  const hint = tOr(t, 'siem_shint_' + s.name, '')
  const hintId = id + '-hint'
  const multiline = isMultilineSecret(s.name)
  const placeholder = isSet ? t('siem_secret_keep') : undefined
  const common = {
    id,
    value,
    required: needed && !isSet && available,
    disabled: !available,
    'aria-describedby': hint ? `${statusId} ${hintId}` : statusId,
    autoComplete: 'off',
    spellCheck: false,
    placeholder,
  }
  return (
    <div style={multiline ? { gridColumn: '1 / -1' } : undefined}>
      <FieldLabel t={t} htmlFor={id} name={s.name} prefix="siem_sfield_" />
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: readOnly ? 0 : 6 }}>
        <span aria-hidden="true">
          <Chip color="var(--sev-low)">{isSet ? t('siem_secret_set') : t('siem_secret_not_set')}</Chip>
        </span>
        <span id={statusId} style={srOnly}>
          {isSet ? t('siem_secret_set') : t('siem_secret_not_set')}
          {needed && !isSet ? ` · ${t('siem_secret_needed')}` : ''}
        </span>
        {needed && !isSet && (
          <span aria-hidden="true" style={{ fontSize: 11, color: 'var(--text-hint)' }}>
            {t('siem_secret_needed')}
          </span>
        )}
        {!readOnly && isSet && (
          <Btn type="button" size="sm" variant="ghost" disabled={busy} onClick={() => onClear(label)}>
            {t('siem_secret_clear')}
          </Btn>
        )}
      </div>
      {!readOnly &&
        (multiline ? (
          <textarea
            {...common}
            rows={4}
            onChange={e => onChange(e.target.value)}
            // Masked like a password field; the value never leaves this form except in the request
            style={{ ...inputStyle, ...mono, fontSize: 12, resize: 'vertical', WebkitTextSecurity: 'disc' } as any}
          />
        ) : (
          <input {...common} type="password" onChange={e => onChange(e.target.value)} style={inputStyle} />
        ))}
      {hint && (
        <div id={hintId} style={hintStyle}>
          {hint}
        </div>
      )}
    </div>
  )
}

function CheckBox({
  label,
  hint,
  checked,
  onChange,
}: {
  label: string
  hint?: string
  checked: boolean
  onChange: (v: boolean) => void
}) {
  return (
    <label
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        gap: 6,
        fontSize: 12.5,
        color: 'var(--text-muted)',
        cursor: 'pointer',
      }}
    >
      <input type="checkbox" checked={checked} onChange={e => onChange(e.target.checked)} style={{ marginTop: 2 }} />
      <span>
        {label}
        {hint && <span style={{ display: 'block', fontSize: 11, color: 'var(--text-hint)' }}>{hint}</span>}
      </span>
    </label>
  )
}

// ── Styles ────────────────────────────────────────────────────────

const grid: React.CSSProperties = {
  display: 'grid',
  gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
  gap: 12,
}
const fieldsetReset: React.CSSProperties = { border: 'none', margin: 0, padding: 0, minWidth: 0 }
const labelStyle: React.CSSProperties = {
  display: 'block',
  fontSize: 12,
  color: 'var(--text-muted)',
  marginBottom: 6,
  padding: 0,
}
const hintStyle: React.CSSProperties = { fontSize: 11, color: 'var(--text-hint)', marginTop: 4, lineHeight: 1.5 }
const inputStyle: React.CSSProperties = {
  width: '100%',
  padding: '8px 12px',
  background: 'var(--bg-elevated)',
  border: '1px solid var(--border)',
  borderRadius: 'var(--radius)',
  color: 'var(--text)',
  fontSize: 13,
  fontFamily: 'inherit',
}
const mono: React.CSSProperties = {
  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
  fontVariantNumeric: 'tabular-nums',
}
const num: React.CSSProperties = { ...mono, textAlign: 'right', fontVariantNumeric: 'tabular-nums' }
const th: React.CSSProperties = {
  textAlign: 'left',
  padding: '8px 16px',
  fontSize: 11,
  fontWeight: 400,
  color: 'var(--text-muted)',
  borderBottom: '1px solid var(--border)',
  whiteSpace: 'nowrap',
}
const td: React.CSSProperties = {
  padding: '10px 16px',
  borderBottom: '1px solid var(--bg-elevated)',
  verticalAlign: 'middle',
}
const iconBtn: React.CSSProperties = {
  display: 'inline-flex',
  alignItems: 'center',
  justifyContent: 'center',
  width: 26,
  height: 26,
  padding: 0,
  background: 'none',
  border: 'none',
  borderRadius: 4,
  color: 'var(--text-muted)',
  cursor: 'pointer',
}
const noticeBox: React.CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  gap: 8,
  marginBottom: 12,
  padding: '10px 12px',
  background: 'var(--bg-elevated)',
  border: '1px solid var(--border-strong)',
  borderRadius: 'var(--radius)',
  fontSize: 12.5,
  color: 'var(--text)',
  lineHeight: 1.6,
}
const srOnly: React.CSSProperties = {
  position: 'absolute',
  width: 1,
  height: 1,
  padding: 0,
  margin: -1,
  overflow: 'hidden',
  clip: 'rect(0 0 0 0)',
  whiteSpace: 'nowrap',
  border: 0,
}
