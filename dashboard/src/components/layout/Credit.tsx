import type { CSSProperties } from 'react'
import { AUTHOR_NAME, AUTHOR_URL, PRODUCT_NAME, REPO_URL } from '../../lib/brand'
import { useLang } from '../../lib/LangContext'

const link: CSSProperties = { color: 'inherit', textDecoration: 'none' }

/** "Antipastar v… · Apache-2.0 · by Bumihd": product links to the repository, the name to the author. */
export function Credit({ style }: { style?: CSSProperties }) {
  const { t } = useLang()
  return (
    <span style={{ color: 'var(--text-hint)', ...style }}>
      <a href={REPO_URL} target="_blank" rel="noopener noreferrer" style={link}>
        {PRODUCT_NAME} v{__APP_VERSION__}
      </a>
      {' · '}
      <a href={`${REPO_URL}/blob/main/LICENSE`} target="_blank" rel="noopener noreferrer" style={link}>
        Apache-2.0
      </a>
      {' · '}
      {t('credit_by')}{' '}
      <a href={AUTHOR_URL} target="_blank" rel="noopener noreferrer" style={link}>
        {AUTHOR_NAME}
      </a>
    </span>
  )
}
