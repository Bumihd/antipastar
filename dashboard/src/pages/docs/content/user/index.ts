import type { DocSet } from '../shared'
import type { UserDoc, UserSectionId } from './types'
import en from './en'
import de from './de'
import fr from './fr'
import es from './es'

// New language: add <code>.ts and one line here.
export const USER_DOCS: DocSet<UserDoc> = { en, de, fr, es }

/** Which roles see which section (language-independent). `null` = all. */
export const USER_SECTION_ROLES: Record<UserSectionId, readonly string[] | null> = {
  getting_started: null,
  admin: ['admin'],
  itsec: ['itsec', 'infosec'],
  management: ['management'],
  dataprivacy: ['dataprivacy'],
}

export const USER_SECTION_ORDER: readonly UserSectionId[] = [
  'getting_started',
  'admin',
  'itsec',
  'management',
  'dataprivacy',
]

export type { UserDoc, UserSectionId, DocItem } from './types'
