import type { DocSet } from '../shared'
import type { MdmDoc } from './types'
import en from './en'
import de from './de'
import fr from './fr'
import es from './es'

// New language: add <code>.ts and one line here.
export const MDM_DOCS: DocSet<MdmDoc> = { en, de, fr, es }

export type { MdmDoc } from './types'
