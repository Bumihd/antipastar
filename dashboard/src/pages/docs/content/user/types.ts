// Structure of the user manuals. Every language file must have exactly this shape.
// Texts: `\n` = line break, `code` and **bold** as inline markup.

export interface DocItem {
  heading: string
  text: string
  code?: string
}

interface Section<K extends string> {
  title: string
  items: Record<K, DocItem>
}

export interface UserDoc {
  sections: {
    getting_started: Section<'what' | 'detection' | 'severity' | 'language'>
    admin: Section<'install' | 'org_language' | 'build' | 'mdm' | 'api_keys' | 'users'>
    itsec: Section<'events' | 'domain_rules' | 'identity' | 'incident'>
    management: Section<'risk' | 'trend'>
    dataprivacy: Section<'gdpr' | 'audit' | 'access' | 'erasure'>
  }
}

export type UserSectionId = keyof UserDoc['sections']
