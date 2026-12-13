// Structure of the MDM guide. Every language file must have exactly this shape.
// Code examples (JSON, plist, registry) are language-independent and live in MdmGuide.tsx.
// Inline markup: `code` and **bold**. Step lists are tuples so that all languages
// have the same number of steps.

type Steps4 = [string, string, string, string]

export interface MdmDoc {
  intro: string
  step1: {
    title: string
    lead: string
    steps: Steps4
    zipNote: string
  }
  intune: {
    optionA: string
    optionALead: string
    optionASteps: Steps4
    webStoreNote: string
    configTitle: string
    configLead: string
    precedenceNote: string
    optionB: string
    optionBSteps: Steps4
  }
  jamf: {
    steps: [string, string, string]
    configLead: string
    scope: string
  }
  gpo: {
    steps: [string, string, string]
    configLead: string
  }
  manual: {
    title: string
    steps: Steps4
    note: string
  }
  language: {
    title: string
    paragraphs: [string, string, string]
  }
  bestPractice: {
    title: string
    text: string
  }
}
