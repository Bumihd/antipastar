import type { ApiSectionId, EndpointId, EndpointText } from './endpoints'

// Structure of the API documentation. Every language file must describe all sections,
// all endpoints and all body/query fields from endpoints.ts. Inline markup: `code`, **bold**.

export interface ApiDoc {
  ui: {
    baseUrl: string
    authPublic: string
    authPublicDesc: string
    authApiKey: string
    authJwt: string
    authToken: string
    roles: string
    requestBody: string
    queryParams: string
    response: string
    /** Note on Accept-Language / error messages. */
    languageNote: string
  }
  sections: Record<ApiSectionId, string>
  endpoints: { [K in EndpointId]: EndpointText<K> }
}
