import { createContext, useContext, useState, useEffect, ReactNode } from 'react'
import { auth as authApi, clearSession, getOrg, getToken, setSession, setSessionOrg, type OrgChoice } from './api'
import type { User, Role } from '../types'

// Result of a login step: either signed in, or one more step is needed
// (TOTP code, or the choice of an organisation with MULTI_TENANT)
export interface LoginStep {
  totp_required: boolean
  org_choice?: { select_token: string; orgs: OrgChoice[] }
}

interface AuthCtx {
  user: User | null
  token: string | null
  login: (username: string, password: string, totp?: string) => Promise<LoginStep>
  selectOrg: (select_token: string, org_id: string) => Promise<void>
  // Token from another sign-in path (SSO): store it and load the user
  adoptToken: (token: string, org?: string | null) => void
  switchOrg: (org_id: string) => Promise<void>
  logout: () => void
  loading: boolean
}

const Ctx = createContext<AuthCtx | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [token, setToken] = useState<string | null>(getToken())
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (!token) {
      setLoading(false)
      return
    }
    authApi
      .me()
      .then(u => {
        // A token without a stored organisation (SSO callback) gets the one of the session
        if (u.org?.id && !getOrg()) setSessionOrg(u.org.id)
        setUser(u)
      })
      .catch(() => {
        clearSession()
        setToken(null)
      })
      .finally(() => setLoading(false))
  }, [token])

  const adoptToken = (accessToken: string, org?: string | null) => {
    setSession(accessToken, org)
    // Guards wait for /auth/me instead of sending the user back to the login
    setLoading(true)
    setToken(accessToken)
  }

  const login = async (username: string, password: string, totp?: string): Promise<LoginStep> => {
    const res = await authApi.login(username, password, totp)
    if (res.totp_required) return { totp_required: true }
    if (res.org_required && res.select_token && res.orgs) {
      return { totp_required: false, org_choice: { select_token: res.select_token, orgs: res.orgs } }
    }
    adoptToken(res.access_token, res.org_id)
    return { totp_required: false }
  }

  const selectOrg = async (select_token: string, org_id: string) => {
    const res = await authApi.selectOrg(select_token, org_id)
    adoptToken(res.access_token, res.org_id ?? org_id)
  }

  const switchOrg = async (org_id: string) => {
    const res = await authApi.switchOrg(org_id)
    setSession(res.access_token, res.org_id ?? org_id)
    // Full reload: every page loads its data again in the new organisation,
    // and the start page follows the role there
    window.location.assign('/')
  }

  const logout = () => {
    // Server logout first (revoke token), then clear localStorage
    // .catch() so a network error does not block the local logout
    authApi.logout().finally(() => {
      clearSession()
      setToken(null)
      setUser(null)
    })
  }

  return (
    <Ctx.Provider value={{ user, token, login, selectOrg, adoptToken, switchOrg, logout, loading }}>
      {children}
    </Ctx.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(Ctx)
  if (!ctx) throw new Error('useAuth outside AuthProvider')
  return ctx
}

export function useRole(...roles: Role[]) {
  const { user } = useAuth()
  return user ? roles.includes(user.role as Role) : false
}
