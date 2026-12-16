import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import {
  getStoredToken,
  registerUnauthorizedHandler,
  setStoredToken,
} from '../services/apiClient';
import { fetchCurrentUser, loginUser, registerUser } from '../services/authService';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => getStoredToken());
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(() => Boolean(getStoredToken()));

  const logout = useCallback(() => {
    setStoredToken(null);
    setToken(null);
    setUser(null);
    setLoading(false);
  }, []);

  useEffect(() => {
    registerUnauthorizedHandler(logout);
    return () => registerUnauthorizedHandler(null);
  }, [logout]);

  useEffect(() => {
    let active = true;

    async function hydrateUser() {
      if (!token) {
        setLoading(false);
        return;
      }
      setLoading(true);
      try {
        const profile = await fetchCurrentUser();
        if (active) {
          setUser(profile);
        }
      } catch {
        if (active) {
          setStoredToken(null);
          setToken(null);
          setUser(null);
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    hydrateUser();
    return () => {
      active = false;
    };
  }, [token]);

  const login = useCallback(async ({ username_or_email, password }) => {
    const result = await loginUser({ username_or_email, password });
    setStoredToken(result.access_token);
    setToken(result.access_token);
    setUser(result.user);
    return result;
  }, []);

  const register = useCallback(async (payload) => {
    return registerUser(payload);
  }, []);

  const value = useMemo(
    () => ({
      token,
      user,
      loading,
      isAuthenticated: Boolean(token && user),
      login,
      register,
      logout,
    }),
    [token, user, loading, login, register, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider.');
  }
  return ctx;
}
