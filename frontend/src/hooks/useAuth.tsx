import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import api, { setAuthHelpers } from "@/lib/api";

interface User {
  id: number;
  username: string;
  role: string;
}

interface AuthState {
  user: User | null;
  accessToken: string | null;
  refreshToken: string | null;
}

interface AuthContextValue {
  user: User | null;
  accessToken: string | null;
  isAuthenticated: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
  refreshAuth: () => Promise<string | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function decodeJwtPayload(token: string): Record<string, unknown> {
  const base64 = token.split(".")[1];
  const json = atob(base64.replace(/-/g, "+").replace(/_/g, "/"));
  return JSON.parse(json);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({
    user: null,
    accessToken: null,
    refreshToken: null,
  });

  const stateRef = useRef(state);
  stateRef.current = state;

  const getToken = useCallback(() => stateRef.current.accessToken, []);

  const refreshAuth = useCallback(async (): Promise<string | null> => {
    const rt = stateRef.current.refreshToken;
    if (!rt) return null;
    try {
      const res = await api.post("/auth/refresh", { refresh_token: rt });
      const { access_token, refresh_token } = res.data;
      const payload = decodeJwtPayload(access_token);
      setState({
        user: {
          id: payload.sub as number,
          username: payload.username as string,
          role: payload.role as string,
        },
        accessToken: access_token,
        refreshToken: refresh_token,
      });
      return access_token as string;
    } catch {
      setState({ user: null, accessToken: null, refreshToken: null });
      return null;
    }
  }, []);

  useEffect(() => {
    setAuthHelpers(getToken, refreshAuth);
  }, [getToken, refreshAuth]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await api.post("/auth/login", { username, password });
    const { access_token, refresh_token } = res.data;
    const payload = decodeJwtPayload(access_token);
    setState({
      user: {
        id: payload.sub as number,
        username: payload.username as string,
        role: payload.role as string,
      },
      accessToken: access_token,
      refreshToken: refresh_token,
    });
  }, []);

  const logout = useCallback(() => {
    setState({ user: null, accessToken: null, refreshToken: null });
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user: state.user,
      accessToken: state.accessToken,
      isAuthenticated: !!state.accessToken,
      login,
      logout,
      refreshAuth,
    }),
    [state.user, state.accessToken, login, logout, refreshAuth],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
