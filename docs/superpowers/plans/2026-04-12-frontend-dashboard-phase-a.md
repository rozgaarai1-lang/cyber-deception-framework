# Frontend Dashboard Phase A Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a React SOC analyst dashboard with login, dark-themed app shell, real-time alert queue, incident list, and attacker profiles connected via WebSocket.

**Architecture:** React 18 SPA with shadcn/ui dark theme, React Router for navigation, TanStack Query for server state, and a WebSocket hook that invalidates queries on real-time events. Auth tokens stored in React state (memory-only). Axios client with auto-refresh interceptor.

**Tech Stack:** React 18, TypeScript, Vite, shadcn/ui + Tailwind CSS, React Router v6, TanStack Query v5, Axios, Lucide icons, date-fns

---

## File Structure

```
frontend/src/
  main.tsx                         # Entry (exists, modify)
  App.tsx                          # Router + providers (exists, rewrite)
  lib/
    api.ts                         # Axios client with auth interceptor
    websocket.ts                   # WebSocket client with reconnect
    utils.ts                       # cn() helper for shadcn
  hooks/
    useAuth.tsx                    # AuthProvider + useAuth hook
    useWebSocket.ts                # WS hook with TanStack Query integration
  pages/
    LoginPage.tsx
    AlertsPage.tsx
    AlertDetailPage.tsx
    IncidentsPage.tsx
    IncidentDetailPage.tsx
    AttackersPage.tsx
    AttackerDetailPage.tsx
  components/
    layout/
      AppShell.tsx                 # Sidebar + Outlet
      Sidebar.tsx                  # Nav links + status
    shared/
      SeverityBadge.tsx
      StatusBadge.tsx
      DataTable.tsx
      PageHeader.tsx
      TimeAgo.tsx
    ui/                            # Shadcn generated (Button, Badge, Card, etc.)
  styles/
    globals.css                    # Tailwind + shadcn theme
```

---

### Task 1: Dependencies + Tailwind + Shadcn Setup

**Files:**
- Modify: `frontend/package.json`
- Create: `frontend/tailwind.config.js`
- Create: `frontend/postcss.config.js`
- Create: `frontend/src/styles/globals.css`
- Create: `frontend/src/lib/utils.ts`
- Modify: `frontend/src/main.tsx`
- Modify: `frontend/tsconfig.json` (add path alias)
- Modify: `frontend/vite.config.ts` (add path alias)

- [ ] **Step 1: Install dependencies**

```bash
cd frontend && npm install react-router-dom @tanstack/react-query axios class-variance-authority clsx tailwind-merge lucide-react date-fns
cd frontend && npm install -D tailwindcss postcss autoprefixer @tailwindcss/forms
cd frontend && npx tailwindcss init -p
```

- [ ] **Step 2: Configure Tailwind for dark mode + shadcn**

Create `frontend/tailwind.config.js`:

```javascript
/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        primary: { DEFAULT: "hsl(var(--primary))", foreground: "hsl(var(--primary-foreground))" },
        secondary: { DEFAULT: "hsl(var(--secondary))", foreground: "hsl(var(--secondary-foreground))" },
        destructive: { DEFAULT: "hsl(var(--destructive))", foreground: "hsl(var(--destructive-foreground))" },
        muted: { DEFAULT: "hsl(var(--muted))", foreground: "hsl(var(--muted-foreground))" },
        accent: { DEFAULT: "hsl(var(--accent))", foreground: "hsl(var(--accent-foreground))" },
        card: { DEFAULT: "hsl(var(--card))", foreground: "hsl(var(--card-foreground))" },
      },
      borderRadius: { lg: "var(--radius)", md: "calc(var(--radius) - 2px)", sm: "calc(var(--radius) - 4px)" },
    },
  },
  plugins: [require("@tailwindcss/forms")],
};
```

- [ ] **Step 3: Create globals.css with dark theme variables**

Create `frontend/src/styles/globals.css`:

```css
@tailwind base;
@tailwind components;
@tailwind utilities;

@layer base {
  :root {
    --background: 222.2 84% 4.9%;
    --foreground: 210 40% 98%;
    --card: 222.2 84% 4.9%;
    --card-foreground: 210 40% 98%;
    --primary: 210 40% 98%;
    --primary-foreground: 222.2 47.4% 11.2%;
    --secondary: 217.2 32.6% 17.5%;
    --secondary-foreground: 210 40% 98%;
    --muted: 217.2 32.6% 17.5%;
    --muted-foreground: 215 20.2% 65.1%;
    --accent: 217.2 32.6% 17.5%;
    --accent-foreground: 210 40% 98%;
    --destructive: 0 62.8% 30.6%;
    --destructive-foreground: 210 40% 98%;
    --border: 217.2 32.6% 17.5%;
    --input: 217.2 32.6% 17.5%;
    --ring: 212.7 26.8% 83.9%;
    --radius: 0.5rem;
  }

  * { @apply border-border; }
  body { @apply bg-background text-foreground; }
}
```

- [ ] **Step 4: Create utils.ts**

Create `frontend/src/lib/utils.ts`:

```typescript
import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
```

- [ ] **Step 5: Add path alias to tsconfig.json**

Add to `compilerOptions` in `frontend/tsconfig.json`:

```json
"baseUrl": ".",
"paths": { "@/*": ["./src/*"] }
```

- [ ] **Step 6: Add path alias to vite.config.ts**

```typescript
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: { "@": path.resolve(__dirname, "./src") },
  },
  server: {
    proxy: {
      "/api": { target: "http://localhost:8000", changeOrigin: true },
      "/ws": { target: "ws://localhost:8000", ws: true },
    },
  },
});
```

- [ ] **Step 7: Update main.tsx to import globals.css**

```typescript
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@/styles/globals.css";
import App from "./App";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
```

- [ ] **Step 8: Verify build**

Run: `cd frontend && npm run build`
Expected: Build succeeds

- [ ] **Step 9: Commit**

```bash
cd frontend && git add -A
git commit -m "feat(frontend): add Tailwind + shadcn/ui setup with dark theme"
```

---

### Task 2: Shadcn UI Components

**Files:**
- Create: `frontend/src/components/ui/button.tsx`
- Create: `frontend/src/components/ui/badge.tsx`
- Create: `frontend/src/components/ui/card.tsx`
- Create: `frontend/src/components/ui/input.tsx`
- Create: `frontend/src/components/ui/select.tsx`
- Create: `frontend/src/components/ui/table.tsx`
- Create: `frontend/src/components/ui/dialog.tsx`
- Create: `frontend/src/components/ui/dropdown-menu.tsx`
- Create: `frontend/src/components/ui/skeleton.tsx`
- Create: `frontend/src/components/ui/toast.tsx`
- Create: `frontend/src/components/ui/separator.tsx`

- [ ] **Step 1: Initialize shadcn and add components**

If `npx shadcn-ui` CLI is available:

```bash
cd frontend && npx shadcn-ui@latest init
```

Select: TypeScript, Default style, CSS variables, base color Slate, globals.css path `src/styles/globals.css`, tailwind.config path, components alias `@/components`, utils alias `@/lib/utils`.

Then add components:

```bash
cd frontend && npx shadcn-ui@latest add button badge card input select table dialog dropdown-menu skeleton separator
```

If the CLI doesn't work (network/registry issues), manually create each component file following the shadcn/ui source. The critical ones are:

**button.tsx**: Variants — default, destructive, outline, secondary, ghost, link. Sizes — default, sm, lg, icon.

**badge.tsx**: Variants — default, secondary, destructive, outline.

**card.tsx**: Card, CardHeader, CardTitle, CardDescription, CardContent, CardFooter.

**table.tsx**: Table, TableHeader, TableBody, TableRow, TableHead, TableCell.

**input.tsx**: Styled input with focus ring.

**skeleton.tsx**: Animated placeholder for loading states.

- [ ] **Step 2: Verify build**

Run: `cd frontend && npm run build`
Expected: Build succeeds

- [ ] **Step 3: Commit**

```bash
cd frontend && git add -A
git commit -m "feat(frontend): add shadcn/ui base components"
```

---

### Task 3: API Client + Auth Provider

**Files:**
- Create: `frontend/src/lib/api.ts`
- Create: `frontend/src/hooks/useAuth.tsx`

- [ ] **Step 1: Create API client**

Create `frontend/src/lib/api.ts`:

```typescript
import axios from "axios";

const api = axios.create({ baseURL: "/api" });

let getToken: (() => string | null) | null = null;
let refreshAuth: (() => Promise<string | null>) | null = null;

export function setAuthHelpers(
  tokenGetter: () => string | null,
  tokenRefresher: () => Promise<string | null>,
) {
  getToken = tokenGetter;
  refreshAuth = tokenRefresher;
}

api.interceptors.request.use((config) => {
  const token = getToken?.();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const original = error.config;
    if (error.response?.status === 401 && !original._retry && refreshAuth) {
      original._retry = true;
      const newToken = await refreshAuth();
      if (newToken) {
        original.headers.Authorization = `Bearer ${newToken}`;
        return api(original);
      }
    }
    return Promise.reject(error);
  },
);

export default api;
```

- [ ] **Step 2: Create Auth Provider**

Create `frontend/src/hooks/useAuth.tsx`:

```typescript
import { createContext, useContext, useState, useCallback, useEffect, type ReactNode } from "react";
import api, { setAuthHelpers } from "@/lib/api";

interface User {
  id: string;
  username: string;
  role: string;
}

interface AuthState {
  user: User | null;
  accessToken: string | null;
  refreshToken: string | null;
}

interface AuthContextType extends AuthState {
  login: (username: string, password: string) => Promise<void>;
  logout: () => void;
  isAuthenticated: boolean;
}

const AuthContext = createContext<AuthContextType | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({
    user: null,
    accessToken: null,
    refreshToken: null,
  });

  const getToken = useCallback(() => state.accessToken, [state.accessToken]);

  const refreshAuthFn = useCallback(async (): Promise<string | null> => {
    if (!state.refreshToken) return null;
    try {
      const resp = await api.post("/auth/refresh", { refresh_token: state.refreshToken });
      const newToken = resp.data.access_token;
      setState((prev) => ({ ...prev, accessToken: newToken }));
      return newToken;
    } catch {
      setState({ user: null, accessToken: null, refreshToken: null });
      return null;
    }
  }, [state.refreshToken]);

  useEffect(() => {
    setAuthHelpers(getToken, refreshAuthFn);
  }, [getToken, refreshAuthFn]);

  const login = useCallback(async (username: string, password: string) => {
    const resp = await api.post("/auth/login", { username, password });
    const { access_token, refresh_token, role } = resp.data;
    // Decode user ID from token (JWT payload)
    const payload = JSON.parse(atob(access_token.split(".")[1]));
    setState({
      user: { id: payload.sub, username, role },
      accessToken: access_token,
      refreshToken: refresh_token,
    });
  }, []);

  const logout = useCallback(() => {
    setState({ user: null, accessToken: null, refreshToken: null });
  }, []);

  return (
    <AuthContext.Provider
      value={{ ...state, login, logout, isAuthenticated: !!state.accessToken }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
```

- [ ] **Step 3: Verify build**

Run: `cd frontend && npm run build`
Expected: Build succeeds

- [ ] **Step 4: Commit**

```bash
cd frontend && git add src/lib/api.ts src/hooks/useAuth.tsx
git commit -m "feat(frontend): add API client with auth interceptor and AuthProvider"
```

---

### Task 4: WebSocket Hook

**Files:**
- Create: `frontend/src/lib/websocket.ts`
- Create: `frontend/src/hooks/useWebSocket.ts`

- [ ] **Step 1: Create WebSocket client class**

Create `frontend/src/lib/websocket.ts`:

```typescript
type MessageHandler = (channel: string, data: unknown) => void;

export class WSClient {
  private ws: WebSocket | null = null;
  private url: string;
  private onMessage: MessageHandler;
  private onStatusChange: (connected: boolean) => void;
  private reconnectDelay = 1000;
  private maxReconnectDelay = 30000;
  private shouldReconnect = true;

  constructor(
    url: string,
    onMessage: MessageHandler,
    onStatusChange: (connected: boolean) => void,
  ) {
    this.url = url;
    this.onMessage = onMessage;
    this.onStatusChange = onStatusChange;
  }

  connect() {
    this.shouldReconnect = true;
    this.ws = new WebSocket(this.url);

    this.ws.onopen = () => {
      this.reconnectDelay = 1000;
      this.onStatusChange(true);
    };

    this.ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === "ping") {
          this.ws?.send(JSON.stringify({ action: "pong" }));
          return;
        }
        if (msg.channel) {
          this.onMessage(msg.channel, msg.data);
        }
      } catch { /* ignore parse errors */ }
    };

    this.ws.onclose = () => {
      this.onStatusChange(false);
      if (this.shouldReconnect) {
        setTimeout(() => this.connect(), this.reconnectDelay);
        this.reconnectDelay = Math.min(this.reconnectDelay * 2, this.maxReconnectDelay);
      }
    };

    this.ws.onerror = () => {
      this.ws?.close();
    };
  }

  subscribe(channels: string[]) {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ action: "subscribe", channels }));
    }
  }

  unsubscribe(channels: string[]) {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ action: "unsubscribe", channels }));
    }
  }

  disconnect() {
    this.shouldReconnect = false;
    this.ws?.close();
  }
}
```

- [ ] **Step 2: Create useWebSocket hook**

Create `frontend/src/hooks/useWebSocket.ts`:

```typescript
import { useEffect, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { WSClient } from "@/lib/websocket";

export function useWebSocket() {
  const { accessToken, isAuthenticated } = useAuth();
  const queryClient = useQueryClient();
  const [connected, setConnected] = useState(false);
  const clientRef = useRef<WSClient | null>(null);

  useEffect(() => {
    if (!isAuthenticated || !accessToken) return;

    const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    const url = `${protocol}//${window.location.host}/ws?token=${accessToken}`;

    const client = new WSClient(
      url,
      (channel: string) => {
        // Invalidate TanStack Query cache for this channel
        queryClient.invalidateQueries({ queryKey: [channel] });
        // Also invalidate with wildcard prefix (e.g., "honeypot:hp-1" invalidates "honeypot")
        const prefix = channel.split(":")[0];
        if (prefix !== channel) {
          queryClient.invalidateQueries({ queryKey: [prefix] });
        }
      },
      setConnected,
    );

    client.connect();
    // Subscribe to default channels after small delay for connection
    setTimeout(() => {
      client.subscribe(["alerts", "incidents", "attackers"]);
    }, 500);

    clientRef.current = client;

    return () => {
      client.disconnect();
      clientRef.current = null;
    };
  }, [isAuthenticated, accessToken, queryClient]);

  return { connected, client: clientRef.current };
}
```

- [ ] **Step 3: Verify build**

Run: `cd frontend && npm run build`
Expected: Build succeeds

- [ ] **Step 4: Commit**

```bash
cd frontend && git add src/lib/websocket.ts src/hooks/useWebSocket.ts
git commit -m "feat(frontend): add WebSocket client with reconnect and TanStack Query integration"
```

---

### Task 5: App Shell (Sidebar + Layout)

**Files:**
- Create: `frontend/src/components/layout/AppShell.tsx`
- Create: `frontend/src/components/layout/Sidebar.tsx`
- Create: `frontend/src/components/shared/SeverityBadge.tsx`
- Create: `frontend/src/components/shared/StatusBadge.tsx`
- Create: `frontend/src/components/shared/PageHeader.tsx`
- Create: `frontend/src/components/shared/TimeAgo.tsx`

- [ ] **Step 1: Create shared components**

Create `frontend/src/components/shared/SeverityBadge.tsx`:

```typescript
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const severityStyles: Record<string, string> = {
  critical: "bg-red-600 text-white hover:bg-red-700",
  high: "bg-orange-500 text-white hover:bg-orange-600",
  medium: "bg-yellow-500 text-black hover:bg-yellow-600",
  low: "bg-gray-500 text-white hover:bg-gray-600",
};

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <Badge className={cn("text-xs font-medium", severityStyles[severity] || severityStyles.low)}>
      {severity}
    </Badge>
  );
}
```

Create `frontend/src/components/shared/StatusBadge.tsx`:

```typescript
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

const statusStyles: Record<string, string> = {
  open: "bg-blue-600 text-white",
  acknowledged: "bg-purple-600 text-white",
  investigating: "bg-yellow-600 text-black",
  resolved: "bg-green-600 text-white",
  false_positive: "bg-gray-600 text-white",
  contained: "bg-green-700 text-white",
};

export function StatusBadge({ status }: { status: string }) {
  return (
    <Badge className={cn("text-xs font-medium", statusStyles[status] || "bg-gray-500 text-white")}>
      {status.replace("_", " ")}
    </Badge>
  );
}
```

Create `frontend/src/components/shared/PageHeader.tsx`:

```typescript
import type { ReactNode } from "react";

export function PageHeader({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex items-center justify-between mb-6">
      <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
      {children && <div className="flex gap-2">{children}</div>}
    </div>
  );
}
```

Create `frontend/src/components/shared/TimeAgo.tsx`:

```typescript
import { formatDistanceToNow } from "date-fns";

export function TimeAgo({ date }: { date: string | Date }) {
  const d = typeof date === "string" ? new Date(date) : date;
  return <span title={d.toISOString()}>{formatDistanceToNow(d, { addSuffix: true })}</span>;
}
```

- [ ] **Step 2: Create Sidebar**

Create `frontend/src/components/layout/Sidebar.tsx`:

```typescript
import { NavLink } from "react-router-dom";
import { AlertTriangle, Shield, Users, LogOut } from "lucide-react";
import { cn } from "@/lib/utils";
import { useAuth } from "@/hooks/useAuth";

interface SidebarProps {
  connected: boolean;
}

const navItems = [
  { to: "/alerts", label: "Alerts", icon: AlertTriangle },
  { to: "/incidents", label: "Incidents", icon: Shield },
  { to: "/attackers", label: "Attackers", icon: Users },
];

export function Sidebar({ connected }: SidebarProps) {
  const { user, logout } = useAuth();

  return (
    <aside className="flex flex-col w-64 h-screen bg-card border-r border-border">
      <div className="p-4 border-b border-border">
        <h2 className="text-lg font-bold text-primary">CDF</h2>
        <p className="text-xs text-muted-foreground">Cyber Deception Framework</p>
      </div>

      <nav className="flex-1 p-2 space-y-1">
        {navItems.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-3 px-3 py-2 rounded-md text-sm transition-colors",
                isActive
                  ? "bg-accent text-accent-foreground"
                  : "text-muted-foreground hover:bg-accent hover:text-accent-foreground",
              )
            }
          >
            <Icon className="h-4 w-4" />
            {label}
          </NavLink>
        ))}
      </nav>

      <div className="p-4 border-t border-border">
        <div className="flex items-center gap-2 mb-2">
          <div className={cn("h-2 w-2 rounded-full", connected ? "bg-green-500" : "bg-red-500")} />
          <span className="text-xs text-muted-foreground">{connected ? "Connected" : "Disconnected"}</span>
        </div>
        <div className="flex items-center justify-between">
          <div>
            <p className="text-sm font-medium">{user?.username}</p>
            <p className="text-xs text-muted-foreground">{user?.role}</p>
          </div>
          <button onClick={logout} className="p-1 text-muted-foreground hover:text-foreground">
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </div>
    </aside>
  );
}
```

- [ ] **Step 3: Create AppShell**

Create `frontend/src/components/layout/AppShell.tsx`:

```typescript
import { Outlet } from "react-router-dom";
import { Sidebar } from "./Sidebar";
import { useWebSocket } from "@/hooks/useWebSocket";

export function AppShell() {
  const { connected } = useWebSocket();

  return (
    <div className="flex h-screen overflow-hidden dark">
      <Sidebar connected={connected} />
      <main className="flex-1 overflow-auto p-6">
        <Outlet />
      </main>
    </div>
  );
}
```

- [ ] **Step 4: Verify build**

Run: `cd frontend && npm run build`
Expected: Build succeeds

- [ ] **Step 5: Commit**

```bash
cd frontend && git add src/components/
git commit -m "feat(frontend): add app shell with sidebar, shared components, and layout"
```

---

### Task 6: Login Page + Router Setup

**Files:**
- Create: `frontend/src/pages/LoginPage.tsx`
- Modify: `frontend/src/App.tsx` (full rewrite)

- [ ] **Step 1: Create LoginPage**

Create `frontend/src/pages/LoginPage.tsx`:

```typescript
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/hooks/useAuth";
import { Shield } from "lucide-react";

export function LoginPage() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const { login } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      await login(username, password);
      navigate("/alerts");
    } catch {
      setError("Invalid credentials");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-background dark">
      <div className="w-full max-w-sm space-y-6 p-8">
        <div className="text-center">
          <Shield className="mx-auto h-12 w-12 text-primary" />
          <h1 className="mt-4 text-2xl font-bold">CDF Login</h1>
          <p className="text-sm text-muted-foreground">Cyber Deception Framework</p>
        </div>
        <form onSubmit={handleSubmit} className="space-y-4">
          {error && (
            <div className="rounded-md bg-destructive/10 p-3 text-sm text-destructive">{error}</div>
          )}
          <input
            type="text"
            placeholder="Username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
            required
          />
          <input
            type="password"
            placeholder="Password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm ring-offset-background placeholder:text-muted-foreground focus:outline-none focus:ring-2 focus:ring-ring"
            required
          />
          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {loading ? "Signing in..." : "Sign In"}
          </button>
        </form>
      </div>
    </div>
  );
}
```

- [ ] **Step 2: Rewrite App.tsx with router**

Replace `frontend/src/App.tsx`:

```typescript
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AuthProvider, useAuth } from "@/hooks/useAuth";
import { AppShell } from "@/components/layout/AppShell";
import { LoginPage } from "@/pages/LoginPage";
import { AlertsPage } from "@/pages/AlertsPage";
import { AlertDetailPage } from "@/pages/AlertDetailPage";
import { IncidentsPage } from "@/pages/IncidentsPage";
import { IncidentDetailPage } from "@/pages/IncidentDetailPage";
import { AttackersPage } from "@/pages/AttackersPage";
import { AttackerDetailPage } from "@/pages/AttackerDetailPage";

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 30_000, refetchOnWindowFocus: false } },
});

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { isAuthenticated } = useAuth();
  return isAuthenticated ? <>{children}</> : <Navigate to="/login" replace />;
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <ProtectedRoute>
            <AppShell />
          </ProtectedRoute>
        }
      >
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/alerts/:id" element={<AlertDetailPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/incidents/:id" element={<IncidentDetailPage />} />
        <Route path="/attackers" element={<AttackersPage />} />
        <Route path="/attackers/:id" element={<AttackerDetailPage />} />
        <Route path="/" element={<Navigate to="/alerts" replace />} />
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
```

- [ ] **Step 3: Create stub pages so build works**

Create stub files for all 6 pages (each exports a simple component):

`frontend/src/pages/AlertsPage.tsx`:
```typescript
import { PageHeader } from "@/components/shared/PageHeader";
export function AlertsPage() { return <div><PageHeader title="Alerts" /></div>; }
```

`frontend/src/pages/AlertDetailPage.tsx`:
```typescript
export function AlertDetailPage() { return <div>Alert Detail</div>; }
```

`frontend/src/pages/IncidentsPage.tsx`:
```typescript
import { PageHeader } from "@/components/shared/PageHeader";
export function IncidentsPage() { return <div><PageHeader title="Incidents" /></div>; }
```

`frontend/src/pages/IncidentDetailPage.tsx`:
```typescript
export function IncidentDetailPage() { return <div>Incident Detail</div>; }
```

`frontend/src/pages/AttackersPage.tsx`:
```typescript
import { PageHeader } from "@/components/shared/PageHeader";
export function AttackersPage() { return <div><PageHeader title="Attackers" /></div>; }
```

`frontend/src/pages/AttackerDetailPage.tsx`:
```typescript
export function AttackerDetailPage() { return <div>Attacker Detail</div>; }
```

- [ ] **Step 4: Verify build**

Run: `cd frontend && npm run build`
Expected: Build succeeds

- [ ] **Step 5: Commit**

```bash
cd frontend && git add src/pages/ src/App.tsx
git commit -m "feat(frontend): add login page, router setup, and page stubs"
```

---

### Task 7: Alerts Page (Full Implementation)

**Files:**
- Modify: `frontend/src/pages/AlertsPage.tsx`
- Modify: `frontend/src/pages/AlertDetailPage.tsx`

- [ ] **Step 1: Implement AlertsPage**

Replace `frontend/src/pages/AlertsPage.tsx`:

```typescript
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import api from "@/lib/api";
import { PageHeader } from "@/components/shared/PageHeader";
import { SeverityBadge } from "@/components/shared/SeverityBadge";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Skeleton } from "@/components/ui/skeleton";

interface Alert {
  id: string;
  title: string;
  severity: string;
  status: string;
  attacker_id: string | null;
  correlation_rule: string;
  created_at: string;
  enrichment_data: Record<string, unknown>;
}

export function AlertsPage() {
  const navigate = useNavigate();
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");

  const { data: alerts, isLoading } = useQuery({
    queryKey: ["alerts", { severity, status }],
    queryFn: async () => {
      const params = new URLSearchParams();
      if (severity) params.set("severity", severity);
      if (status) params.set("status", status);
      const resp = await api.get<Alert[]>(`/alerts?${params}`);
      return resp.data;
    },
  });

  return (
    <div>
      <PageHeader title="Alerts" />

      <div className="flex gap-3 mb-4">
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-md border border-input bg-background px-3 py-1.5 text-sm"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-md border border-input bg-background px-3 py-1.5 text-sm"
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
        </select>
      </div>

      {isLoading ? (
        <div className="space-y-2">
          {[...Array(5)].map((_, i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </div>
      ) : (
        <div className="rounded-md border border-border">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border bg-muted/50">
                <th className="px-4 py-3 text-left font-medium">Severity</th>
                <th className="px-4 py-3 text-left font-medium">Title</th>
                <th className="px-4 py-3 text-left font-medium">Rule</th>
                <th className="px-4 py-3 text-left font-medium">Status</th>
                <th className="px-4 py-3 text-left font-medium">Created</th>
              </tr>
            </thead>
            <tbody>
              {alerts?.map((alert) => (
                <tr
                  key={alert.id}
                  onClick={() => navigate(`/alerts/${alert.id}`)}
                  className="border-b border-border cursor-pointer hover:bg-muted/30 transition-colors"
                >
                  <td className="px-4 py-3"><SeverityBadge severity={alert.severity} /></td>
                  <td className="px-4 py-3 font-medium">{alert.title}</td>
                  <td className="px-4 py-3 text-muted-foreground">{alert.correlation_rule}</td>
                  <td className="px-4 py-3"><StatusBadge status={alert.status} /></td>
                  <td className="px-4 py-3 text-muted-foreground"><TimeAgo date={alert.created_at} /></td>
                </tr>
              ))}
              {alerts?.length === 0 && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-muted-foreground">No alerts found</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
```

- [ ] **Step 2: Implement AlertDetailPage**

Replace `frontend/src/pages/AlertDetailPage.tsx`:

```typescript
import { useParams, Link } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import api from "@/lib/api";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { SeverityBadge } from "@/components/shared/SeverityBadge";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export function AlertDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const { data: alert, isLoading } = useQuery({
    queryKey: ["alerts", id],
    queryFn: async () => (await api.get(`/alerts/${id}`)).data,
  });

  const ackMutation = useMutation({
    mutationFn: () => api.post(`/alerts/${id}/acknowledge`, { analyst_id: user?.id }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["alerts"] }),
  });

  const resolveMutation = useMutation({
    mutationFn: () => api.post(`/alerts/${id}/resolve`, { analyst_id: user?.id, notes: "" }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["alerts"] }),
  });

  const fpMutation = useMutation({
    mutationFn: () => api.post(`/alerts/${id}/false-positive`, { analyst_id: user?.id }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["alerts"] }),
  });

  if (isLoading) return <div className="text-muted-foreground">Loading...</div>;
  if (!alert) return <div>Alert not found</div>;

  const canAct = user?.role !== "viewer";

  return (
    <div>
      <PageHeader title={alert.title}>
        {canAct && alert.status === "open" && (
          <>
            <button onClick={() => ackMutation.mutate()} className="rounded-md bg-purple-600 px-3 py-1.5 text-sm text-white hover:bg-purple-700">Acknowledge</button>
            <button onClick={() => resolveMutation.mutate()} className="rounded-md bg-green-600 px-3 py-1.5 text-sm text-white hover:bg-green-700">Resolve</button>
            <button onClick={() => fpMutation.mutate()} className="rounded-md bg-gray-600 px-3 py-1.5 text-sm text-white hover:bg-gray-700">False Positive</button>
          </>
        )}
      </PageHeader>

      <div className="grid grid-cols-2 gap-4">
        <Card>
          <CardHeader><CardTitle>Details</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-sm">
            <div className="flex justify-between"><span className="text-muted-foreground">Severity</span><SeverityBadge severity={alert.severity} /></div>
            <div className="flex justify-between"><span className="text-muted-foreground">Status</span><StatusBadge status={alert.status} /></div>
            <div className="flex justify-between"><span className="text-muted-foreground">Rule</span><span>{alert.correlation_rule}</span></div>
            <div className="flex justify-between"><span className="text-muted-foreground">Created</span><TimeAgo date={alert.created_at} /></div>
            {alert.incident_id && (
              <div className="flex justify-between">
                <span className="text-muted-foreground">Incident</span>
                <Link to={`/incidents/${alert.incident_id}`} className="text-blue-400 hover:underline">{alert.incident_id.slice(0, 8)}...</Link>
              </div>
            )}
            {alert.attacker_id && (
              <div className="flex justify-between">
                <span className="text-muted-foreground">Attacker</span>
                <Link to={`/attackers/${alert.attacker_id}`} className="text-blue-400 hover:underline">{alert.attacker_id.slice(0, 8)}...</Link>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Enrichment</CardTitle></CardHeader>
          <CardContent>
            <pre className="text-xs text-muted-foreground overflow-auto max-h-64">
              {JSON.stringify(alert.enrichment_data, null, 2)}
            </pre>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
```

- [ ] **Step 3: Verify build**

Run: `cd frontend && npm run build`
Expected: Build succeeds

- [ ] **Step 4: Commit**

```bash
cd frontend && git add src/pages/AlertsPage.tsx src/pages/AlertDetailPage.tsx
git commit -m "feat(frontend): implement alerts page with filtering, detail view, and actions"
```

---

### Task 8: Incidents + Attackers Pages

**Files:**
- Modify: `frontend/src/pages/IncidentsPage.tsx`
- Modify: `frontend/src/pages/IncidentDetailPage.tsx`
- Modify: `frontend/src/pages/AttackersPage.tsx`
- Modify: `frontend/src/pages/AttackerDetailPage.tsx`

- [ ] **Step 1: Implement IncidentsPage**

Replace `frontend/src/pages/IncidentsPage.tsx` with a table showing severity, title, status, alert count, auto_escalated, created_at. Filter by severity/status. Click navigates to detail. TanStack Query: `useQuery(["incidents", filters])`.

- [ ] **Step 2: Implement IncidentDetailPage**

Replace `frontend/src/pages/IncidentDetailPage.tsx` with incident details card + child alerts list (clickable links to alert detail). Actions: escalate, resolve (role-gated). TanStack Query: `useQuery(["incidents", id])`.

- [ ] **Step 3: Implement AttackersPage**

Replace `frontend/src/pages/AttackersPage.tsx` with table: IP, threat score (color-coded), total events, first/last seen, TTPs as tag pills, is_known_malicious flag. Sort by threat_score desc. TanStack Query: `useQuery(["attackers"])`.

- [ ] **Step 4: Implement AttackerDetailPage**

Replace `frontend/src/pages/AttackerDetailPage.tsx` with profile card (IP, geo, ASN, threat score, notes) + sessions table (honeypot, depth, techniques, start/end) + TTP list + threat intel data. Actions: add note, mark false positive, refresh intel. TanStack Query: `useQuery(["attackers", id])` + `useQuery(["attackers", id, "sessions"])`.

Each page follows the same pattern as AlertsPage/AlertDetailPage — TanStack Query for data, shared components for badges/headers, mutations for actions.

- [ ] **Step 5: Verify build**

Run: `cd frontend && npm run build`
Expected: Build succeeds

- [ ] **Step 6: Commit**

```bash
cd frontend && git add src/pages/
git commit -m "feat(frontend): implement incidents and attackers pages with detail views"
```

---

### Task 9: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Verify frontend section exists and update**

The CLAUDE.md already has a `/frontend` section. Update it:

```markdown
### `/frontend` — React Frontend
- **Stack**: React 18, TypeScript, Vite, shadcn/ui + Tailwind CSS, React Router v6, TanStack Query v5
- **Entry point**: `src/main.tsx`
- **Dev proxy**: Vite proxies `/api/*` to `http://localhost:8000`, `/ws` to `ws://localhost:8000`
- **Structure**:
  - `src/hooks/useAuth.tsx` — AuthProvider with JWT token management
  - `src/hooks/useWebSocket.ts` — WebSocket hook with TanStack Query cache invalidation
  - `src/lib/api.ts` — Axios client with auth interceptor and token refresh
  - `src/lib/websocket.ts` — WebSocket client with exponential backoff reconnect
  - `src/components/layout/` — AppShell sidebar layout
  - `src/components/shared/` — SeverityBadge, StatusBadge, PageHeader, TimeAgo
  - `src/pages/` — LoginPage, AlertsPage, IncidentsPage, AttackersPage + detail pages
- **Run**: `cd frontend && npm run dev`
- **Build**: `cd frontend && npm run build`
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with frontend dashboard documentation"
```
