import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface UserRecord {
  id: string;
  username: string;
  email: string;
  role: string;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

interface APIKey {
  id: string;
  name: string;
  key_prefix: string;
  role: string;
  is_active: boolean;
  created_by: string;
  last_used_at: string | null;
}

const ROLES = ["viewer", "analyst", "responder", "commander"] as const;

const ROLE_COLORS: Record<string, string> = {
  viewer: "",
  analyst: "bg-blue-600 text-white border-transparent",
  responder: "bg-orange-600 text-white border-transparent",
  commander: "bg-red-600 text-white border-transparent",
};

export function SettingsPage() {
  const { user } = useAuth();
  const isCommander = user?.role === "commander";
  const [activeTab, setActiveTab] = useState<"users" | "keys">("users");

  return (
    <div className="space-y-6">
      <PageHeader title="Settings" />

      <div className="flex items-center gap-2">
        <button
          onClick={() => setActiveTab("users")}
          className={`rounded-md px-3 py-2 text-sm font-medium transition-colors ${
            activeTab === "users"
              ? "bg-primary text-primary-foreground"
              : "bg-muted text-muted-foreground hover:bg-muted/80"
          }`}
        >
          Users
        </button>
        <button
          onClick={() => setActiveTab("keys")}
          className={`rounded-md px-3 py-2 text-sm font-medium transition-colors ${
            activeTab === "keys"
              ? "bg-primary text-primary-foreground"
              : "bg-muted text-muted-foreground hover:bg-muted/80"
          }`}
        >
          API Keys
        </button>
      </div>

      {activeTab === "users" ? (
        isCommander ? (
          <UsersTab />
        ) : (
          <p className="py-8 text-center text-sm text-muted-foreground">
            Access restricted to commanders
          </p>
        )
      ) : (
        <KeysTab isCommander={isCommander} />
      )}
    </div>
  );
}

function UsersTab() {
  const queryClient = useQueryClient();
  const [showForm, setShowForm] = useState(false);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<string>("viewer");

  const { data: users, isLoading } = useQuery<UserRecord[]>({
    queryKey: ["users"],
    queryFn: async () => {
      const res = await api.get("/users");
      return res.data;
    },
  });

  const registerMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post("/auth/register", body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
      setShowForm(false);
      setUsername("");
      setEmail("");
      setPassword("");
      setRole("viewer");
    },
  });

  const changeRoleMutation = useMutation({
    mutationFn: ({ id, newRole }: { id: string; newRole: string }) =>
      api.put(`/users/${id}/role`, { role: newRole }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
    },
  });

  const toggleActiveMutation = useMutation({
    mutationFn: ({ id, is_active }: { id: string; is_active: boolean }) =>
      api.put(`/users/${id}/active`, { is_active }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/users/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["users"] });
    },
  });

  const handleRegister = () => {
    if (!username.trim() || !password.trim()) return;
    registerMutation.mutate({ username, email, password, role });
  };

  const handleDelete = (id: string) => {
    if (window.confirm("Delete this user?")) {
      deleteMutation.mutate(id);
    }
  };

  return (
    <div className="space-y-4">
      {!showForm ? (
        <Button size="sm" onClick={() => setShowForm(true)}>
          Register User
        </Button>
      ) : (
        <div className="rounded-md border border-border p-4 space-y-4">
          <h3 className="text-sm font-medium">Register User</h3>
          <div className="grid grid-cols-2 gap-4">
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="Username"
              className="rounded-md border border-border bg-background px-3 py-2 text-sm"
            />
            <input
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="Email"
              className="rounded-md border border-border bg-background px-3 py-2 text-sm"
            />
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Password"
              className="rounded-md border border-border bg-background px-3 py-2 text-sm"
            />
            <select
              value={role}
              onChange={(e) => setRole(e.target.value)}
              className="rounded-md border border-border bg-background px-3 py-2 text-sm"
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <div className="flex items-center gap-2">
            <Button
              onClick={handleRegister}
              disabled={registerMutation.isPending || !username.trim() || !password.trim()}
            >
              {registerMutation.isPending ? "Registering..." : "Register"}
            </Button>
            <Button variant="outline" onClick={() => setShowForm(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}

      <div className="rounded-md border border-border">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-3 text-left font-medium">Username</th>
              <th className="px-4 py-3 text-left font-medium">Email</th>
              <th className="px-4 py-3 text-left font-medium">Role</th>
              <th className="px-4 py-3 text-left font-medium">Active</th>
              <th className="px-4 py-3 text-left font-medium">Last Login</th>
              <th className="px-4 py-3 text-left font-medium">Created</th>
              <th className="px-4 py-3 text-left font-medium">Actions</th>
            </tr>
          </thead>
          <tbody>
            {isLoading &&
              Array.from({ length: 3 }).map((_, i) => (
                <tr key={i} className="border-b border-border">
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-32" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-8" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-32" /></td>
                </tr>
              ))}
            {!isLoading && users?.length === 0 && (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-muted-foreground">
                  No users found
                </td>
              </tr>
            )}
            {!isLoading &&
              users?.map((u) => (
                <tr key={u.id} className="border-b border-border">
                  <td className="px-4 py-3 font-medium">{u.username}</td>
                  <td className="px-4 py-3 text-muted-foreground">{u.email}</td>
                  <td className="px-4 py-3">
                    <select
                      value={u.role}
                      onChange={(e) =>
                        changeRoleMutation.mutate({ id: u.id, newRole: e.target.value })
                      }
                      className="rounded-md border border-border bg-background px-2 py-1 text-xs"
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-block h-2 w-2 rounded-full cursor-pointer ${u.is_active ? "bg-green-500" : "bg-gray-500"}`}
                      onClick={() =>
                        toggleActiveMutation.mutate({ id: u.id, is_active: !u.is_active })
                      }
                    />
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {u.last_login_at ? <TimeAgo date={u.last_login_at} /> : "Never"}
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    <TimeAgo date={u.created_at} />
                  </td>
                  <td className="px-4 py-3">
                    <Button
                      size="sm"
                      variant="destructive"
                      onClick={() => handleDelete(u.id)}
                      disabled={deleteMutation.isPending}
                    >
                      Delete
                    </Button>
                  </td>
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function KeysTab({ isCommander }: { isCommander: boolean }) {
  const queryClient = useQueryClient();
  const [showForm, setShowForm] = useState(false);
  const [keyName, setKeyName] = useState("");
  const [keyRole, setKeyRole] = useState<string>("viewer");
  const [createdKey, setCreatedKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const { data: keys, isLoading } = useQuery<APIKey[]>({
    queryKey: ["keys"],
    queryFn: async () => {
      const res = await api.get("/keys");
      return res.data;
    },
  });

  const createMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post("/keys", body),
    onSuccess: (res) => {
      queryClient.invalidateQueries({ queryKey: ["keys"] });
      setCreatedKey(res.data.key ?? res.data.plaintext_key ?? null);
      setKeyName("");
      setKeyRole("viewer");
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/keys/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["keys"] });
    },
  });

  const handleCreate = () => {
    if (!keyName.trim()) return;
    createMutation.mutate({ name: keyName, role: keyRole });
  };

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="space-y-4">
      {createdKey && (
        <div className="rounded-md border border-amber-500 bg-amber-500/10 p-4 space-y-2">
          <p className="text-sm font-medium text-amber-400">
            This key will only be shown once
          </p>
          <div className="flex items-center gap-2">
            <code className="flex-1 rounded bg-background px-3 py-2 font-mono text-sm">
              {createdKey}
            </code>
            <Button size="sm" variant="outline" onClick={() => handleCopy(createdKey)}>
              {copied ? "Copied" : "Copy"}
            </Button>
          </div>
          <Button size="sm" variant="ghost" onClick={() => setCreatedKey(null)}>
            Dismiss
          </Button>
        </div>
      )}

      {isCommander && !showForm && (
        <Button size="sm" onClick={() => setShowForm(true)}>
          Create API Key
        </Button>
      )}

      {isCommander && showForm && (
        <div className="rounded-md border border-border p-4 space-y-4">
          <h3 className="text-sm font-medium">New API Key</h3>
          <input
            value={keyName}
            onChange={(e) => setKeyName(e.target.value)}
            placeholder="Key name"
            className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
          />
          <select
            value={keyRole}
            onChange={(e) => setKeyRole(e.target.value)}
            className="rounded-md border border-border bg-background px-3 py-2 text-sm"
          >
            {ROLES.map((r) => (
              <option key={r} value={r}>
                {r}
              </option>
            ))}
          </select>
          <div className="flex items-center gap-2">
            <Button
              onClick={handleCreate}
              disabled={createMutation.isPending || !keyName.trim()}
            >
              {createMutation.isPending ? "Creating..." : "Create"}
            </Button>
            <Button variant="outline" onClick={() => setShowForm(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}

      <div className="rounded-md border border-border">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-3 text-left font-medium">Name</th>
              <th className="px-4 py-3 text-left font-medium">Prefix</th>
              <th className="px-4 py-3 text-left font-medium">Role</th>
              <th className="px-4 py-3 text-left font-medium">Active</th>
              <th className="px-4 py-3 text-left font-medium">Created By</th>
              <th className="px-4 py-3 text-left font-medium">Last Used</th>
              {isCommander && <th className="px-4 py-3 text-left font-medium">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {isLoading &&
              Array.from({ length: 3 }).map((_, i) => (
                <tr key={i} className="border-b border-border">
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-16" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-8" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  {isCommander && <td className="px-4 py-3"><Skeleton className="h-5 w-16" /></td>}
                </tr>
              ))}
            {!isLoading && keys?.length === 0 && (
              <tr>
                <td colSpan={isCommander ? 7 : 6} className="px-4 py-8 text-center text-muted-foreground">
                  No API keys
                </td>
              </tr>
            )}
            {!isLoading &&
              keys?.map((k) => (
                <tr key={k.id} className="border-b border-border">
                  <td className="px-4 py-3 font-medium">{k.name}</td>
                  <td className="px-4 py-3 font-mono text-muted-foreground">{k.key_prefix}</td>
                  <td className="px-4 py-3">
                    <Badge className={`${ROLE_COLORS[k.role] ?? ""}`}>
                      {k.role}
                    </Badge>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-block h-2 w-2 rounded-full ${k.is_active ? "bg-green-500" : "bg-gray-500"}`}
                    />
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">{k.created_by}</td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {k.last_used_at ? <TimeAgo date={k.last_used_at} /> : "Never"}
                  </td>
                  {isCommander && (
                    <td className="px-4 py-3">
                      <Button
                        size="sm"
                        variant="destructive"
                        onClick={() => revokeMutation.mutate(k.id)}
                        disabled={revokeMutation.isPending}
                      >
                        Revoke
                      </Button>
                    </td>
                  )}
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
