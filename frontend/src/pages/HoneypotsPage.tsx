import { useState, useMemo } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Server,
  Shield,
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Square,
  Trash2,
  Plus,
  Monitor,
  Mail,
  Globe,
  Lock,
  Terminal,
  Wifi,
  HardDrive,
  Network,
} from "lucide-react";
import api from "@/lib/api";

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

interface Honeypot {
  id: string;
  service_type: string;
  segment_id: string;
  status: string;
  host_port: number | null;
  created_at: string;
  stopped_at: string | null;
}

interface Segment {
  id: string;
  name: string;
}

interface HardeningProfile {
  id: string;
  name: string;
  os_template: string;
}

interface CredentialBait {
  id: string;
  username: string;
  service_type: string;
}

interface LogStats {
  total_entries: number;
  unique_ips: number;
  event_type_counts: Record<string, number>;
}

const SERVICE_TYPES = ["ssh", "smb", "http", "https", "rdp", "smtp", "ics", "ftp"] as const;
type ServiceType = (typeof SERVICE_TYPES)[number];

const SERVICE_ICONS: Record<string, React.ReactNode> = {
  ssh: <Terminal className="h-4 w-4" />,
  smb: <HardDrive className="h-4 w-4" />,
  http: <Globe className="h-4 w-4" />,
  https: <Lock className="h-4 w-4" />,
  rdp: <Monitor className="h-4 w-4" />,
  smtp: <Mail className="h-4 w-4" />,
  ics: <Wifi className="h-4 w-4" />,
  ftp: <Network className="h-4 w-4" />,
};

const SERVICE_COLORS: Record<string, string> = {
  ssh: "bg-amber-500/10 text-amber-500 border-amber-500/20",
  smb: "bg-blue-500/10 text-blue-500 border-blue-500/20",
  http: "bg-green-500/10 text-green-500 border-green-500/20",
  https: "bg-emerald-500/10 text-emerald-500 border-emerald-500/20",
  rdp: "bg-purple-500/10 text-purple-500 border-purple-500/20",
  smtp: "bg-rose-500/10 text-rose-500 border-rose-500/20",
  ics: "bg-orange-500/10 text-orange-500 border-orange-500/20",
  ftp: "bg-cyan-500/10 text-cyan-500 border-cyan-500/20",
};

/* ------------------------------------------------------------------ */
/*  Helpers                                                            */
/* ------------------------------------------------------------------ */

function uptime(createdAt: string, stoppedAt: string | null): string {
  const start = new Date(createdAt).getTime();
  const end = stoppedAt ? new Date(stoppedAt).getTime() : Date.now();
  const seconds = Math.floor((end - start) / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  const remainMin = minutes % 60;
  if (hours < 24) return `${hours}h ${remainMin}m`;
  const days = Math.floor(hours / 24);
  return `${days}d ${hours % 24}h`;
}

/* ------------------------------------------------------------------ */
/*  Component                                                          */
/* ------------------------------------------------------------------ */

export function HoneypotsPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const canAct = user?.role === "responder" || user?.role === "commander";

  // UI state
  const [showForm, setShowForm] = useState(false);
  const [statusFilter, setStatusFilter] = useState<"all" | "running" | "stopped">("all");
  const [serviceFilter, setServiceFilter] = useState<string>("all");
  const [confirmRemove, setConfirmRemove] = useState<string | null>(null);

  // Deploy form state
  const [serviceType, setServiceType] = useState<string>("ssh");
  const [segmentId, setSegmentId] = useState("");
  const [hardeningProfileId, setHardeningProfileId] = useState("");
  const [selectedCredentialIds, setSelectedCredentialIds] = useState<string[]>([]);

  /* ---- Queries ---- */

  const { data: honeypots, isLoading } = useQuery<Honeypot[]>({
    queryKey: ["honeypots"],
    queryFn: async () => (await api.get("/honeypots")).data,
    refetchInterval: 10000,
  });

  const { data: segments } = useQuery<Segment[]>({
    queryKey: ["segments"],
    queryFn: async () => (await api.get("/segments")).data,
  });

  const { data: hardeningProfiles } = useQuery<HardeningProfile[]>({
    queryKey: ["hardening"],
    queryFn: async () => (await api.get("/hardening")).data,
  });

  const { data: credentials } = useQuery<CredentialBait[]>({
    queryKey: ["credentials"],
    queryFn: async () => (await api.get("/credentials")).data,
  });

  /* ---- Mutations ---- */

  const deployMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post("/honeypots", body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["honeypots"] });
      setShowForm(false);
      setSegmentId("");
      setHardeningProfileId("");
      setSelectedCredentialIds([]);
    },
  });

  const stopMutation = useMutation({
    mutationFn: (id: string) => api.post(`/honeypots/${id}/stop`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["honeypots"] }),
  });

  const removeMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/honeypots/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["honeypots"] });
      setConfirmRemove(null);
    },
  });

  /* ---- Derived data ---- */

  const stats = useMemo(() => {
    if (!honeypots) return null;
    const running = honeypots.filter((h) => h.status === "running").length;
    const stopped = honeypots.filter((h) => h.status !== "running").length;
    const serviceBreakdown: Record<string, number> = {};
    for (const hp of honeypots) {
      serviceBreakdown[hp.service_type] = (serviceBreakdown[hp.service_type] || 0) + 1;
    }
    return { total: honeypots.length, running, stopped, serviceBreakdown };
  }, [honeypots]);

  const filtered = useMemo(() => {
    if (!honeypots) return [];
    return honeypots.filter((hp) => {
      if (statusFilter === "running" && hp.status !== "running") return false;
      if (statusFilter === "stopped" && hp.status === "running") return false;
      if (serviceFilter !== "all" && hp.service_type !== serviceFilter) return false;
      return true;
    });
  }, [honeypots, statusFilter, serviceFilter]);

  const segmentMap = useMemo(() => {
    const m: Record<string, string> = {};
    if (segments) for (const s of segments) m[s.id] = s.name;
    return m;
  }, [segments]);

  /* ---- Handlers ---- */

  const handleDeploy = () => {
    const body: Record<string, unknown> = {
      service_type: serviceType,
      segment_id: segmentId,
    };
    if (hardeningProfileId) body.hardening_profile_id = hardeningProfileId;
    if (selectedCredentialIds.length > 0) body.credential_bait_ids = selectedCredentialIds;
    deployMutation.mutate(body);
  };

  const toggleCredential = (id: string) => {
    setSelectedCredentialIds((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id],
    );
  };

  /* ---- Render ---- */

  return (
    <div className="space-y-6">
      <PageHeader title="Honeypots">
        {canAct && (
          <Button size="sm" onClick={() => setShowForm(!showForm)}>
            {showForm ? (
              <>
                <ChevronUp className="mr-1 h-4 w-4" /> Cancel
              </>
            ) : (
              <>
                <Plus className="mr-1 h-4 w-4" /> Deploy Honeypot
              </>
            )}
          </Button>
        )}
      </PageHeader>

      {/* ---- Summary Cards ---- */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Total Honeypots</CardTitle>
            <Server className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            {isLoading ? (
              <Skeleton className="h-8 w-16" />
            ) : (
              <>
                <div className="text-2xl font-bold">{stats?.total ?? 0}</div>
                <p className="text-xs text-muted-foreground">
                  {stats?.running ?? 0} running / {stats?.stopped ?? 0} stopped
                </p>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Running</CardTitle>
            <Activity className="h-4 w-4 text-green-500" />
          </CardHeader>
          <CardContent>
            {isLoading ? (
              <Skeleton className="h-8 w-16" />
            ) : (
              <>
                <div className="text-2xl font-bold text-green-500">{stats?.running ?? 0}</div>
                <p className="text-xs text-muted-foreground">Active deception surfaces</p>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Stopped</CardTitle>
            <Shield className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            {isLoading ? (
              <Skeleton className="h-8 w-16" />
            ) : (
              <>
                <div className="text-2xl font-bold">{stats?.stopped ?? 0}</div>
                <p className="text-xs text-muted-foreground">Inactive honeypots</p>
              </>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-sm font-medium text-muted-foreground">Service Types</CardTitle>
            <AlertTriangle className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            {isLoading ? (
              <Skeleton className="h-8 w-full" />
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {stats && Object.keys(stats.serviceBreakdown).length > 0 ? (
                  Object.entries(stats.serviceBreakdown).map(([type, count]) => (
                    <Badge
                      key={type}
                      variant="outline"
                      className={SERVICE_COLORS[type] ?? ""}
                    >
                      {type.toUpperCase()} {count}
                    </Badge>
                  ))
                ) : (
                  <span className="text-xs text-muted-foreground">No honeypots</span>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* ---- Deploy Form (expandable) ---- */}
      {showForm && (
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Deploy New Honeypot</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {/* Service type */}
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-muted-foreground">Service Type</label>
                <select
                  value={serviceType}
                  onChange={(e) => setServiceType(e.target.value)}
                  className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
                >
                  {SERVICE_TYPES.map((t) => (
                    <option key={t} value={t}>
                      {t.toUpperCase()}
                    </option>
                  ))}
                </select>
              </div>

              {/* Segment */}
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-muted-foreground">Network Segment</label>
                <select
                  value={segmentId}
                  onChange={(e) => setSegmentId(e.target.value)}
                  className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
                >
                  <option value="">Select segment...</option>
                  {segments?.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </select>
              </div>

              {/* Hardening profile */}
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-muted-foreground">
                  Hardening Profile <span className="text-muted-foreground/50">(optional)</span>
                </label>
                <select
                  value={hardeningProfileId}
                  onChange={(e) => setHardeningProfileId(e.target.value)}
                  className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-ring"
                >
                  <option value="">None</option>
                  {hardeningProfiles?.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.os_template})
                    </option>
                  ))}
                </select>
              </div>

              {/* Deploy button */}
              <div className="flex items-end">
                <Button
                  className="w-full"
                  onClick={handleDeploy}
                  disabled={!segmentId || deployMutation.isPending}
                >
                  {deployMutation.isPending ? (
                    <>
                      <Activity className="mr-1 h-4 w-4 animate-spin" /> Deploying...
                    </>
                  ) : (
                    <>
                      <Plus className="mr-1 h-4 w-4" /> Deploy
                    </>
                  )}
                </Button>
              </div>
            </div>

            {/* Credential baits multi-select */}
            {credentials && credentials.length > 0 && (
              <>
                <Separator className="my-4" />
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-muted-foreground">
                    Credential Baits <span className="text-muted-foreground/50">(optional, click to toggle)</span>
                  </label>
                  <div className="flex flex-wrap gap-2">
                    {credentials.map((c) => {
                      const selected = selectedCredentialIds.includes(c.id);
                      return (
                        <button
                          key={c.id}
                          type="button"
                          onClick={() => toggleCredential(c.id)}
                          className={`rounded-md border px-3 py-1.5 text-xs transition-colors ${
                            selected
                              ? "border-primary bg-primary/10 text-primary"
                              : "border-border bg-background text-muted-foreground hover:border-primary/50"
                          }`}
                        >
                          {c.username} ({c.service_type})
                        </button>
                      );
                    })}
                  </div>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      )}

      {/* ---- Filters ---- */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-1.5 rounded-md border border-border p-1">
          {(["all", "running", "stopped"] as const).map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => setStatusFilter(s)}
              className={`rounded px-3 py-1 text-xs font-medium transition-colors ${
                statusFilter === s
                  ? "bg-primary text-primary-foreground"
                  : "text-muted-foreground hover:bg-muted"
              }`}
            >
              {s.charAt(0).toUpperCase() + s.slice(1)}
              {s !== "all" && stats
                ? ` (${s === "running" ? stats.running : stats.stopped})`
                : ""}
            </button>
          ))}
        </div>

        <select
          value={serviceFilter}
          onChange={(e) => setServiceFilter(e.target.value)}
          className="rounded-md border border-border bg-background px-3 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-ring"
        >
          <option value="all">All services</option>
          {SERVICE_TYPES.map((t) => (
            <option key={t} value={t}>
              {t.toUpperCase()}
            </option>
          ))}
        </select>

        <span className="ml-auto text-xs text-muted-foreground">
          {filtered.length} honeypot{filtered.length !== 1 ? "s" : ""}
          {statusFilter !== "all" || serviceFilter !== "all" ? " (filtered)" : ""}
        </span>
      </div>

      {/* ---- Honeypot Table ---- */}
      <div className="rounded-md border border-border">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-3 text-left font-medium">Service</th>
              <th className="px-4 py-3 text-left font-medium">Segment</th>
              <th className="px-4 py-3 text-left font-medium">Status</th>
              <th className="px-4 py-3 text-left font-medium">Port</th>
              <th className="px-4 py-3 text-left font-medium">Uptime</th>
              <th className="px-4 py-3 text-left font-medium">Created</th>
              {canAct && <th className="px-4 py-3 text-right font-medium">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {isLoading &&
              Array.from({ length: 5 }).map((_, i) => (
                <tr key={i} className="border-b border-border">
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-14" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-16" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  {canAct && <td className="px-4 py-3"><Skeleton className="h-5 w-32" /></td>}
                </tr>
              ))}
            {!isLoading && filtered.length === 0 && (
              <tr>
                <td colSpan={canAct ? 7 : 6} className="px-4 py-12 text-center text-muted-foreground">
                  {honeypots && honeypots.length > 0
                    ? "No honeypots match the current filters"
                    : "No honeypots deployed"}
                </td>
              </tr>
            )}
            {!isLoading &&
              filtered.map((hp) => (
                <tr
                  key={hp.id}
                  onClick={() => navigate(`/honeypots/${hp.id}`)}
                  className="cursor-pointer border-b border-border transition-colors hover:bg-muted/30"
                >
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span className={`flex items-center justify-center rounded p-1 ${SERVICE_COLORS[hp.service_type] ?? ""}`}>
                        {SERVICE_ICONS[hp.service_type] ?? <Server className="h-4 w-4" />}
                      </span>
                      <Badge variant="outline" className={SERVICE_COLORS[hp.service_type] ?? ""}>
                        {hp.service_type.toUpperCase()}
                      </Badge>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {segmentMap[hp.segment_id] ?? hp.segment_id}
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={hp.status} />
                  </td>
                  <td className="px-4 py-3 font-mono text-muted-foreground">
                    {hp.host_port ?? "--"}
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {uptime(hp.created_at, hp.stopped_at)}
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    <TimeAgo date={hp.created_at} />
                  </td>
                  {canAct && (
                    <td className="px-4 py-3">
                      <div className="flex justify-end gap-2" onClick={(e) => e.stopPropagation()}>
                        {hp.status === "running" && (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => stopMutation.mutate(hp.id)}
                            disabled={stopMutation.isPending}
                          >
                            <Square className="mr-1 h-3 w-3" />
                            Stop
                          </Button>
                        )}
                        {confirmRemove === hp.id ? (
                          <div className="flex gap-1">
                            <Button
                              size="sm"
                              variant="destructive"
                              onClick={() => removeMutation.mutate(hp.id)}
                              disabled={removeMutation.isPending}
                            >
                              Confirm
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => setConfirmRemove(null)}
                            >
                              Cancel
                            </Button>
                          </div>
                        ) : (
                          <Button
                            size="sm"
                            variant="ghost"
                            className="text-destructive hover:bg-destructive/10"
                            onClick={() => setConfirmRemove(hp.id)}
                          >
                            <Trash2 className="mr-1 h-3 w-3" />
                            Remove
                          </Button>
                        )}
                      </div>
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
