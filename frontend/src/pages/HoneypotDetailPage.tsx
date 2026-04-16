import { useState } from "react";
import { useParams, useNavigate } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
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
  ArrowLeft,
  Square,
  Trash2,
  Activity,
  Users,
  FileText,
  Terminal,
  RefreshCw,
} from "lucide-react";
import api from "@/lib/api";

/* ------------------------------------------------------------------ */
/*  Types                                                              */
/* ------------------------------------------------------------------ */

interface HoneypotDetail {
  id: string;
  service_type: string;
  segment_id: string;
  host_port: number | null;
  container_id: string | null;
  status: string;
  fingerprint_profile_id: string | null;
  hardening_profile_id: string | null;
  created_at: string;
  stopped_at: string | null;
}

interface ParsedLog {
  id: string;
  source_ip: string;
  event_type: string;
  timestamp: string;
  raw_data?: Record<string, unknown>;
}

interface LogStats {
  total_entries: number;
  unique_ips: number;
  event_type_counts: Record<string, number>;
}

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

function eventTypeColor(type: string): string {
  if (type.includes("login") || type.includes("auth")) return "text-amber-500";
  if (type.includes("command") || type.includes("exec")) return "text-red-500";
  if (type.includes("download") || type.includes("upload")) return "text-purple-500";
  if (type.includes("connection") || type.includes("connect")) return "text-blue-500";
  return "text-muted-foreground";
}

/* ------------------------------------------------------------------ */
/*  Component                                                          */
/* ------------------------------------------------------------------ */

export function HoneypotDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const canAct = user?.role === "responder" || user?.role === "commander";

  const [activeTab, setActiveTab] = useState<"raw" | "parsed">("parsed");
  const [confirmRemove, setConfirmRemove] = useState(false);

  /* ---- Queries ---- */

  const { data: honeypot, isLoading } = useQuery<HoneypotDetail>({
    queryKey: ["honeypots", id],
    queryFn: async () => (await api.get(`/honeypots/${id}`)).data,
    refetchInterval: 10000,
  });

  const { data: rawLogs, isRefetching: rawRefetching } = useQuery<string[]>({
    queryKey: ["honeypots", id, "logs"],
    queryFn: async () => (await api.get(`/honeypots/${id}/logs?tail=200`)).data,
    refetchInterval: 5000,
  });

  const { data: parsedLogs, isRefetching: parsedRefetching } = useQuery<ParsedLog[]>({
    queryKey: ["honeypots", id, "parsed"],
    queryFn: async () => (await api.get(`/honeypots/${id}/logs/parsed?limit=100`)).data,
    refetchInterval: 5000,
  });

  const { data: stats } = useQuery<LogStats>({
    queryKey: ["honeypots", id, "stats"],
    queryFn: async () => (await api.get(`/honeypots/${id}/logs/parsed/stats`)).data,
    refetchInterval: 10000,
  });

  /* ---- Mutations ---- */

  const stopMutation = useMutation({
    mutationFn: () => api.post(`/honeypots/${id}/stop`),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["honeypots", id] }),
  });

  const removeMutation = useMutation({
    mutationFn: () => api.delete(`/honeypots/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["honeypots"] });
      navigate("/honeypots");
    },
  });

  /* ---- Loading / Not found ---- */

  if (isLoading) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-8 w-64" />
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <Skeleton className="h-64" />
          <Skeleton className="h-64" />
          <Skeleton className="h-64" />
        </div>
        <Skeleton className="h-96" />
      </div>
    );
  }

  if (!honeypot) {
    return (
      <div className="space-y-4">
        <Button variant="ghost" size="sm" onClick={() => navigate("/honeypots")}>
          <ArrowLeft className="mr-1 h-4 w-4" /> Back to Honeypots
        </Button>
        <div className="text-muted-foreground">Honeypot not found</div>
      </div>
    );
  }

  const isRunning = honeypot.status === "running";

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center gap-4">
        <Button variant="ghost" size="sm" onClick={() => navigate("/honeypots")}>
          <ArrowLeft className="h-4 w-4" />
        </Button>
        <PageHeader title={`${honeypot.service_type.toUpperCase()} Honeypot`}>
          <StatusBadge status={honeypot.status} />
          {canAct && isRunning && (
            <Button
              size="sm"
              variant="outline"
              onClick={() => stopMutation.mutate()}
              disabled={stopMutation.isPending}
            >
              <Square className="mr-1 h-3 w-3" />
              {stopMutation.isPending ? "Stopping..." : "Stop"}
            </Button>
          )}
          {canAct && (
            confirmRemove ? (
              <div className="flex gap-1">
                <Button
                  size="sm"
                  variant="destructive"
                  onClick={() => removeMutation.mutate()}
                  disabled={removeMutation.isPending}
                >
                  Confirm Remove
                </Button>
                <Button size="sm" variant="outline" onClick={() => setConfirmRemove(false)}>
                  Cancel
                </Button>
              </div>
            ) : (
              <Button
                size="sm"
                variant="ghost"
                className="text-destructive hover:bg-destructive/10"
                onClick={() => setConfirmRemove(true)}
              >
                <Trash2 className="mr-1 h-3 w-3" /> Remove
              </Button>
            )
          )}
        </PageHeader>
      </div>

      {/* Info cards */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {/* Status card */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-lg">Configuration</CardTitle>
            <Terminal className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <InfoRow label="Service Type">
              <Badge variant="outline">{honeypot.service_type.toUpperCase()}</Badge>
            </InfoRow>
            <InfoRow label="Segment">{honeypot.segment_id}</InfoRow>
            <InfoRow label="Host Port">
              <span className="font-mono">{honeypot.host_port ?? "--"}</span>
            </InfoRow>
            <InfoRow label="Container">
              <span className="max-w-[180px] truncate font-mono text-xs">
                {honeypot.container_id ? honeypot.container_id.slice(0, 12) : "--"}
              </span>
            </InfoRow>
            <InfoRow label="Fingerprint Profile">
              {honeypot.fingerprint_profile_id ?? "--"}
            </InfoRow>
            <InfoRow label="Hardening Profile">
              {honeypot.hardening_profile_id ?? "--"}
            </InfoRow>
            <Separator />
            <InfoRow label="Uptime">
              <span className="font-mono">{uptime(honeypot.created_at, honeypot.stopped_at)}</span>
            </InfoRow>
            <InfoRow label="Created">
              <TimeAgo date={honeypot.created_at} />
            </InfoRow>
            <InfoRow label="Stopped">
              {honeypot.stopped_at ? <TimeAgo date={honeypot.stopped_at} /> : "--"}
            </InfoRow>
          </CardContent>
        </Card>

        {/* Stats card */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-lg">Engagement Stats</CardTitle>
            <Activity className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            {stats ? (
              <>
                <div className="grid grid-cols-2 gap-4">
                  <div className="rounded-md border border-border p-3 text-center">
                    <div className="text-2xl font-bold">{stats.total_entries}</div>
                    <div className="text-xs text-muted-foreground">Total Events</div>
                  </div>
                  <div className="rounded-md border border-border p-3 text-center">
                    <div className="text-2xl font-bold">{stats.unique_ips}</div>
                    <div className="text-xs text-muted-foreground">Unique IPs</div>
                  </div>
                </div>
                <Separator />
                <div className="space-y-2">
                  <span className="text-xs font-medium text-muted-foreground">Event Breakdown</span>
                  {Object.entries(stats.event_type_counts).length > 0 ? (
                    Object.entries(stats.event_type_counts)
                      .sort(([, a], [, b]) => b - a)
                      .map(([type, count]) => (
                        <div key={type} className="flex items-center justify-between">
                          <span className={`text-xs ${eventTypeColor(type)}`}>{type}</span>
                          <div className="flex items-center gap-2">
                            <div className="h-1.5 w-16 overflow-hidden rounded-full bg-muted">
                              <div
                                className="h-full rounded-full bg-primary"
                                style={{
                                  width: `${Math.min(100, (count / stats.total_entries) * 100)}%`,
                                }}
                              />
                            </div>
                            <span className="text-xs font-medium tabular-nums">{count}</span>
                          </div>
                        </div>
                      ))
                  ) : (
                    <span className="text-xs text-muted-foreground">No events recorded</span>
                  )}
                </div>
              </>
            ) : (
              <div className="flex h-32 items-center justify-center text-muted-foreground">
                No engagement data
              </div>
            )}
          </CardContent>
        </Card>

        {/* Top attackers card */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between pb-2">
            <CardTitle className="text-lg">Top Source IPs</CardTitle>
            <Users className="h-4 w-4 text-muted-foreground" />
          </CardHeader>
          <CardContent>
            {parsedLogs && parsedLogs.length > 0 ? (
              <div className="space-y-2">
                {(() => {
                  const ipCounts: Record<string, number> = {};
                  for (const log of parsedLogs) {
                    if (log.source_ip) {
                      ipCounts[log.source_ip] = (ipCounts[log.source_ip] || 0) + 1;
                    }
                  }
                  return Object.entries(ipCounts)
                    .sort(([, a], [, b]) => b - a)
                    .slice(0, 10)
                    .map(([ip, count]) => (
                      <div key={ip} className="flex items-center justify-between rounded-md border border-border px-3 py-2">
                        <span className="font-mono text-xs">{ip}</span>
                        <Badge variant="outline">{count} events</Badge>
                      </div>
                    ));
                })()}
              </div>
            ) : (
              <div className="flex h-32 items-center justify-center text-muted-foreground">
                No attacker data
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Log viewer */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <CardTitle className="text-lg">Logs</CardTitle>
              <div className="flex items-center gap-1 rounded-md border border-border p-0.5">
                <button
                  type="button"
                  onClick={() => setActiveTab("parsed")}
                  className={`rounded px-3 py-1 text-xs font-medium transition-colors ${
                    activeTab === "parsed"
                      ? "bg-primary text-primary-foreground"
                      : "text-muted-foreground hover:bg-muted"
                  }`}
                >
                  Parsed
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab("raw")}
                  className={`rounded px-3 py-1 text-xs font-medium transition-colors ${
                    activeTab === "raw"
                      ? "bg-primary text-primary-foreground"
                      : "text-muted-foreground hover:bg-muted"
                  }`}
                >
                  Raw
                </button>
              </div>
              {(rawRefetching || parsedRefetching) && (
                <RefreshCw className="h-3 w-3 animate-spin text-muted-foreground" />
              )}
            </div>
            <span className="text-xs text-muted-foreground">Auto-refresh 5s</span>
          </div>
        </CardHeader>
        <CardContent>
          {activeTab === "parsed" ? (
            <div className="rounded-md border border-border">
              <table className="w-full text-sm">
                <thead>
                  <tr className="bg-muted/50">
                    <th className="w-10 px-3 py-2 text-left font-mono text-xs text-muted-foreground">#</th>
                    <th className="px-3 py-2 text-left font-medium">Source IP</th>
                    <th className="px-3 py-2 text-left font-medium">Event Type</th>
                    <th className="px-3 py-2 text-left font-medium">Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {(!parsedLogs || parsedLogs.length === 0) && (
                    <tr>
                      <td colSpan={4} className="px-4 py-8 text-center text-muted-foreground">
                        No parsed logs available
                      </td>
                    </tr>
                  )}
                  {parsedLogs?.map((log, idx) => (
                    <tr key={log.id} className="border-b border-border transition-colors hover:bg-muted/20">
                      <td className="px-3 py-2 font-mono text-xs text-muted-foreground">{idx + 1}</td>
                      <td className="px-3 py-2 font-mono text-xs">{log.source_ip}</td>
                      <td className="px-3 py-2">
                        <span className={`text-xs font-medium ${eventTypeColor(log.event_type)}`}>
                          {log.event_type}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-muted-foreground">
                        <TimeAgo date={log.timestamp} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="relative">
              <div className="max-h-[500px] overflow-auto rounded-md bg-zinc-950 p-4">
                {rawLogs && rawLogs.length > 0 ? (
                  <pre className="font-mono text-xs leading-relaxed">
                    {rawLogs.map((line, i) => (
                      <div key={i} className="flex hover:bg-white/5">
                        <span className="mr-4 inline-block w-8 select-none text-right text-zinc-600">
                          {i + 1}
                        </span>
                        <span className="text-zinc-300">{line}</span>
                      </div>
                    ))}
                  </pre>
                ) : (
                  <div className="flex h-32 items-center justify-center text-zinc-500">
                    No raw logs available
                  </div>
                )}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/*  Small sub-components                                               */
/* ------------------------------------------------------------------ */

function InfoRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-center justify-between">
      <span className="text-muted-foreground">{label}</span>
      <span>{children}</span>
    </div>
  );
}
