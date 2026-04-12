import { useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { PageHeader } from "@/components/shared/PageHeader";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface HoneypotDetail {
  id: string;
  service_type: string;
  segment_id: string;
  host_port: number | null;
  container_id: string | null;
  status: string;
  fingerprint_profile_id: string | null;
  created_at: string;
  stopped_at: string | null;
}

interface ParsedLog {
  id: string;
  source_ip: string;
  event_type: string;
  timestamp: string;
}

interface LogStats {
  total_entries: number;
  unique_ips: number;
  event_type_counts: Record<string, number>;
}

export function HoneypotDetailPage() {
  const { id } = useParams<{ id: string }>();

  const { data: honeypot, isLoading } = useQuery<HoneypotDetail>({
    queryKey: ["honeypots", id],
    queryFn: async () => {
      const res = await api.get(`/honeypots/${id}`);
      return res.data;
    },
  });

  const { data: rawLogs } = useQuery<string[]>({
    queryKey: ["honeypots", id, "logs"],
    queryFn: async () => {
      const res = await api.get(`/honeypots/${id}/logs`);
      return res.data;
    },
  });

  const { data: parsedLogs } = useQuery<ParsedLog[]>({
    queryKey: ["honeypots", id, "parsed"],
    queryFn: async () => {
      const res = await api.get(`/honeypots/${id}/logs/parsed?limit=50`);
      return res.data;
    },
  });

  const { data: stats } = useQuery<LogStats>({
    queryKey: ["honeypots", id, "stats"],
    queryFn: async () => {
      const res = await api.get(`/honeypots/${id}/logs/parsed/stats`);
      return res.data;
    },
  });

  if (isLoading) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-8 w-64" />
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Skeleton className="h-64" />
          <Skeleton className="h-64" />
        </div>
      </div>
    );
  }

  if (!honeypot) return <div className="text-muted-foreground">Honeypot not found</div>;

  return (
    <div className="space-y-6">
      <PageHeader title={`Honeypot — ${honeypot.service_type.toUpperCase()}`} />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Status</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex justify-between">
              <span className="text-muted-foreground">Service Type</span>
              <Badge variant="outline">{honeypot.service_type.toUpperCase()}</Badge>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Segment</span>
              <span>{honeypot.segment_id}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Host Port</span>
              <span>{honeypot.host_port ?? "—"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Container ID</span>
              <span className="truncate max-w-[200px]">{honeypot.container_id ?? "—"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Status</span>
              <StatusBadge status={honeypot.status} />
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Fingerprint Profile</span>
              <span>{honeypot.fingerprint_profile_id ?? "—"}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Created</span>
              <TimeAgo date={honeypot.created_at} />
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Stopped</span>
              <span>{honeypot.stopped_at ? <TimeAgo date={honeypot.stopped_at} /> : "—"}</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Stats</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            {stats ? (
              <>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Total Entries</span>
                  <span className="font-medium">{stats.total_entries}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Unique IPs</span>
                  <span className="font-medium">{stats.unique_ips}</span>
                </div>
                {Object.entries(stats.event_type_counts).map(([type, count]) => (
                  <div key={type} className="flex justify-between">
                    <span className="text-muted-foreground">{type}</span>
                    <span className="font-medium">{count}</span>
                  </div>
                ))}
              </>
            ) : (
              <span className="text-muted-foreground">No stats available</span>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-lg">Raw Logs</CardTitle>
        </CardHeader>
        <CardContent>
          <pre className="max-h-64 overflow-auto rounded-md bg-muted/50 p-4 font-mono text-xs">
            {rawLogs && rawLogs.length > 0
              ? rawLogs.join("\n")
              : "No logs available"}
          </pre>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-lg">Parsed Logs</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="rounded-md border border-border">
            <table className="w-full text-sm">
              <thead>
                <tr className="bg-muted/50">
                  <th className="px-4 py-3 text-left font-medium">Source IP</th>
                  <th className="px-4 py-3 text-left font-medium">Event Type</th>
                  <th className="px-4 py-3 text-left font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {(!parsedLogs || parsedLogs.length === 0) && (
                  <tr>
                    <td colSpan={3} className="px-4 py-8 text-center text-muted-foreground">
                      No parsed logs
                    </td>
                  </tr>
                )}
                {parsedLogs?.map((log) => (
                  <tr key={log.id} className="border-b border-border">
                    <td className="px-4 py-3 font-mono">{log.source_ip}</td>
                    <td className="px-4 py-3">{log.event_type}</td>
                    <td className="px-4 py-3 text-muted-foreground">
                      <TimeAgo date={log.timestamp} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
