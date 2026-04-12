import { useState } from "react";
import { useParams } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface TTP {
  mitre_id?: string;
  custom_id?: string;
  name?: string;
}

interface AttackerProfile {
  id: string;
  ip_address: string;
  threat_score: number;
  total_events: number;
  geo_country: string | null;
  geo_city: string | null;
  geo_asn: string | null;
  first_seen: string;
  last_seen: string;
  is_known_malicious: boolean;
  false_positive: boolean;
  notes: string[];
  ttps: TTP[];
  known_threat_intel: Record<string, unknown> | null;
}

interface AttackerSession {
  id: string;
  honeypot_id: string;
  interaction_depth: number;
  deception_awareness_score: number;
  started_at: string;
  techniques: string[];
}

interface TimelineEntry {
  timestamp: string;
  entry_type: string;
  data: Record<string, unknown>;
}

interface ForensicArtifact {
  id: string;
  sha256: string;
  md5: string;
  file_name: string;
  file_size: number;
  file_type: string;
  captured_at: string;
  vt_result: Record<string, unknown> | null;
}

const ROLE_RANK: Record<string, number> = { viewer: 0, analyst: 1, responder: 2, commander: 3 };

function ThreatScoreText({ score }: { score: number }) {
  const color =
    score > 0.6
      ? "text-red-400"
      : score > 0.3
        ? "text-yellow-400"
        : "text-green-400";
  return <span className={`font-mono font-semibold ${color}`}>{score.toFixed(2)}</span>;
}

const BORDER_COLORS: Record<string, string> = {
  session_start: "border-l-blue-500",
  session_end: "border-l-blue-500",
  log_entry: "border-l-gray-500",
  artifact: "border-l-orange-500",
  enrichment: "border-l-purple-500",
};

function TimelineEntryRow({ entry }: { entry: TimelineEntry }) {
  const d = entry.data;
  const borderClass = BORDER_COLORS[entry.entry_type] ?? "border-l-gray-500";

  let content: React.ReactNode;
  switch (entry.entry_type) {
    case "session_start":
      content = (
        <span>
          Session started on <span className="font-mono text-xs">{String(d.honeypot_id)}</span>{" "}
          ({String(d.interaction_depth)})
        </span>
      );
      break;
    case "session_end":
      content = (
        <span>
          Session ended on <span className="font-mono text-xs">{String(d.honeypot_id)}</span>
        </span>
      );
      break;
    case "log_entry":
      content = (
        <div>
          <span className="font-medium">{String(d.event_type)}</span>
          {d.details != null && (
            <pre className="mt-1 overflow-auto rounded bg-muted/50 p-2 text-xs">
              {JSON.stringify(d.details, null, 2)}
            </pre>
          )}
        </div>
      );
      break;
    case "artifact":
      content = (
        <span>
          <span className="font-medium">{String(d.file_name)}</span>{" "}
          <span className="text-muted-foreground">
            ({String(d.file_type)}, {String(d.file_size)} bytes)
          </span>{" "}
          <span className="font-mono text-xs text-muted-foreground">
            {String(d.sha256).slice(0, 16)}...
          </span>
        </span>
      );
      break;
    case "enrichment":
      content = (
        <div className="flex flex-wrap items-center gap-2">
          <span>
            Threat score: <ThreatScoreText score={Number(d.threat_score)} />
          </span>
          {Array.isArray(d.ttps) &&
            d.ttps.map((ttp: string, i: number) => (
              <Badge key={i} variant="outline" className="text-xs">
                {ttp}
              </Badge>
            ))}
          {Boolean(d.is_known_malicious) && (
            <Badge className="bg-red-600 text-white border-transparent text-xs">malicious</Badge>
          )}
        </div>
      );
      break;
    default:
      content = <span>{entry.entry_type}</span>;
  }

  return (
    <div className={`border-l-4 ${borderClass} pl-4 py-2`}>
      <div className="flex items-center gap-2 text-xs text-muted-foreground mb-1">
        <Badge variant="outline" className="text-[10px] px-1.5 py-0">
          {entry.entry_type}
        </Badge>
        <TimeAgo date={entry.timestamp} />
      </div>
      <div className="text-sm">{content}</div>
    </div>
  );
}

export function AttackerDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [noteText, setNoteText] = useState("");
  const [tab, setTab] = useState<"overview" | "timeline">("overview");

  const userRank = ROLE_RANK[user?.role ?? "viewer"] ?? 0;
  const canAct = userRank >= 1;

  const { data: attacker, isLoading } = useQuery<AttackerProfile>({
    queryKey: ["attackers", id],
    queryFn: async () => {
      const res = await api.get(`/attackers/${id}`);
      return res.data;
    },
  });

  const { data: sessions } = useQuery<AttackerSession[]>({
    queryKey: ["attackers", id, "sessions"],
    queryFn: async () => {
      const res = await api.get(`/attackers/${id}/sessions`);
      return res.data;
    },
  });

  const { data: timeline } = useQuery<TimelineEntry[]>({
    queryKey: ["forensics", "timeline", id],
    queryFn: async () => {
      const res = await api.get(`/forensics/timeline/${id}`);
      return res.data;
    },
    enabled: tab === "timeline",
  });

  const { data: artifacts } = useQuery<ForensicArtifact[]>({
    queryKey: ["forensics", "artifacts", id],
    queryFn: async () => {
      const res = await api.get(`/forensics/artifacts?attacker_id=${id}`);
      return res.data;
    },
    enabled: tab === "timeline",
  });

  const addNoteMutation = useMutation({
    mutationFn: () =>
      api.post(`/attackers/${id}/notes`, { analyst_id: user?.id, note: noteText }),
    onSuccess: () => {
      setNoteText("");
      queryClient.invalidateQueries({ queryKey: ["attackers", id] });
    },
  });

  const falsePositiveMutation = useMutation({
    mutationFn: () => api.post(`/attackers/${id}/false-positive`, { analyst_id: user?.id }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["attackers", id] });
    },
  });

  const refreshIntelMutation = useMutation({
    mutationFn: () => api.post(`/attackers/${id}/refresh-intel`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["attackers", id] });
    },
  });

  if (isLoading) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-8 w-64" />
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <Skeleton className="h-80" />
          <Skeleton className="h-80" />
        </div>
      </div>
    );
  }

  if (!attacker) return <div className="text-muted-foreground">Attacker not found</div>;

  return (
    <div className="space-y-6">
      <PageHeader title={attacker.ip_address}>
        {canAct && (
          <>
            <Button
              size="sm"
              variant="outline"
              onClick={() => falsePositiveMutation.mutate()}
              disabled={falsePositiveMutation.isPending}
            >
              Mark False Positive
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => refreshIntelMutation.mutate()}
              disabled={refreshIntelMutation.isPending}
            >
              Refresh Intel
            </Button>
          </>
        )}
      </PageHeader>

      {/* Tab bar */}
      <div className="flex gap-1 border-b border-border">
        <button
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
            tab === "overview"
              ? "border-primary text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground"
          }`}
          onClick={() => setTab("overview")}
        >
          Overview
        </button>
        <button
          className={`px-4 py-2 text-sm font-medium border-b-2 transition-colors ${
            tab === "timeline"
              ? "border-primary text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground"
          }`}
          onClick={() => setTab("timeline")}
        >
          Timeline
        </button>
      </div>

      {tab === "overview" && (
        <>
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card>
              <CardHeader>
                <CardTitle className="text-lg">Profile</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-sm">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">IP Address</span>
                  <span className="font-mono">{attacker.ip_address}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Threat Score</span>
                  <ThreatScoreText score={attacker.threat_score} />
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Total Events</span>
                  <span>{attacker.total_events}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Country</span>
                  <span>{attacker.geo_country ?? "—"}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">City</span>
                  <span>{attacker.geo_city ?? "—"}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">ASN</span>
                  <span>{attacker.geo_asn ?? "—"}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">First Seen</span>
                  <TimeAgo date={attacker.first_seen} />
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Last Seen</span>
                  <TimeAgo date={attacker.last_seen} />
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Known Malicious</span>
                  {attacker.is_known_malicious ? (
                    <Badge className="bg-red-600 text-white border-transparent">yes</Badge>
                  ) : (
                    <span>no</span>
                  )}
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">False Positive</span>
                  <span>{attacker.false_positive ? "yes" : "no"}</span>
                </div>
                {attacker.notes.length > 0 && (
                  <div className="pt-2">
                    <span className="text-muted-foreground">Notes</span>
                    <ul className="mt-1 space-y-1">
                      {attacker.notes.map((note, i) => (
                        <li key={i} className="rounded bg-muted/50 px-2 py-1 text-xs">
                          {note}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                {canAct && (
                  <div className="flex items-center gap-2 pt-2">
                    <input
                      type="text"
                      placeholder="Add note..."
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      className="flex-1 rounded-md border border-border bg-background px-2 py-1.5 text-sm"
                    />
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => addNoteMutation.mutate()}
                      disabled={addNoteMutation.isPending || !noteText.trim()}
                    >
                      Add
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>

            <div className="space-y-6">
              <Card>
                <CardHeader>
                  <CardTitle className="text-lg">TTPs</CardTitle>
                </CardHeader>
                <CardContent>
                  {attacker.ttps.length === 0 ? (
                    <p className="text-sm text-muted-foreground">No TTPs identified</p>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {attacker.ttps.map((ttp, i) => (
                        <Badge key={i} variant="outline" className="text-xs">
                          {ttp.mitre_id ?? ttp.custom_id ?? ttp.name ?? "unknown"}
                        </Badge>
                      ))}
                    </div>
                  )}
                </CardContent>
              </Card>

              <Card>
                <CardHeader>
                  <CardTitle className="text-lg">Threat Intel</CardTitle>
                </CardHeader>
                <CardContent>
                  <pre className="overflow-auto rounded-md bg-muted/50 p-4 text-xs">
                    {attacker.known_threat_intel
                      ? JSON.stringify(attacker.known_threat_intel, null, 2)
                      : "No threat intel data"}
                  </pre>
                </CardContent>
              </Card>
            </div>
          </div>

          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Sessions</CardTitle>
            </CardHeader>
            <CardContent>
              {!sessions || sessions.length === 0 ? (
                <p className="text-sm text-muted-foreground">No sessions recorded</p>
              ) : (
                <div className="rounded-md border border-border">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="bg-muted/50">
                        <th className="px-4 py-2 text-left font-medium">Honeypot</th>
                        <th className="px-4 py-2 text-left font-medium">Depth</th>
                        <th className="px-4 py-2 text-left font-medium">Awareness</th>
                        <th className="px-4 py-2 text-left font-medium">Started</th>
                        <th className="px-4 py-2 text-left font-medium">Techniques</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sessions.map((session) => (
                        <tr key={session.id} className="border-b border-border">
                          <td className="px-4 py-2 font-mono text-xs">{session.honeypot_id}</td>
                          <td className="px-4 py-2">{session.interaction_depth}</td>
                          <td className="px-4 py-2">{session.deception_awareness_score.toFixed(2)}</td>
                          <td className="px-4 py-2 text-muted-foreground">
                            <TimeAgo date={session.started_at} />
                          </td>
                          <td className="px-4 py-2">{session.techniques.length}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </>
      )}

      {tab === "timeline" && (
        <>
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Session Timeline</CardTitle>
            </CardHeader>
            <CardContent>
              {!timeline || timeline.length === 0 ? (
                <p className="text-sm text-muted-foreground">No timeline entries</p>
              ) : (
                <div className="space-y-2">
                  {timeline.map((entry, i) => (
                    <TimelineEntryRow key={i} entry={entry} />
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Forensic Artifacts</CardTitle>
            </CardHeader>
            <CardContent>
              {!artifacts || artifacts.length === 0 ? (
                <p className="text-sm text-muted-foreground">No artifacts captured</p>
              ) : (
                <div className="rounded-md border border-border">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="bg-muted/50">
                        <th className="px-4 py-2 text-left font-medium">File Name</th>
                        <th className="px-4 py-2 text-left font-medium">SHA256</th>
                        <th className="px-4 py-2 text-left font-medium">Size</th>
                        <th className="px-4 py-2 text-left font-medium">Type</th>
                        <th className="px-4 py-2 text-left font-medium">Captured</th>
                        <th className="px-4 py-2 text-left font-medium"></th>
                      </tr>
                    </thead>
                    <tbody>
                      {artifacts.map((art) => (
                        <tr key={art.id} className="border-b border-border">
                          <td className="px-4 py-2">{art.file_name}</td>
                          <td className="px-4 py-2 font-mono text-xs">
                            {art.sha256.slice(0, 16)}...
                          </td>
                          <td className="px-4 py-2">{art.file_size}</td>
                          <td className="px-4 py-2">{art.file_type}</td>
                          <td className="px-4 py-2 text-muted-foreground">
                            <TimeAgo date={art.captured_at} />
                          </td>
                          <td className="px-4 py-2">
                            <a
                              href={`/api/forensics/artifacts/${art.sha256}/download`}
                              className="text-xs text-primary hover:underline"
                            >
                              Download
                            </a>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
