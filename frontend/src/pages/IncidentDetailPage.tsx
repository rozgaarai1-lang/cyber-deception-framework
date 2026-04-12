import { useState } from "react";
import { useParams, Link } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { SeverityBadge } from "@/components/shared/SeverityBadge";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface IncidentDetail {
  id: string;
  title: string;
  severity: string;
  status: string;
  escalation_level: string;
  auto_escalated: boolean;
  alert_ids: string[];
  attacker_ids: string[];
  resolution_notes: string | null;
  created_at: string;
  resolved_at: string | null;
}

const ROLE_RANK: Record<string, number> = { viewer: 0, analyst: 1, responder: 2, commander: 3 };

export function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [newSeverity, setNewSeverity] = useState("high");
  const [resolutionNotes, setResolutionNotes] = useState("");

  const userRank = ROLE_RANK[user?.role ?? "viewer"] ?? 0;

  const { data: incident, isLoading } = useQuery<IncidentDetail>({
    queryKey: ["incidents", id],
    queryFn: async () => {
      const res = await api.get(`/incidents/${id}`);
      return res.data;
    },
  });

  const escalateMutation = useMutation({
    mutationFn: () =>
      api.post(`/incidents/${id}/escalate`, {
        analyst_id: user?.id,
        new_severity: newSeverity,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["incidents"] });
    },
  });

  const resolveMutation = useMutation({
    mutationFn: () =>
      api.post(`/incidents/${id}/resolve`, {
        analyst_id: user?.id,
        resolution_notes: resolutionNotes,
      }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["incidents"] });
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

  if (!incident) return <div className="text-muted-foreground">Incident not found</div>;

  const canEscalate = userRank >= 2 && incident.status !== "resolved";
  const canResolve = userRank >= 1 && incident.status !== "resolved";

  return (
    <div className="space-y-6">
      <PageHeader title={incident.title}>
        {canEscalate && (
          <div className="flex items-center gap-2">
            <select
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value)}
              className="rounded-md border border-border bg-background px-2 py-1.5 text-sm"
            >
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
            <Button
              size="sm"
              variant="outline"
              onClick={() => escalateMutation.mutate()}
              disabled={escalateMutation.isPending}
            >
              Escalate
            </Button>
          </div>
        )}
        {canResolve && (
          <div className="flex items-center gap-2">
            <input
              type="text"
              placeholder="Resolution notes..."
              value={resolutionNotes}
              onChange={(e) => setResolutionNotes(e.target.value)}
              className="rounded-md border border-border bg-background px-2 py-1.5 text-sm"
            />
            <Button
              size="sm"
              variant="outline"
              onClick={() => resolveMutation.mutate()}
              disabled={resolveMutation.isPending}
            >
              Resolve
            </Button>
          </div>
        )}
      </PageHeader>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Details</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <div className="flex justify-between">
              <span className="text-muted-foreground">Severity</span>
              <SeverityBadge severity={incident.severity} />
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Status</span>
              <StatusBadge status={incident.status} />
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Escalation Level</span>
              <span>{incident.escalation_level}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Auto-Escalated</span>
              {incident.auto_escalated ? (
                <Badge className="bg-amber-600 text-white border-transparent">yes</Badge>
              ) : (
                <span>no</span>
              )}
            </div>
            {incident.resolution_notes && (
              <div className="flex justify-between">
                <span className="text-muted-foreground">Resolution Notes</span>
                <span className="text-right max-w-[60%]">{incident.resolution_notes}</span>
              </div>
            )}
            <div className="flex justify-between">
              <span className="text-muted-foreground">Created</span>
              <TimeAgo date={incident.created_at} />
            </div>
            {incident.resolved_at && (
              <div className="flex justify-between">
                <span className="text-muted-foreground">Resolved</span>
                <TimeAgo date={incident.resolved_at} />
              </div>
            )}
          </CardContent>
        </Card>

        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Alerts</CardTitle>
            </CardHeader>
            <CardContent>
              {incident.alert_ids.length === 0 ? (
                <p className="text-sm text-muted-foreground">No linked alerts</p>
              ) : (
                <ul className="space-y-1">
                  {incident.alert_ids.map((alertId) => (
                    <li key={alertId}>
                      <Link to={`/alerts/${alertId}`} className="text-sm text-blue-400 hover:underline">
                        {alertId}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-lg">Attackers</CardTitle>
            </CardHeader>
            <CardContent>
              {incident.attacker_ids.length === 0 ? (
                <p className="text-sm text-muted-foreground">No linked attackers</p>
              ) : (
                <ul className="space-y-1">
                  {incident.attacker_ids.map((attackerId) => (
                    <li key={attackerId}>
                      <Link to={`/attackers/${attackerId}`} className="text-sm text-blue-400 hover:underline">
                        {attackerId}
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
