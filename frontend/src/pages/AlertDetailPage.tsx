import { useParams, Link } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { SeverityBadge } from "@/components/shared/SeverityBadge";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface AlertDetail {
  id: string;
  title: string;
  severity: string;
  status: string;
  correlation_rule: string;
  created_at: string;
  incident_id: string | null;
  attacker_id: string | null;
  enrichment_data: Record<string, unknown> | null;
}

export function AlertDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const { data: alert, isLoading } = useQuery<AlertDetail>({
    queryKey: ["alerts", id],
    queryFn: async () => {
      const res = await api.get(`/alerts/${id}`);
      return res.data;
    },
  });

  const acknowledgeMutation = useMutation({
    mutationFn: () => api.post(`/alerts/${id}/acknowledge`, { analyst_id: user?.id }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
  });

  const resolveMutation = useMutation({
    mutationFn: () => api.post(`/alerts/${id}/resolve`, { analyst_id: user?.id, notes: "" }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
  });

  const falsePositiveMutation = useMutation({
    mutationFn: () => api.post(`/alerts/${id}/false-positive`, { analyst_id: user?.id }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["alerts"] });
    },
  });

  const canAct = user?.role !== "viewer" && alert?.status === "open";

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

  if (!alert) return <div className="text-muted-foreground">Alert not found</div>;

  return (
    <div className="space-y-6">
      <PageHeader title={alert.title}>
        {canAct && (
          <>
            <Button
              size="sm"
              variant="outline"
              onClick={() => acknowledgeMutation.mutate()}
              disabled={acknowledgeMutation.isPending}
            >
              Acknowledge
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => resolveMutation.mutate()}
              disabled={resolveMutation.isPending}
            >
              Resolve
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() => falsePositiveMutation.mutate()}
              disabled={falsePositiveMutation.isPending}
            >
              False Positive
            </Button>
          </>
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
              <SeverityBadge severity={alert.severity} />
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Status</span>
              <StatusBadge status={alert.status} />
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Correlation Rule</span>
              <span>{alert.correlation_rule}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-muted-foreground">Created</span>
              <TimeAgo date={alert.created_at} />
            </div>
            {alert.incident_id && (
              <div className="flex justify-between">
                <span className="text-muted-foreground">Incident</span>
                <Link to={`/incidents/${alert.incident_id}`} className="text-blue-400 hover:underline">
                  {alert.incident_id}
                </Link>
              </div>
            )}
            {alert.attacker_id && (
              <div className="flex justify-between">
                <span className="text-muted-foreground">Attacker</span>
                <Link to={`/attackers/${alert.attacker_id}`} className="text-blue-400 hover:underline">
                  {alert.attacker_id}
                </Link>
              </div>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-lg">Enrichment</CardTitle>
          </CardHeader>
          <CardContent>
            <pre className="overflow-auto rounded-md bg-muted/50 p-4 text-xs">
              {alert.enrichment_data
                ? JSON.stringify(alert.enrichment_data, null, 2)
                : "No enrichment data"}
            </pre>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
