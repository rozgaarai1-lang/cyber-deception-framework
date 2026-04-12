import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface Honeypot {
  id: string;
  service_type: string;
  segment_id: string;
  status: string;
  host_port: number | null;
  created_at: string;
}

const SERVICE_TYPES = ["ssh", "smb", "http", "https", "rdp", "smtp", "ics", "ftp"] as const;

export function HoneypotsPage() {
  const navigate = useNavigate();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const canAct = user?.role === "responder" || user?.role === "commander";

  const [showForm, setShowForm] = useState(false);
  const [serviceType, setServiceType] = useState<string>("ssh");
  const [segmentId, setSegmentId] = useState("");
  const [fingerprintProfileId, setFingerprintProfileId] = useState("");

  const { data: honeypots, isLoading } = useQuery<Honeypot[]>({
    queryKey: ["honeypots"],
    queryFn: async () => {
      const res = await api.get("/honeypots");
      return res.data;
    },
  });

  const deployMutation = useMutation({
    mutationFn: (body: { service_type: string; segment_id: string; fingerprint_profile_id?: string }) =>
      api.post("/honeypots", body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["honeypots"] });
      setShowForm(false);
      setSegmentId("");
      setFingerprintProfileId("");
    },
  });

  const stopMutation = useMutation({
    mutationFn: (id: string) => api.post(`/honeypots/${id}/stop`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["honeypots"] });
    },
  });

  const removeMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/honeypots/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["honeypots"] });
    },
  });

  const handleDeploy = () => {
    const body: { service_type: string; segment_id: string; fingerprint_profile_id?: string } = {
      service_type: serviceType,
      segment_id: segmentId,
    };
    if (fingerprintProfileId) body.fingerprint_profile_id = fingerprintProfileId;
    deployMutation.mutate(body);
  };

  return (
    <div className="space-y-6">
      <PageHeader title="Honeypots">
        {canAct && (
          <Button size="sm" onClick={() => setShowForm(!showForm)}>
            {showForm ? "Cancel" : "Deploy Honeypot"}
          </Button>
        )}
      </PageHeader>

      {showForm && (
        <div className="flex items-end gap-4 rounded-md border border-border p-4">
          <div className="space-y-1">
            <label className="text-xs text-muted-foreground">Service Type</label>
            <select
              value={serviceType}
              onChange={(e) => setServiceType(e.target.value)}
              className="rounded-md border border-border bg-background px-3 py-2 text-sm"
            >
              {SERVICE_TYPES.map((t) => (
                <option key={t} value={t}>{t.toUpperCase()}</option>
              ))}
            </select>
          </div>
          <div className="space-y-1">
            <label className="text-xs text-muted-foreground">Segment ID</label>
            <input
              value={segmentId}
              onChange={(e) => setSegmentId(e.target.value)}
              placeholder="segment-id"
              className="rounded-md border border-border bg-background px-3 py-2 text-sm"
            />
          </div>
          <div className="space-y-1">
            <label className="text-xs text-muted-foreground">Fingerprint Profile ID (optional)</label>
            <input
              value={fingerprintProfileId}
              onChange={(e) => setFingerprintProfileId(e.target.value)}
              placeholder="optional"
              className="rounded-md border border-border bg-background px-3 py-2 text-sm"
            />
          </div>
          <Button size="sm" onClick={handleDeploy} disabled={!segmentId || deployMutation.isPending}>
            {deployMutation.isPending ? "Deploying..." : "Deploy"}
          </Button>
        </div>
      )}

      <div className="rounded-md border border-border">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-3 text-left font-medium">Service</th>
              <th className="px-4 py-3 text-left font-medium">Segment</th>
              <th className="px-4 py-3 text-left font-medium">Status</th>
              <th className="px-4 py-3 text-left font-medium">Port</th>
              <th className="px-4 py-3 text-left font-medium">Created</th>
              {canAct && <th className="px-4 py-3 text-left font-medium">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {isLoading &&
              Array.from({ length: 5 }).map((_, i) => (
                <tr key={i} className="border-b border-border">
                  <td className="px-4 py-3"><Skeleton className="h-5 w-16" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-16" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  {canAct && <td className="px-4 py-3"><Skeleton className="h-5 w-32" /></td>}
                </tr>
              ))}
            {!isLoading && honeypots?.length === 0 && (
              <tr>
                <td colSpan={canAct ? 6 : 5} className="px-4 py-8 text-center text-muted-foreground">
                  No honeypots deployed
                </td>
              </tr>
            )}
            {!isLoading &&
              honeypots?.map((hp) => (
                <tr
                  key={hp.id}
                  onClick={() => navigate(`/honeypots/${hp.id}`)}
                  className="hover:bg-muted/30 cursor-pointer transition-colors border-b border-border"
                >
                  <td className="px-4 py-3">
                    <Badge variant="outline">{hp.service_type.toUpperCase()}</Badge>
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">{hp.segment_id}</td>
                  <td className="px-4 py-3"><StatusBadge status={hp.status} /></td>
                  <td className="px-4 py-3 text-muted-foreground">{hp.host_port ?? "—"}</td>
                  <td className="px-4 py-3 text-muted-foreground">
                    <TimeAgo date={hp.created_at} />
                  </td>
                  {canAct && (
                    <td className="px-4 py-3">
                      <div className="flex gap-2" onClick={(e) => e.stopPropagation()}>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => stopMutation.mutate(hp.id)}
                          disabled={stopMutation.isPending}
                        >
                          Stop
                        </Button>
                        <Button
                          size="sm"
                          variant="destructive"
                          onClick={() => removeMutation.mutate(hp.id)}
                          disabled={removeMutation.isPending}
                        >
                          Remove
                        </Button>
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
