import { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useAuth } from "@/hooks/useAuth";
import { PageHeader } from "@/components/shared/PageHeader";
import { StatusBadge } from "@/components/shared/StatusBadge";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import api from "@/lib/api";

interface Containment {
  id: string;
  containment_type: string;
  target: string;
  status: string;
  ttl_seconds: number | null;
  expires_at: string | null;
  created_at: string;
}

interface FirewallRule {
  chain: string;
  rule_spec: string;
  direction: string;
  active: boolean;
}

interface SinkholeEntry {
  domain_pattern: string;
  sinkhole_ip: string;
  active: boolean;
}

interface ContainmentDetail extends Containment {
  firewall_rules?: FirewallRule[];
  sinkhole_entries?: SinkholeEntry[];
}

export function ContainmentPage() {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const canAct = user?.role === "responder" || user?.role === "commander";
  const isCommander = user?.role === "commander";

  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [releaseReason, setReleaseReason] = useState<Record<string, string>>({});

  const { data: containments, isLoading } = useQuery<Containment[]>({
    queryKey: ["containment"],
    queryFn: async () => {
      const res = await api.get("/containment");
      return res.data;
    },
  });

  const { data: detail } = useQuery<ContainmentDetail>({
    queryKey: ["containment", expandedId],
    queryFn: async () => {
      const res = await api.get(`/containment/${expandedId}`);
      return res.data;
    },
    enabled: !!expandedId,
  });

  const releaseMutation = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      api.post(`/containment/${id}/release`, { reason }),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["containment"] });
    },
  });

  const flushMutation = useMutation({
    mutationFn: () => api.post("/containment/flush"),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["containment"] });
    },
  });

  const handleFlush = () => {
    if (window.confirm("Flush all containment entries? This cannot be undone.")) {
      flushMutation.mutate();
    }
  };

  const handleRelease = (id: string) => {
    const reason = releaseReason[id];
    if (!reason) return;
    releaseMutation.mutate({ id, reason });
    setReleaseReason((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
  };

  return (
    <div className="space-y-6">
      <PageHeader title="Containment">
        {isCommander && (
          <Button
            size="sm"
            variant="destructive"
            onClick={handleFlush}
            disabled={flushMutation.isPending}
          >
            {flushMutation.isPending ? "Flushing..." : "Flush All"}
          </Button>
        )}
      </PageHeader>

      <div className="rounded-md border border-border">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-3 text-left font-medium">Type</th>
              <th className="px-4 py-3 text-left font-medium">Target</th>
              <th className="px-4 py-3 text-left font-medium">Status</th>
              <th className="px-4 py-3 text-left font-medium">TTL (s)</th>
              <th className="px-4 py-3 text-left font-medium">Expires</th>
              <th className="px-4 py-3 text-left font-medium">Created</th>
              {canAct && <th className="px-4 py-3 text-left font-medium">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {isLoading &&
              Array.from({ length: 5 }).map((_, i) => (
                <tr key={i} className="border-b border-border">
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-32" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-16" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  {canAct && <td className="px-4 py-3"><Skeleton className="h-5 w-32" /></td>}
                </tr>
              ))}
            {!isLoading && containments?.length === 0 && (
              <tr>
                <td colSpan={canAct ? 7 : 6} className="px-4 py-8 text-center text-muted-foreground">
                  No active containments
                </td>
              </tr>
            )}
            {!isLoading &&
              containments?.map((c) => (
                <tr key={c.id} className="border-b border-border">
                  <td
                    className="px-4 py-3 cursor-pointer"
                    onClick={() => setExpandedId(expandedId === c.id ? null : c.id)}
                  >
                    <Badge variant="outline">{c.containment_type}</Badge>
                  </td>
                  <td
                    className="px-4 py-3 font-mono text-muted-foreground cursor-pointer"
                    onClick={() => setExpandedId(expandedId === c.id ? null : c.id)}
                  >
                    {c.target}
                  </td>
                  <td className="px-4 py-3"><StatusBadge status={c.status} /></td>
                  <td className="px-4 py-3 text-muted-foreground">{c.ttl_seconds ?? "—"}</td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {c.expires_at ? <TimeAgo date={c.expires_at} /> : "N/A"}
                  </td>
                  <td className="px-4 py-3 text-muted-foreground">
                    <TimeAgo date={c.created_at} />
                  </td>
                  {canAct && (
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <input
                          value={releaseReason[c.id] ?? ""}
                          onChange={(e) =>
                            setReleaseReason((prev) => ({ ...prev, [c.id]: e.target.value }))
                          }
                          placeholder="Reason..."
                          className="rounded-md border border-border bg-background px-2 py-1 text-xs w-32"
                          onClick={(e) => e.stopPropagation()}
                        />
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => handleRelease(c.id)}
                          disabled={!releaseReason[c.id] || releaseMutation.isPending}
                        >
                          Release
                        </Button>
                      </div>
                    </td>
                  )}
                </tr>
              ))}
          </tbody>
        </table>
      </div>

      {expandedId && detail && (
        <div className="space-y-4 rounded-md border border-border p-4">
          <h3 className="text-sm font-medium">
            Detail — {detail.containment_type} / {detail.target}
          </h3>

          {detail.firewall_rules && detail.firewall_rules.length > 0 && (
            <div>
              <h4 className="mb-2 text-xs font-medium text-muted-foreground">Firewall Rules</h4>
              <div className="rounded-md border border-border">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="bg-muted/50">
                      <th className="px-3 py-2 text-left font-medium">Chain</th>
                      <th className="px-3 py-2 text-left font-medium">Rule Spec</th>
                      <th className="px-3 py-2 text-left font-medium">Direction</th>
                      <th className="px-3 py-2 text-left font-medium">Active</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detail.firewall_rules.map((rule, i) => (
                      <tr key={i} className="border-b border-border">
                        <td className="px-3 py-2 font-mono">{rule.chain}</td>
                        <td className="px-3 py-2 font-mono">{rule.rule_spec}</td>
                        <td className="px-3 py-2">{rule.direction}</td>
                        <td className="px-3 py-2">
                          <span className={`inline-block h-2 w-2 rounded-full ${rule.active ? "bg-green-500" : "bg-gray-500"}`} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {detail.sinkhole_entries && detail.sinkhole_entries.length > 0 && (
            <div>
              <h4 className="mb-2 text-xs font-medium text-muted-foreground">Sinkhole Entries</h4>
              <div className="rounded-md border border-border">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="bg-muted/50">
                      <th className="px-3 py-2 text-left font-medium">Domain Pattern</th>
                      <th className="px-3 py-2 text-left font-medium">Sinkhole IP</th>
                      <th className="px-3 py-2 text-left font-medium">Active</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detail.sinkhole_entries.map((entry, i) => (
                      <tr key={i} className="border-b border-border">
                        <td className="px-3 py-2 font-mono">{entry.domain_pattern}</td>
                        <td className="px-3 py-2 font-mono">{entry.sinkhole_ip}</td>
                        <td className="px-3 py-2">
                          <span className={`inline-block h-2 w-2 rounded-full ${entry.active ? "bg-green-500" : "bg-gray-500"}`} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {(!detail.firewall_rules || detail.firewall_rules.length === 0) &&
            (!detail.sinkhole_entries || detail.sinkhole_entries.length === 0) && (
              <p className="text-sm text-muted-foreground">No firewall rules or sinkhole entries</p>
            )}
        </div>
      )}
    </div>
  );
}
