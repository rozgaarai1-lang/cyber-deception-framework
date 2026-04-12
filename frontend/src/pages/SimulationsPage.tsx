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

interface Simulation {
  id: string;
  name: string;
  mode: string;
  status: string;
  total_events: number;
  created_at: string;
}

const DEFAULT_EVENT = JSON.stringify(
  { event_type: "ssh_brute_force", source: "10.0.0.1", severity: "high", payload: {} },
  null,
  2,
);

export function SimulationsPage() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { user } = useAuth();
  const canWrite = user?.role === "responder" || user?.role === "commander";
  const isCommander = user?.role === "commander";

  const [name, setName] = useState("");
  const [mode, setMode] = useState<"single_event" | "batch_replay">("single_event");
  const [eventJson, setEventJson] = useState(DEFAULT_EVENT);
  const [fromTime, setFromTime] = useState("");
  const [toTime, setToTime] = useState("");

  const { data: simulations, isLoading } = useQuery<Simulation[]>({
    queryKey: ["simulations"],
    queryFn: async () => {
      const res = await api.get("/simulations");
      return res.data;
    },
  });

  const createMutation = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.post("/simulations", body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["simulations"] });
      setName("");
      setEventJson(DEFAULT_EVENT);
      setFromTime("");
      setToTime("");
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/simulations/${id}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["simulations"] });
    },
  });

  const handleCreate = () => {
    if (!name.trim()) return;
    if (mode === "single_event") {
      let parsed: unknown;
      try {
        parsed = JSON.parse(eventJson);
      } catch {
        alert("Invalid JSON in event field");
        return;
      }
      createMutation.mutate({ name, mode: "single_event", event: parsed, config: {} });
    } else {
      createMutation.mutate({ name, mode: "batch_replay", config: { from_time: fromTime, to_time: toTime } });
    }
  };

  const handleDelete = (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    if (window.confirm("Delete this simulation?")) {
      deleteMutation.mutate(id);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader title="Simulations" />

      {canWrite && (
        <div className="rounded-md border border-border p-4 space-y-4">
          <h3 className="text-sm font-medium">New Simulation</h3>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Simulation name"
            className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm"
          />
          <div className="flex items-center gap-2">
            <Button
              size="sm"
              variant={mode === "single_event" ? "default" : "outline"}
              onClick={() => setMode("single_event")}
            >
              Single Event
            </Button>
            <Button
              size="sm"
              variant={mode === "batch_replay" ? "default" : "outline"}
              onClick={() => setMode("batch_replay")}
            >
              Batch Replay
            </Button>
          </div>
          {mode === "single_event" ? (
            <textarea
              value={eventJson}
              onChange={(e) => setEventJson(e.target.value)}
              rows={6}
              className="w-full rounded-md border border-border bg-background px-3 py-2 text-sm font-mono"
            />
          ) : (
            <div className="flex items-center gap-4">
              <div className="space-y-1">
                <label className="text-xs text-muted-foreground">From</label>
                <input
                  type="datetime-local"
                  value={fromTime}
                  onChange={(e) => setFromTime(e.target.value)}
                  className="rounded-md border border-border bg-background px-3 py-2 text-sm"
                />
              </div>
              <div className="space-y-1">
                <label className="text-xs text-muted-foreground">To</label>
                <input
                  type="datetime-local"
                  value={toTime}
                  onChange={(e) => setToTime(e.target.value)}
                  className="rounded-md border border-border bg-background px-3 py-2 text-sm"
                />
              </div>
            </div>
          )}
          <Button onClick={handleCreate} disabled={createMutation.isPending || !name.trim()}>
            {createMutation.isPending ? "Creating..." : "Create Simulation"}
          </Button>
        </div>
      )}

      <div className="rounded-md border border-border">
        <table className="w-full text-sm">
          <thead>
            <tr className="bg-muted/50">
              <th className="px-4 py-3 text-left font-medium">Name</th>
              <th className="px-4 py-3 text-left font-medium">Mode</th>
              <th className="px-4 py-3 text-left font-medium">Status</th>
              <th className="px-4 py-3 text-left font-medium">Events</th>
              <th className="px-4 py-3 text-left font-medium">Created</th>
              {isCommander && <th className="px-4 py-3 text-left font-medium">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {isLoading &&
              Array.from({ length: 5 }).map((_, i) => (
                <tr key={i} className="border-b border-border">
                  <td className="px-4 py-3"><Skeleton className="h-5 w-40" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-20" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-12" /></td>
                  <td className="px-4 py-3"><Skeleton className="h-5 w-24" /></td>
                  {isCommander && <td className="px-4 py-3"><Skeleton className="h-5 w-16" /></td>}
                </tr>
              ))}
            {!isLoading && simulations?.length === 0 && (
              <tr>
                <td colSpan={isCommander ? 6 : 5} className="px-4 py-8 text-center text-muted-foreground">
                  No simulations found
                </td>
              </tr>
            )}
            {!isLoading &&
              simulations?.map((sim) => (
                <tr
                  key={sim.id}
                  onClick={() => navigate(`/simulations/${sim.id}`)}
                  className="hover:bg-muted/30 cursor-pointer transition-colors border-b border-border"
                >
                  <td className="px-4 py-3 font-medium">{sim.name}</td>
                  <td className="px-4 py-3">
                    <Badge variant={sim.mode === "single_event" ? "default" : "secondary"}>
                      {sim.mode}
                    </Badge>
                  </td>
                  <td className="px-4 py-3"><StatusBadge status={sim.status} /></td>
                  <td className="px-4 py-3 text-muted-foreground">{sim.total_events}</td>
                  <td className="px-4 py-3 text-muted-foreground">
                    <TimeAgo date={sim.created_at} />
                  </td>
                  {isCommander && (
                    <td className="px-4 py-3">
                      <Button
                        size="sm"
                        variant="destructive"
                        onClick={(e) => handleDelete(e, sim.id)}
                        disabled={deleteMutation.isPending}
                      >
                        Delete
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
